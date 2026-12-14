#!/usr/bin/env python3
"""Offline cryptographic test-vector harness using Python standard library only.

Verifies official NIST FIPS 180-4 and IETF RFC test vectors for:
- SHA-256 and SHA-512 (NIST FIPS 180-4)
- HMAC-SHA256 (RFC 4231 test cases 1-4)
- HKDF-SHA256 (RFC 5869 test cases 1 & 3)
- PBKDF2-HMAC-SHA256 (RFC 6070 input set adapted for SHA-256)
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import math
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence


def hkdf_extract(salt: bytes, ikm: bytes, hash_name: str = "sha256") -> bytes:
    """RFC 5869 Section 2.2: HKDF-Extract(salt, IKM) -> PRK."""
    digestmod = getattr(hashlib, hash_name)
    hash_len = digestmod().digest_size
    effective_salt = salt if salt else b"\x00" * hash_len
    return hmac.new(effective_salt, ikm, digestmod).digest()


def hkdf_expand(
    prk: bytes,
    info: bytes,
    length: int,
    hash_name: str = "sha256",
) -> bytes:
    """RFC 5869 Section 2.3: HKDF-Expand(PRK, info, L) -> OKM."""
    digestmod = getattr(hashlib, hash_name)
    hash_len = digestmod().digest_size
    if length <= 0:
        raise ValueError("HKDF output length must be positive")
    if length > 255 * hash_len:
        raise ValueError(
            f"HKDF output length {length} exceeds maximum {255 * hash_len} for {hash_name}"
        )

    blocks = math.ceil(length / hash_len)
    okm_parts: List[bytes] = []
    previous = b""
    for counter in range(1, blocks + 1):
        previous = hmac.new(
            prk,
            previous + info + bytes([counter]),
            digestmod,
        ).digest()
        okm_parts.append(previous)
    return b"".join(okm_parts)[:length]


def hkdf(
    ikm: bytes,
    length: int,
    salt: bytes = b"",
    info: bytes = b"",
    hash_name: str = "sha256",
) -> bytes:
    """RFC 5869 full HKDF (Extract + Expand)."""
    prk = hkdf_extract(salt=salt, ikm=ikm, hash_name=hash_name)
    return hkdf_expand(prk=prk, info=info, length=length, hash_name=hash_name)


@dataclass(frozen=True)
class TestVector:
    """Single deterministic cryptographic test vector."""

    vector_id: str
    primitive: str
    reference: str
    description: str
    compute: Callable[[], bytes]
    expected_hex: str


@dataclass(frozen=True)
class VectorResult:
    """Result of executing a single cryptographic test vector."""

    vector_id: str
    primitive: str
    reference: str
    description: str
    passed: bool
    expected_hex: str
    actual_hex: str


def build_default_vectors() -> List[TestVector]:
    """Return official NIST/RFC test vectors verified with Python stdlib."""
    return [
        # --- SHA-256 (NIST FIPS 180-4) ---
        TestVector(
            vector_id="sha256-fips180-4-empty",
            primitive="sha256",
            reference="NIST FIPS 180-4 / CAVS",
            description="SHA-256 of empty byte string",
            compute=lambda: hashlib.sha256(b"").digest(),
            expected_hex=(
                "e3b0c44298fc1c149afbf4c8996fb924"
                "27ae41e4649b934ca495991b7852b855"
            ),
        ),
        TestVector(
            vector_id="sha256-fips180-4-abc",
            primitive="sha256",
            reference="NIST FIPS 180-4",
            description="SHA-256 of one-block message 'abc'",
            compute=lambda: hashlib.sha256(b"abc").digest(),
            expected_hex=(
                "ba7816bf8f01cfea414140de5dae2223"
                "b00361a396177a9cb410ff61f20015ad"
            ),
        ),
        TestVector(
            vector_id="sha256-fips180-4-two-block",
            primitive="sha256",
            reference="NIST FIPS 180-4",
            description="SHA-256 of 448-bit two-block message",
            compute=lambda: hashlib.sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ).digest(),
            expected_hex=(
                "248d6a61d20638b8e5c026930c3e6039"
                "a33ce45964ff2167f6ecedd419db06c1"
            ),
        ),
        TestVector(
            vector_id="sha256-fips180-4-million-a",
            primitive="sha256",
            reference="NIST FIPS 180-4",
            description="SHA-256 of 1,000,000 repetitions of 'a'",
            compute=lambda: hashlib.sha256(b"a" * 1_000_000).digest(),
            expected_hex=(
                "cdc76e5c9914fb9281a1c7e284d73e67"
                "f1809a48a497200e046d39ccc7112cd0"
            ),
        ),
        # --- SHA-512 (NIST FIPS 180-4) ---
        TestVector(
            vector_id="sha512-fips180-4-empty",
            primitive="sha512",
            reference="NIST FIPS 180-4 / CAVS",
            description="SHA-512 of empty byte string",
            compute=lambda: hashlib.sha512(b"").digest(),
            expected_hex=(
                "cf83e1357eefb8bdf1542850d66d8007"
                "d620e4050b5715dc83f4a921d36ce9ce"
                "47d0d13c5d85f2b0ff8318d2877eec2f"
                "63b931bd47417a81a538327af927da3e"
            ),
        ),
        TestVector(
            vector_id="sha512-fips180-4-abc",
            primitive="sha512",
            reference="NIST FIPS 180-4",
            description="SHA-512 of one-block message 'abc'",
            compute=lambda: hashlib.sha512(b"abc").digest(),
            expected_hex=(
                "ddaf35a193617abacc417349ae204131"
                "12e6fa4e89a97ea20a9eeee64b55d39a"
                "2192992a274fc1a836ba3c23a3feebbd"
                "454d4423643ce80e2a9ac94fa54ca49f"
            ),
        ),
        TestVector(
            vector_id="sha512-fips180-4-two-block",
            primitive="sha512",
            reference="NIST FIPS 180-4",
            description="SHA-512 of 896-bit two-block message",
            compute=lambda: hashlib.sha512(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklm"
                b"ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrs"
                b"mnopqrstnopqrstu"
            ).digest(),
            expected_hex=(
                "8e959b75dae313da8cf4f72814fc143f"
                "8f7779c6eb9f7fa17299aeadb6889018"
                "501d289e4900f7e4331b99dec4b5433a"
                "c7d329eeb6dd26545e96e55b874be909"
            ),
        ),
        # --- HMAC-SHA256 (RFC 4231 Test Cases 1-4) ---
        TestVector(
            vector_id="hmac-sha256-rfc4231-tc1",
            primitive="hmac-sha256",
            reference="RFC 4231 Section 4.2",
            description="HMAC-SHA256 Test Case 1 (20-byte 0x0b key, 'Hi There')",
            compute=lambda: hmac.new(
                b"\x0b" * 20, b"Hi There", hashlib.sha256
            ).digest(),
            expected_hex=(
                "b0344c61d8db38535ca8afceaf0bf12b"
                "881dc200c9833da726e9376c2e32cff7"
            ),
        ),
        TestVector(
            vector_id="hmac-sha256-rfc4231-tc2",
            primitive="hmac-sha256",
            reference="RFC 4231 Section 4.3",
            description="HMAC-SHA256 Test Case 2 (key 'Jefe')",
            compute=lambda: hmac.new(
                b"Jefe", b"what do ya want for nothing?", hashlib.sha256
            ).digest(),
            expected_hex=(
                "5bdcc146bf60754e6a042426089575c7"
                "5a003f089d2739839dec58b964ec3843"
            ),
        ),
        TestVector(
            vector_id="hmac-sha256-rfc4231-tc3",
            primitive="hmac-sha256",
            reference="RFC 4231 Section 4.4",
            description="HMAC-SHA256 Test Case 3 (20-byte 0xaa key, 50-byte 0xdd data)",
            compute=lambda: hmac.new(
                b"\xaa" * 20, b"\xdd" * 50, hashlib.sha256
            ).digest(),
            expected_hex=(
                "773ea91e36800e46854db8ebd09181a7"
                "2959098b3ef8c122d9635514ced565fe"
            ),
        ),
        TestVector(
            vector_id="hmac-sha256-rfc4231-tc4",
            primitive="hmac-sha256",
            reference="RFC 4231 Section 4.5",
            description="HMAC-SHA256 Test Case 4 (25-byte key, 50-byte 0xcd data)",
            compute=lambda: hmac.new(
                bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                b"\xcd" * 50,
                hashlib.sha256,
            ).digest(),
            expected_hex=(
                "82558a389a443c0ea4cc819899f2083a"
                "85f0faa3e578f8077a2e3ff46729665b"
            ),
        ),
        # --- HKDF-SHA256 (RFC 5869) ---
        TestVector(
            vector_id="hkdf-sha256-rfc5869-tc1-prk",
            primitive="hkdf-sha256",
            reference="RFC 5869 Appendix A.1",
            description="HKDF-SHA256 Test Case 1 Extract (PRK)",
            compute=lambda: hkdf_extract(
                salt=bytes.fromhex("000102030405060708090a0b0c"),
                ikm=b"\x0b" * 22,
                hash_name="sha256",
            ),
            expected_hex=(
                "077709362c2e32df0ddc3f0dc47bba63"
                "90b6c73bb50f9c3122ec844ad7c2b3e5"
            ),
        ),
        TestVector(
            vector_id="hkdf-sha256-rfc5869-tc1-okm",
            primitive="hkdf-sha256",
            reference="RFC 5869 Appendix A.1",
            description="HKDF-SHA256 Test Case 1 full Extract+Expand (42-byte OKM)",
            compute=lambda: hkdf(
                ikm=b"\x0b" * 22,
                salt=bytes.fromhex("000102030405060708090a0b0c"),
                info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
                length=42,
                hash_name="sha256",
            ),
            expected_hex=(
                "3cb25f25faacd57a90434f64d0362f2a"
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                "34007208d5b887185865"
            ),
        ),
        TestVector(
            vector_id="hkdf-sha256-rfc5869-tc3-okm",
            primitive="hkdf-sha256",
            reference="RFC 5869 Appendix A.3",
            description="HKDF-SHA256 Test Case 3 (zero-length salt and info)",
            compute=lambda: hkdf(
                ikm=b"\x0b" * 22,
                salt=b"",
                info=b"",
                length=42,
                hash_name="sha256",
            ),
            expected_hex=(
                "8da4e775a563c18f715f802a063c5a31"
                "b8a11f5c5ee1879ec3454e5f3c738d2d"
                "9d201395faa4b61a96c8"
            ),
        ),
        # --- PBKDF2-HMAC-SHA256 (RFC 6070 input set adapted for SHA-256) ---
        TestVector(
            vector_id="pbkdf2-hmac-sha256-c1",
            primitive="pbkdf2-hmac-sha256",
            reference="RFC 6070 inputs (SHA-256)",
            description="PBKDF2-HMAC-SHA256 password='password', salt='salt', c=1, dkLen=32",
            compute=lambda: hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, dklen=32),
            expected_hex=(
                "120fb6cffcf8b32c43e7225256c4f837"
                "a86548c92ccc35480805987cb70be17b"
            ),
        ),
        TestVector(
            vector_id="pbkdf2-hmac-sha256-c2",
            primitive="pbkdf2-hmac-sha256",
            reference="RFC 6070 inputs (SHA-256)",
            description="PBKDF2-HMAC-SHA256 password='password', salt='salt', c=2, dkLen=32",
            compute=lambda: hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 2, dklen=32),
            expected_hex=(
                "ae4d0c95af6b46d32d0adff928f06dd0"
                "2a303f8ef3c251dfd6e2d85a95474c43"
            ),
        ),
        TestVector(
            vector_id="pbkdf2-hmac-sha256-c4096",
            primitive="pbkdf2-hmac-sha256",
            reference="RFC 6070 inputs (SHA-256)",
            description="PBKDF2-HMAC-SHA256 password='password', salt='salt', c=4096, dkLen=32",
            compute=lambda: hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 4096, dklen=32),
            expected_hex=(
                "c5e478d59288c841aa530db6845c4c8d"
                "962893a001ce4e11a4963873aa98134a"
            ),
        ),
        TestVector(
            vector_id="pbkdf2-hmac-sha256-long-inputs",
            primitive="pbkdf2-hmac-sha256",
            reference="RFC 6070 inputs (SHA-256)",
            description="PBKDF2-HMAC-SHA256 long password/salt, c=4096, dkLen=40",
            compute=lambda: hashlib.pbkdf2_hmac(
                "sha256",
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096,
                dklen=40,
            ),
            expected_hex=(
                "348c89dbcbd32b2f32d814b8116e84cf"
                "2b17347ebc1800181c4e2a1fb8dd53e1"
                "c635518c7dac47e9"
            ),
        ),
        TestVector(
            vector_id="pbkdf2-hmac-sha256-embedded-null",
            primitive="pbkdf2-hmac-sha256",
            reference="RFC 6070 inputs (SHA-256)",
            description="PBKDF2-HMAC-SHA256 with embedded null bytes, c=4096, dkLen=16",
            compute=lambda: hashlib.pbkdf2_hmac(
                "sha256", b"pass\x00word", b"sa\x00lt", 4096, dklen=16
            ),
            expected_hex="89b69d0516f829893c696226650a8687",
        ),
    ]


def verify_vector(vector: TestVector) -> VectorResult:
    """Execute one TestVector and compare digests in constant time."""
    actual_bytes = vector.compute()
    actual_hex = actual_bytes.hex()
    expected_norm = vector.expected_hex.lower().strip()
    passed = hmac.compare_digest(actual_hex, expected_norm)
    return VectorResult(
        vector_id=vector.vector_id,
        primitive=vector.primitive,
        reference=vector.reference,
        description=vector.description,
        passed=passed,
        expected_hex=expected_norm,
        actual_hex=actual_hex,
    )


def run_vectors(
    vectors: Optional[Sequence[TestVector]] = None,
    primitive: Optional[str] = None,
) -> List[VectorResult]:
    """Run all (or filtered) cryptographic test vectors."""
    selected = list(build_default_vectors() if vectors is None else vectors)
    if primitive is not None:
        norm = primitive.lower().strip()
        selected = [v for v in selected if v.primitive.lower() == norm]
    return [verify_vector(v) for v in selected]


def summarize_results(results: Sequence[VectorResult]) -> Dict[str, Any]:
    """Produce a JSON-serializable summary of vector verification results."""
    total = len(results)
    passed_count = sum(1 for r in results if r.passed)
    failed_count = total - passed_count
    return {
        "total": total,
        "passed": passed_count,
        "failed": failed_count,
        "all_passed": total > 0 and failed_count == 0,
        "results": [asdict(r) for r in results],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify official NIST/RFC cryptographic test vectors (Python stdlib only)."
    )
    parser.add_argument(
        "--primitive",
        default=None,
        help="Optional primitive filter (sha256, sha512, hmac-sha256, hkdf-sha256, pbkdf2-hmac-sha256).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON output.",
    )
    args = parser.parse_args(argv)

    results = run_vectors(primitive=args.primitive)
    summary = summarize_results(results)

    if args.json_output:
        print(json.dumps(summary, indent=2))
    else:
        for res in results:
            status = "PASS" if res.passed else "FAIL"
            print(f"[{status}] {res.vector_id} ({res.reference}) — {res.description}")
            if not res.passed:
                print(f"       expected: {res.expected_hex}")
                print(f"       actual:   {res.actual_hex}")
        print(
            f"\nSummary: {summary['passed']}/{summary['total']} passed "
            f"({summary['failed']} failed)"
        )

    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
