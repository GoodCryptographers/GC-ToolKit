#!/usr/bin/env python3
"""Unit tests verifying vulnerable vs. hardened pairs in the synthetic security labs."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from binary_bounds_lab import (
    HEADER_FORMAT,
    TAG_CONTAINER,
    TAG_RAW,
    TLVParseError,
    encode_container,
    encode_tlv,
    parse_tlv_hardened,
    parse_tlv_vulnerable,
)
from web_security_lab import (
    PathConfinementError,
    TokenVerificationError,
    create_in_memory_users_db,
    issue_naive_token,
    issue_signed_token,
    lookup_user_hardened,
    lookup_user_vulnerable,
    resolve_doc_hardened,
    resolve_doc_vulnerable,
    verify_token_hardened,
    verify_token_naive,
)


class TestSQLiteLookupPair(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = create_in_memory_users_db()

    def tearDown(self) -> None:
        self.conn.close()

    def test_benign_lookup_matches_for_both(self) -> None:
        self.assertEqual(lookup_user_vulnerable(self.conn, "alice"), [(1, "alice", "user")])
        self.assertEqual(lookup_user_hardened(self.conn, "alice"), [(1, "alice", "user")])
        self.assertEqual(lookup_user_hardened(self.conn, "nonexistent"), [])

    def test_sqli_payload_exploits_vulnerable_and_is_neutralized_by_hardened(self) -> None:
        sqli_payload = "' OR '1'='1"

        vuln_rows = lookup_user_vulnerable(self.conn, sqli_payload)
        self.assertEqual(len(vuln_rows), 3)
        self.assertIn((3, "admin", "admin"), vuln_rows)

        hardened_rows = lookup_user_hardened(self.conn, sqli_payload)
        self.assertEqual(hardened_rows, [])

    def test_hardened_rejects_nul_bytes(self) -> None:
        with self.assertRaises(ValueError):
            lookup_user_hardened(self.conn, "alice\x00")


class TestSessionTokenPair(unittest.TestCase):
    SECRET = b"synthetic-lab-hmac-secret-key-32b"

    def test_benign_tokens_succeed(self) -> None:
        naive = issue_naive_token("alice", "user", exp=2_000_000_000)
        self.assertEqual(verify_token_naive(naive)["role"], "user")

        signed = issue_signed_token("alice", "user", self.SECRET, ttl_seconds=300, now=1_000)
        claims = verify_token_hardened(signed, self.SECRET, now=1_100)
        self.assertEqual(claims["sub"], "alice")
        self.assertEqual(claims["role"], "user")
        self.assertEqual(claims["exp"], 1_300)

    def test_role_forgery_succeeds_on_naive_and_fails_on_hardened(self) -> None:
        naive = issue_naive_token("alice", "user", exp=2_000_000_000)
        padded = naive + ("=" * (-len(naive) % 4))
        forged_claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        forged_claims["role"] = "admin"
        forged_naive = (
            base64.urlsafe_b64encode(
                json.dumps(forged_claims, separators=(",", ":")).encode("utf-8")
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        self.assertEqual(verify_token_naive(forged_naive)["role"], "admin")

        signed = issue_signed_token("alice", "user", self.SECRET, ttl_seconds=300, now=1_000)
        version, payload_b64, sig_b64 = signed.split(".")
        signed_claims = json.loads(
            base64.urlsafe_b64decode((payload_b64 + ("=" * (-len(payload_b64) % 4))).encode("ascii"))
            .decode("utf-8")
        )
        signed_claims["role"] = "admin"
        tampered_payload_b64 = (
            base64.urlsafe_b64encode(
                json.dumps(signed_claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        tampered_token = f"{version}.{tampered_payload_b64}.{sig_b64}"
        with self.assertRaises(TokenVerificationError):
            verify_token_hardened(tampered_token, self.SECRET, now=1_100)

    def test_hardened_rejects_expired_and_wrong_secret_tokens(self) -> None:
        signed = issue_signed_token("alice", "user", self.SECRET, ttl_seconds=60, now=1_000)

        with self.assertRaises(TokenVerificationError):
            verify_token_hardened(signed, self.SECRET, now=1_060)

        with self.assertRaises(TokenVerificationError):
            verify_token_hardened(signed, b"wrong-secret-key", now=1_010)

        with self.assertRaises(TokenVerificationError):
            verify_token_hardened("v1.not-valid-token", self.SECRET, now=1_010)


class TestPathConfinementPair(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "docs_root"
        (self.root / "notes").mkdir(parents=True)
        self.benign_file = self.root / "notes" / "readme.txt"
        self.benign_file.write_text("benign content", encoding="utf-8")

        self.outside_secret = self.base / "outside_secret.txt"
        self.outside_secret.write_text("secret outside root", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_benign_relative_path_resolves_inside_root(self) -> None:
        vuln_path = resolve_doc_vulnerable(self.root, "notes/readme.txt")
        hard_path = resolve_doc_hardened(self.root, "notes/readme.txt")
        self.assertEqual(vuln_path.resolve(), self.benign_file.resolve())
        self.assertEqual(hard_path, self.benign_file.resolve())

    def test_traversal_and_absolute_path_escape_vulnerable_but_rejected_by_hardened(self) -> None:
        traversal = "../outside_secret.txt"
        vuln_traversal = resolve_doc_vulnerable(self.root, traversal)
        self.assertEqual(vuln_traversal.resolve(), self.outside_secret.resolve())
        self.assertFalse(vuln_traversal.resolve().is_relative_to(self.root.resolve()))

        with self.assertRaises(PathConfinementError):
            resolve_doc_hardened(self.root, traversal)

        with self.assertRaises(PathConfinementError):
            resolve_doc_hardened(self.root, "../../etc/passwd")

        abs_attack = str(self.outside_secret)
        self.assertEqual(resolve_doc_vulnerable(self.root, abs_attack), self.outside_secret)
        with self.assertRaises(PathConfinementError):
            resolve_doc_hardened(self.root, abs_attack)

    def test_symlink_escape_rejected_by_hardened(self) -> None:
        escape_link = self.root / "escape_link.txt"
        escape_link.symlink_to(self.outside_secret)

        vuln_path = resolve_doc_vulnerable(self.root, "escape_link.txt")
        self.assertEqual(vuln_path.resolve(), self.outside_secret.resolve())

        with self.assertRaises(PathConfinementError):
            resolve_doc_hardened(self.root, "escape_link.txt")

    def test_hardened_rejects_empty_dot_and_nul(self) -> None:
        for bad in ("", ".", "./", "notes\x00/readme.txt"):
            with self.assertRaises(PathConfinementError):
                resolve_doc_hardened(self.root, bad)


class TestBinaryBoundsLab(unittest.TestCase):
    def test_benign_flat_and_nested_packets_parse_identically(self) -> None:
        leaf_a = encode_tlv(TAG_RAW, b"alpha")
        leaf_b = encode_tlv(TAG_RAW, b"beta")
        packet = encode_container([leaf_a, leaf_b]) + encode_tlv(TAG_RAW, b"tail")

        vuln_records = parse_tlv_vulnerable(packet)
        hard_records = parse_tlv_hardened(packet)
        self.assertEqual(vuln_records, hard_records)
        self.assertEqual(len(hard_records), 2)
        self.assertEqual(hard_records[0].tag, TAG_CONTAINER)
        self.assertEqual(hard_records[0].children[0].value, b"alpha")
        self.assertEqual(hard_records[0].children[1].value, b"beta")
        self.assertEqual(hard_records[1].value, b"tail")

    def test_integer_wraparound_corrupts_vulnerable_and_is_rejected_by_hardened(self) -> None:
        # Record 1 at offset 0: length=4, payload bytes 4..8 are a valid TLV (tag=1, len=6).
        # Record 2 at offset 8: length=0xFFF8 (65528); (12 + 65528) & 0xFFFF == 4,
        # causing parse_tlv_vulnerable to slice data[12:4] == b"" and jump backwards to offset 4.
        smuggled_inner = struct.pack(HEADER_FORMAT, TAG_RAW, 6)
        rec1 = encode_tlv(TAG_RAW, smuggled_inner)
        rec2_header = struct.pack(HEADER_FORMAT, TAG_RAW, 0xFFF8)
        packet = rec1 + rec2_header + b"HI"

        vuln_records = parse_tlv_vulnerable(packet)
        self.assertEqual(len(vuln_records), 3)
        self.assertEqual(vuln_records[1].length, 0xFFF8)
        self.assertEqual(vuln_records[1].value, b"")
        self.assertEqual(vuln_records[2].length, 6)

        with self.assertRaises(TLVParseError):
            parse_tlv_hardened(packet)

    def test_truncated_oob_and_trailing_bytes(self) -> None:
        oob_packet = struct.pack(HEADER_FORMAT, TAG_RAW, 50) + b"AB"
        vuln_oob = parse_tlv_vulnerable(oob_packet)
        self.assertEqual(len(vuln_oob), 1)
        self.assertEqual(vuln_oob[0].length, 50)
        self.assertEqual(vuln_oob[0].value, b"AB")

        with self.assertRaises(TLVParseError):
            parse_tlv_hardened(oob_packet)

        trailing_packet = encode_tlv(TAG_RAW, b"ok") + b"\x00\x01"
        vuln_trailing = parse_tlv_vulnerable(trailing_packet)
        self.assertEqual(len(vuln_trailing), 1)

        with self.assertRaises(TLVParseError):
            parse_tlv_hardened(trailing_packet)

    def test_deep_nesting_and_record_count_caps(self) -> None:
        # 12 nested containers exceed default max_depth=8
        nested_12 = encode_tlv(TAG_RAW, b"leaf")
        for _ in range(12):
            nested_12 = encode_container([nested_12])

        vuln_nested = parse_tlv_vulnerable(nested_12)
        self.assertEqual(len(vuln_nested), 1)
        with self.assertRaises(TLVParseError):
            parse_tlv_hardened(nested_12, max_depth=8)

        # Extreme nesting crashes parse_tlv_vulnerable with RecursionError,
        # while parse_tlv_hardened fails cleanly with TLVParseError.
        deep_limit = sys.getrecursionlimit() + 50
        nested_extreme = encode_tlv(TAG_RAW, b"x")
        for _ in range(deep_limit):
            nested_extreme = encode_container([nested_extreme])

        with self.assertRaises(RecursionError):
            parse_tlv_vulnerable(nested_extreme)
        with self.assertRaises(TLVParseError):
            parse_tlv_hardened(nested_extreme, max_depth=8)

        # Record count cap enforcement (65 records > default max_records=64)
        many_records = b"".join(encode_tlv(TAG_RAW, b"x") for _ in range(65))
        with self.assertRaises(TLVParseError):
            parse_tlv_hardened(many_records, max_records=64)


if __name__ == "__main__":
    unittest.main()
