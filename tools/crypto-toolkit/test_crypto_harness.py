"""Unit tests for the offline cryptographic test-vector harness."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import test_vector_harness as harness


class TestCryptoVectorHarness(unittest.TestCase):
    def test_all_default_vectors_pass(self) -> None:
        results = harness.run_vectors()
        self.assertGreaterEqual(len(results), 15)
        summary = harness.summarize_results(results)
        self.assertTrue(summary["all_passed"], msg=f"Failures: {summary}")
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["passed"], summary["total"])

    def test_all_required_primitives_covered(self) -> None:
        primitives = {v.primitive for v in harness.build_default_vectors()}
        expected = {
            "sha256",
            "sha512",
            "hmac-sha256",
            "hkdf-sha256",
            "pbkdf2-hmac-sha256",
        }
        self.assertTrue(expected.issubset(primitives))

    def test_tampered_expected_digest_fails(self) -> None:
        original = harness.build_default_vectors()[0]
        flipped_first = "0" if original.expected_hex[0] != "0" else "1"
        tampered = harness.TestVector(
            vector_id=original.vector_id + "-tampered",
            primitive=original.primitive,
            reference=original.reference,
            description=original.description,
            compute=original.compute,
            expected_hex=flipped_first + original.expected_hex[1:],
        )
        result = harness.verify_vector(tampered)
        self.assertFalse(result.passed)
        summary = harness.summarize_results([result])
        self.assertFalse(summary["all_passed"])
        self.assertEqual(summary["failed"], 1)

    def test_tampered_input_fails_verification(self) -> None:
        bad_vector = harness.TestVector(
            vector_id="sha256-tampered-input",
            primitive="sha256",
            reference="Synthetic tamper test",
            description="SHA-256 of 'abd' checked against digest of 'abc'",
            compute=lambda: hashlib.sha256(b"abd").digest(),
            expected_hex=(
                "ba7816bf8f01cfea414140de5dae2223"
                "b00361a396177a9cb410ff61f20015ad"
            ),
        )
        result = harness.verify_vector(bad_vector)
        self.assertFalse(result.passed)

    def test_hkdf_expand_bounds_validation(self) -> None:
        prk = b"\x11" * 32
        with self.assertRaises(ValueError):
            harness.hkdf_expand(prk, b"", 0, hash_name="sha256")
        with self.assertRaises(ValueError):
            harness.hkdf_expand(prk, b"", 255 * 32 + 1, hash_name="sha256")
        # Exact upper bound succeeds
        max_okm = harness.hkdf_expand(prk, b"info", 255 * 32, hash_name="sha256")
        self.assertEqual(len(max_okm), 255 * 32)

    def test_cli_json_output_and_exit_codes(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = harness.main(["--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["all_passed"])
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["total"], len(payload["results"]))

        # Filtering by unknown primitive produces 0 results and non-zero exit code
        buf_empty = io.StringIO()
        with contextlib.redirect_stdout(buf_empty):
            rc_empty = harness.main(["--primitive", "nonexistent", "--json"])
        self.assertEqual(rc_empty, 1)
        empty_payload = json.loads(buf_empty.getvalue())
        self.assertFalse(empty_payload["all_passed"])
        self.assertEqual(empty_payload["total"], 0)


if __name__ == "__main__":
    unittest.main()
