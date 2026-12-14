#!/usr/bin/env python3
"""Unit tests for transcript_binding_poc.py."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import transcript_binding_poc as tbp  # noqa: E402


class TestTranscriptBinding(unittest.TestCase):
    def setUp(self) -> None:
        self.psk = b"unit-test-psk-material-32-bytes!"
        self.bound = tbp.TranscriptBoundHandshake()

    def test_naive_honest_succeeds(self) -> None:
        outcome = tbp.NaiveHandshake.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
        )
        self.assertTrue(outcome.accepted)
        self.assertEqual(outcome.negotiated_suite, tbp.STRONG_SUITE)
        self.assertFalse(outcome.downgraded)

    def test_naive_fails_to_detect_mitm_downgrade(self) -> None:
        outcome = tbp.NaiveHandshake.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
            mitm_client_hello=tbp.downgrade_suite_mitm,
        )
        self.assertTrue(outcome.accepted)
        self.assertEqual(outcome.negotiated_suite, tbp.WEAK_SUITE)
        self.assertTrue(outcome.downgraded)
        self.assertEqual(outcome.client_offered, (tbp.STRONG_SUITE,))
        self.assertEqual(outcome.server_saw_offered, (tbp.WEAK_SUITE,))

    def test_bound_honest_succeeds(self) -> None:
        outcome = self.bound.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
        )
        self.assertTrue(outcome.accepted)
        self.assertEqual(outcome.negotiated_suite, tbp.STRONG_SUITE)
        self.assertFalse(outcome.downgraded)
        self.assertIsNotNone(outcome.client_transcript_hex)
        self.assertEqual(outcome.client_transcript_hex, outcome.server_transcript_hex)

    def test_bound_rejects_mitm_downgrade(self) -> None:
        outcome = self.bound.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
            mitm_client_hello=tbp.downgrade_suite_mitm,
        )
        self.assertFalse(outcome.accepted)
        self.assertIsNone(outcome.negotiated_suite)
        self.assertNotEqual(outcome.client_transcript_hex, outcome.server_transcript_hex)

    def test_bound_rejects_reordering(self) -> None:
        outcome = self.bound.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
            reorder_server_transcript=True,
        )
        self.assertFalse(outcome.accepted)
        self.assertIsNone(outcome.negotiated_suite)
        self.assertNotEqual(outcome.client_transcript_hex, outcome.server_transcript_hex)

    def test_bound_rejects_truncation(self) -> None:
        server_trunc = self.bound.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
            truncate_server_client_hello=True,
        )
        self.assertFalse(server_trunc.accepted)
        self.assertNotEqual(server_trunc.client_transcript_hex, server_trunc.server_transcript_hex)

        client_trunc = self.bound.run(
            psk=self.psk,
            client_offered=(tbp.STRONG_SUITE,),
            truncate_client_server_hello=True,
        )
        self.assertFalse(client_trunc.accepted)
        self.assertNotEqual(client_trunc.client_transcript_hex, client_trunc.server_transcript_hex)

    def test_delimiter_collision_resistance(self) -> None:
        t1 = tbp.RunningTranscript()
        t1.append_record("Msg", (("a", "ab"), ("b", "c")))

        t2 = tbp.RunningTranscript()
        t2.append_record("Msg", (("a", "a"), ("b", "bc")))
        self.assertNotEqual(t1.digest(), t2.digest())

        # List boundary vs. comma-joined single item
        t3 = tbp.RunningTranscript()
        t3.append_record("ClientHello", (("offered_suites", ("A", "B")),))

        t4 = tbp.RunningTranscript()
        t4.append_record("ClientHello", (("offered_suites", ("A,B",)),))
        self.assertNotEqual(t3.digest(), t4.digest())

    def test_domain_separation_changes_digest(self) -> None:
        t1 = tbp.RunningTranscript(domain="GC-TRANSCRIPT-V1")
        t2 = tbp.RunningTranscript(domain="GC-TRANSCRIPT-V2")
        msg = tbp.ClientHello("1.0", "n1", (tbp.STRONG_SUITE,))
        t1.append_client_hello(msg)
        t2.append_client_hello(msg)
        self.assertNotEqual(t1.digest(), t2.digest())

    def test_cli_json_output(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = tbp.main(["--json"])
        self.assertEqual(rc, 0)
        data = json.loads(stdout.getvalue())
        self.assertTrue(data["naive_mitm_downgrade"]["accepted"])
        self.assertTrue(data["naive_mitm_downgrade"]["downgraded"])
        self.assertFalse(data["bound_mitm_downgrade"]["accepted"])


if __name__ == "__main__":
    unittest.main()
