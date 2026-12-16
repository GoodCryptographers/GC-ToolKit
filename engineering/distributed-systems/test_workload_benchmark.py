#!/usr/bin/env python3
"""Unit tests for GC-04 workload_benchmark.py (stdlib unittest only)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import threading
import unittest

import workload_benchmark as wb


SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "workload_benchmark.py"


class TestBinaryFraming(unittest.TestCase):
    """Verify length-prefixed binary framing round-trip, validation, and size savings."""

    def test_round_trip_ascii_and_unicode(self) -> None:
        samples = [
            wb.TaskEnvelope(
                task_id="tsk-000001-deadbeef",
                tenant="tenant-alpha",
                operation="hash_verify",
                priority=0,
                created_ns=1_765_700_000_000_000_001,
                payload="alpha-payload-0123456789",
                retries=0,
                trace_flags=0,
            ),
            wb.TaskEnvelope(
                task_id="tsk-000002-cafebabe",
                tenant="tenant-omega-λ",
                operation="audit_flush",
                priority=3,
                created_ns=1_765_700_999_123_456_789,
                payload="utf8-payload-✓-🔐-ключ-データ",
                retries=5,
                trace_flags=255,
            ),
        ]
        for env in samples:
            frame = wb.encode_binary(env)
            decoded = wb.decode_binary(frame)
            self.assertEqual(decoded, env)

    def test_rejects_corrupt_or_truncated_frames(self) -> None:
        env = wb.generate_envelopes(count=1, seed=42)[0]
        valid = wb.encode_binary(env)

        with self.assertRaises(ValueError):
            wb.decode_binary(valid[:3])
        with self.assertRaises(ValueError):
            wb.decode_binary(valid[:-1])
        with self.assertRaises(ValueError):
            wb.decode_binary(valid + b"\x00")

        bad_magic = valid[:4] + b"XX" + valid[6:]
        with self.assertRaises(ValueError):
            wb.decode_binary(bad_magic)

        bad_version = valid[:6] + b"\x99" + valid[7:]
        with self.assertRaises(ValueError):
            wb.decode_binary(bad_version)

    def test_binary_saves_wire_bytes_over_json(self) -> None:
        envelopes = wb.generate_envelopes(count=150, seed=20261214)
        comparison = wb.run_serialization_benchmark(envelopes)
        self.assertLess(
            comparison.binary_result.total_wire_bytes,
            comparison.json_result.total_wire_bytes,
        )
        self.assertGreater(comparison.wire_bytes_saved, 0)
        self.assertGreater(comparison.wire_size_reduction_pct, 25.0)


class TestSeededReproducibility(unittest.TestCase):
    """Verify deterministic seeded generation and reproducible benchmark metadata."""

    def test_envelopes_are_deterministic_for_seed(self) -> None:
        first = wb.generate_envelopes(count=100, seed=20261214)
        second = wb.generate_envelopes(count=100, seed=20261214)
        different = wb.generate_envelopes(count=100, seed=99999)

        self.assertEqual(first, second)
        self.assertNotEqual(first, different)

    def test_serialization_byte_totals_reproduce_exactly(self) -> None:
        run_a = wb.run_benchmark(count=120, seed=777, maxsize=16)
        run_b = wb.run_benchmark(count=120, seed=777, maxsize=16)

        self.assertEqual(run_a["metadata"]["count"], run_b["metadata"]["count"])
        self.assertEqual(run_a["metadata"]["seed"], run_b["metadata"]["seed"])
        self.assertEqual(
            run_a["serialization"]["json"]["total_wire_bytes"],
            run_b["serialization"]["json"]["total_wire_bytes"],
        )
        self.assertEqual(
            run_a["serialization"]["binary_framed"]["total_wire_bytes"],
            run_b["serialization"]["binary_framed"]["total_wire_bytes"],
        )
        self.assertEqual(
            run_a["queueing"]["burst_count"],
            run_b["queueing"]["burst_count"],
        )


class TestBoundedQueueInvariant(unittest.TestCase):
    """Verify bounded queue depth never exceeds maxsize and backpressure accounts all items."""

    def test_bounded_queue_never_exceeds_maxsize(self) -> None:
        envelopes = wb.generate_envelopes(count=250, seed=20261214)
        frames = [wb.encode_binary(env) for env in envelopes]
        maxsize = 8
        comparison = wb.run_queue_benchmark(
            frames=frames,
            seed=20261214,
            maxsize=maxsize,
            consumer_service_s=0.0002,
            inter_burst_pause_s=0.002,
        )

        self.assertTrue(comparison.bounded.bounded_invariant_held)
        self.assertLessEqual(comparison.bounded.max_queue_depth, maxsize)
        self.assertEqual(
            comparison.bounded.completed_count + comparison.bounded.shed_count,
            comparison.bounded.submitted_count,
        )
        self.assertGreater(comparison.bounded.shed_count, 0)

        self.assertEqual(comparison.unbounded.completed_count, 250)
        self.assertEqual(comparison.unbounded.shed_count, 0)
        self.assertGreater(comparison.unbounded.max_queue_depth, maxsize)

    def test_tight_capacity_concurrent_stress_invariant(self) -> None:
        envelopes = wb.generate_envelopes(count=600, seed=20261215)
        frames = [wb.encode_binary(env) for env in envelopes]
        queue_maxsize = 2

        for run_idx in range(15):
            with self.subTest(run_idx=run_idx):
                res = wb._run_single_queue_mode(
                    mode="bounded-stress",
                    maxsize=queue_maxsize,
                    frames=frames,
                    burst_schedule=[len(frames)],
                    consumer_service_s=0.0,
                    inter_burst_pause_s=0.0,
                    num_producers=4,
                    num_consumers=4,
                )
                self.assertTrue(res.bounded_invariant_held)
                self.assertLessEqual(res.max_queue_depth, queue_maxsize)
                self.assertEqual(res.completed_count + res.shed_count, res.submitted_count)
                self.assertEqual(res.submitted_count, len(frames))


class TestCLIExecution(unittest.TestCase):
    """Verify CLI execution with --json and --markdown output modes."""

    def test_cli_json_output(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--count",
                "100",
                "--seed",
                "20261214",
                "--maxsize",
                "16",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["metadata"]["count"], 100)
        self.assertEqual(payload["metadata"]["seed"], 20261214)
        self.assertEqual(payload["metadata"]["bounded_maxsize"], 16)
        self.assertTrue(payload["queueing"]["bounded"]["bounded_invariant_held"])
        self.assertLessEqual(payload["queueing"]["bounded"]["max_queue_depth"], 16)

    def test_cli_markdown_output(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--count",
                "100",
                "--seed",
                "20261214",
                "--markdown",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("# GC-04 Distributed Workload Benchmark Results", proc.stdout)
        self.assertIn("## 1. Serialization Comparison", proc.stdout)
        self.assertIn("## 2. Queueing & Backpressure Comparison", proc.stdout)
        self.assertNotIn("**Profile:**", proc.stdout)

    def test_cli_omitted_profile_preserves_default_metadata_shape(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--count",
                "50",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertNotIn("profile", payload["metadata"])
        self.assertEqual(payload["metadata"]["seed"], wb.DEFAULT_SEED)
        self.assertEqual(payload["metadata"]["bounded_maxsize"], wb.DEFAULT_MAXSIZE)


class TestNamedProfiles(unittest.TestCase):
    """Verify named seeded benchmark profiles, clean shutdown, and bounded invariants."""

    EXPECTED_PROFILES = (
        "balanced",
        "bursty_shed",
        "tight_backpressure",
        "high_fanout",
    )

    def test_profiles_registry_contains_expected_names(self) -> None:
        self.assertEqual(set(wb.PROFILES.keys()), set(self.EXPECTED_PROFILES))
        with self.assertRaises(ValueError):
            wb.run_benchmark(profile="nonexistent_profile")

    def test_all_profiles_are_reproducible_bounded_and_clean_shutdown(self) -> None:
        baseline_threads = threading.active_count()
        for name in self.EXPECTED_PROFILES:
            with self.subTest(profile=name):
                run_a = wb.run_benchmark(profile=name)
                run_b = wb.run_benchmark(profile=name)

                self.assertEqual(run_a["metadata"]["profile"], name)
                self.assertEqual(run_a["metadata"]["count"], run_b["metadata"]["count"])
                self.assertEqual(run_a["metadata"]["seed"], run_b["metadata"]["seed"])
                self.assertEqual(
                    run_a["metadata"]["bounded_maxsize"],
                    run_b["metadata"]["bounded_maxsize"],
                )
                self.assertEqual(
                    run_a["serialization"]["json"]["total_wire_bytes"],
                    run_b["serialization"]["json"]["total_wire_bytes"],
                )
                self.assertEqual(
                    run_a["serialization"]["binary_framed"]["total_wire_bytes"],
                    run_b["serialization"]["binary_framed"]["total_wire_bytes"],
                )
                self.assertEqual(
                    run_a["queueing"]["burst_count"],
                    run_b["queueing"]["burst_count"],
                )

                for mode_key in ("unbounded", "bounded"):
                    mode_res = run_a["queueing"][mode_key]
                    self.assertTrue(mode_res["bounded_invariant_held"])
                    self.assertEqual(
                        mode_res["completed_count"] + mode_res["shed_count"],
                        mode_res["submitted_count"],
                    )
                    self.assertEqual(
                        mode_res["submitted_count"],
                        run_a["metadata"]["count"],
                    )

                bounded = run_a["queueing"]["bounded"]
                self.assertLessEqual(
                    bounded["max_queue_depth"],
                    run_a["metadata"]["bounded_maxsize"],
                )

                if name in ("bursty_shed", "tight_backpressure"):
                    self.assertGreater(bounded["shed_count"], 0)
                if name == "high_fanout":
                    self.assertEqual(run_a["metadata"]["num_producers"], 4)
                    self.assertEqual(run_a["metadata"]["num_consumers"], 4)

        self.assertEqual(threading.active_count(), baseline_threads)

    def test_cli_profile_json_and_override(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--profile",
                "tight_backpressure",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["metadata"]["profile"], "tight_backpressure")
        self.assertEqual(payload["metadata"]["bounded_maxsize"], 4)
        self.assertTrue(payload["queueing"]["bounded"]["bounded_invariant_held"])
        self.assertLessEqual(payload["queueing"]["bounded"]["max_queue_depth"], 4)

        override_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--profile",
                "high_fanout",
                "--count",
                "80",
                "--seed",
                "12345",
                "--markdown",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(override_proc.returncode, 0, msg=override_proc.stderr)
        self.assertIn("**Profile:** `high_fanout`", override_proc.stdout)
        self.assertIn("**Count:** 80 envelopes", override_proc.stdout)
        self.assertIn("**Seed:** `12345`", override_proc.stdout)


if __name__ == "__main__":
    unittest.main()
