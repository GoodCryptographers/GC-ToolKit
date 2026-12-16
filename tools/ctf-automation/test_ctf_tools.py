"""Unit tests for challenge_scaffold.py and forensic_parser.py."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import challenge_scaffold as scaffolder
import forensic_parser as parser


class TestChallengeScaffold(unittest.TestCase):
    def test_scaffold_creates_workspace_and_populates_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            res = scaffolder.scaffold_challenge(
                base_dir=base,
                event="picoctf-2026",
                challenge="rsa-padding",
                category="crypto",
                difficulty="medium",
                challenge_date="2026-04-01",
                publication_date="2026-04-15",
                authors="GC-01",
            )
            ws = Path(res.workspace_dir)
            self.assertTrue(ws.is_dir())
            self.assertTrue((ws / "artifacts").is_dir())
            self.assertTrue((ws / "scripts").is_dir())

            notes = Path(res.notes_path).read_text(encoding="utf-8")
            self.assertIn("# picoctf-2026 — rsa-padding", notes)
            self.assertIn("- **Event:** picoctf-2026", notes)
            self.assertIn("- **Category:** crypto", notes)
            self.assertIn("- **Difficulty (if provided):** medium", notes)
            self.assertIn("- **Date:** 2026-04-01", notes)
            self.assertIn("- **Publication permitted from:** 2026-04-15", notes)
            self.assertIn("- **Author(s):** GC-01", notes)
            self.assertIn("## Reproducibility", notes)

    def test_scaffold_refuses_overwrite_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scaffolder.scaffold_challenge(base, "event1", "chal1")
            with self.assertRaises(FileExistsError):
                scaffolder.scaffold_challenge(base, "event1", "chal1")
            # Succeeds when force=True
            res = scaffolder.scaffold_challenge(base, "event1", "chal1", force=True)
            self.assertTrue(Path(res.notes_path).is_file())

    def test_slug_rejects_path_traversal_and_unsafe_inputs(self) -> None:
        bad_slugs = [
            "",
            "   ",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            ".hidden",
            "foo..bar",
            "bad\x00slug",
            "space slug",
            "a" * 65,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for bad in bad_slugs:
                with self.subTest(slug=bad):
                    with self.assertRaises(scaffolder.InvalidSlugError):
                        scaffolder.scaffold_challenge(base, bad, "valid")
                    with self.assertRaises(scaffolder.InvalidSlugError):
                        scaffolder.scaffold_challenge(base, "valid", bad)


class TestForensicParser(unittest.TestCase):
    def test_magic_byte_identification_all_formats(self) -> None:
        # Construct valid minimal PE header with e_lfanew = 0x40 and PE\0\0
        pe_header = bytearray(b"MZ" + b"\x00" * 0x3A)
        pe_header += struct.pack("<I", 0x40)
        pe_header += b"PE\x00\x00"

        samples = {
            "ELF": b"\x7fELF\x02\x01\x01\x00",
            "Mach-O": b"\xcf\xfa\xed\xfe\x07\x00\x00\x01",
            "PE": bytes(pe_header),
            "PNG": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
            "JPEG": b"\xff\xd8\xff\xe0\x00\x10JFIF",
            "PDF": b"%PDF-1.7\n%binary",
            "ZIP": b"PK\x03\x04\x14\x00\x00\x00",
            "GZIP": b"\x1f\x8b\x08\x00\x00\x00\x00\x00",
            "SQLite3": b"SQLite format 3\x00\x10\x00",
            "UNKNOWN": b"plain text without magic header",
        }
        for expected_type, blob in samples.items():
            with self.subTest(expected_type=expected_type):
                detected, _ = parser.identify_magic_bytes(blob)
                self.assertEqual(detected, expected_type)

    def test_checksums_and_bounded_ascii_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "sample.bin"
            payload = (
                b"\x7fELF"
                + b"\x00\x01"
                + b"VISIBLE_STRING_ONE"
                + b"\x00\xff\xfe"
                + b"abc"  # shorter than min_length=4
                + b"\x00"
                + b"SECOND_TOKEN_1234"
                + b"\x00"
                + (b"Z" * 100)
                + b"\x00"
                + b"BEYOND_BUDGET_SECRET"
            )
            artifact.write_bytes(payload)

            report = parser.analyze_artifact(
                artifact,
                min_string_length=4,
                max_scan_bytes=64,
                max_strings=10,
            )
            self.assertEqual(report.file_type, "ELF")
            self.assertEqual(report.sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(report.md5, hashlib.md5(payload).hexdigest())
            self.assertTrue(report.strings_summary.truncated)
            self.assertEqual(report.strings_summary.scanned_bytes, 64)
            self.assertIn("VISIBLE_STRING_ONE", report.strings_summary.strings)
            self.assertIn("SECOND_TOKEN_1234", report.strings_summary.strings)
            self.assertNotIn("abc", report.strings_summary.strings)
            self.assertNotIn("BEYOND_BUDGET_SECRET", report.strings_summary.strings)

    def test_zip_slip_and_symlink_detection_without_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            evil_zip = tmp_path / "adversarial.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("safe/readme.txt", "hello")
                zf.writestr("../escape.txt", "evil")
                zf.writestr("/etc/passwd", "root:x:0:0")
                zf.writestr("nested/../../double.txt", "evil2")
                zf.writestr("C:\\Windows\\win.ini", "win")
                zf.writestr("sub\\..\\backslash.txt", "bs")
                # Craft a Unix symlink entry (S_IFLNK = 0o120000)
                sym_info = zipfile.ZipInfo("link_to_secret")
                sym_info.create_system = 3  # Unix
                sym_info.external_attr = (0o120777 << 16)
                zf.writestr(sym_info, "/etc/shadow")

            report = parser.analyze_artifact(evil_zip)
            self.assertEqual(report.file_type, "ZIP")
            self.assertIsNotNone(report.zip_inspection)
            zi = report.zip_inspection
            assert zi is not None
            self.assertTrue(zi.is_zip)
            self.assertFalse(zi.safe)
            self.assertEqual(zi.entry_count, 7)

            findings_by_name = {f.entry_name: f.reasons for f in zi.findings}
            self.assertNotIn("safe/readme.txt", findings_by_name)
            self.assertIn("parent_directory_traversal", findings_by_name["../escape.txt"])
            self.assertIn("absolute_path", findings_by_name["/etc/passwd"])
            self.assertIn("parent_directory_traversal", findings_by_name["nested/../../double.txt"])
            self.assertIn("windows_drive_path", findings_by_name["C:\\Windows\\win.ini"])
            self.assertIn("parent_directory_traversal", findings_by_name["sub\\..\\backslash.txt"])
            self.assertIn("symlink_entry", findings_by_name["link_to_secret"])

            # Verify zero files were extracted into tmp_path
            self.assertEqual(list(tmp_path.iterdir()), [evil_zip])

    def test_safe_zip_and_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            safe_zip = Path(tmp) / "clean.zip"
            with zipfile.ZipFile(safe_zip, "w") as zf:
                zf.writestr("notes/info.txt", "clean content")
                zf.writestr("data/sample.json", '{"ok": true}')

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = parser.main([str(safe_zip), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["file_type"], "ZIP")
            self.assertTrue(payload["zip_inspection"]["safe"])
            self.assertEqual(payload["zip_inspection"]["entry_count"], 2)

    def test_truncated_zip_magic_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            truncated = tmp_path / "truncated.zip"
            truncated.write_bytes(b"PK\x03\x04\x14\x00\x00\x00corrupt-without-eocd")

            report = parser.analyze_artifact(truncated)
            self.assertEqual(report.file_type, "ZIP")
            zi = report.zip_inspection
            assert zi is not None
            self.assertFalse(zi.is_zip)
            self.assertFalse(zi.safe)
            self.assertEqual(zi.error, "Truncated or invalid ZIP structure")

            non_zip = tmp_path / "plain.txt"
            non_zip.write_text("not a zip", encoding="utf-8")
            plain_zi = parser.inspect_zip_safety(non_zip)
            self.assertFalse(plain_zi.is_zip)
            self.assertTrue(plain_zi.safe)
            self.assertIsNone(plain_zi.error)

    def test_spoofed_zero_compress_size_flagged_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spoofed_zip = Path(tmp) / "spoofed_zero.zip"
            with zipfile.ZipFile(spoofed_zip, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("bomb.bin", b"A")

            raw = bytearray(spoofed_zip.read_bytes())
            cd_idx = raw.index(b"PK\x01\x02")
            # Central Directory header offsets: compress_size @ +20 (4B), file_size @ +24 (4B)
            struct.pack_into("<II", raw, cd_idx + 20, 0, 12 * 1024 * 1024)
            spoofed_zip.write_bytes(bytes(raw))

            report = parser.analyze_artifact(spoofed_zip)
            zi = report.zip_inspection
            assert zi is not None
            self.assertTrue(zi.is_zip)
            self.assertFalse(zi.safe)
            findings_by_name = {f.entry_name: f.reasons for f in zi.findings}
            self.assertIn("spoofed_zero_compressed_size", findings_by_name["bomb.bin"])

    def test_aggregate_uncompressed_size_exceedance_flagged_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agg_zip = Path(tmp) / "aggregate_bomb.zip"
            chunk = b"\x00" * (9 * 1024 * 1024)  # 9 MiB (< 10 MiB per-entry threshold)
            with zipfile.ZipFile(agg_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for idx in range(12):  # 12 * 9 MiB = 108 MiB (> 100 MiB aggregate limit)
                    zf.writestr(f"chunk_{idx:02d}.bin", chunk)

            report = parser.analyze_artifact(agg_zip)
            zi = report.zip_inspection
            assert zi is not None
            self.assertTrue(zi.is_zip)
            self.assertFalse(zi.safe)
            self.assertEqual(zi.entry_count, 12)
            findings_by_name = {f.entry_name: f.reasons for f in zi.findings}
            self.assertEqual(list(findings_by_name.keys()), ["<archive>"])
            self.assertIn("aggregate_uncompressed_size_exceeded", findings_by_name["<archive>"])

    def test_empty_and_one_byte_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            empty_file = tmp_path / "empty.bin"
            empty_file.write_bytes(b"")
            empty_report = parser.analyze_artifact(empty_file)
            self.assertEqual(empty_report.size_bytes, 0)
            self.assertEqual(empty_report.file_type, "UNKNOWN")
            self.assertEqual(empty_report.sha256, hashlib.sha256(b"").hexdigest())
            self.assertEqual(empty_report.md5, hashlib.md5(b"").hexdigest())
            self.assertEqual(empty_report.strings_summary.strings, [])
            self.assertEqual(empty_report.strings_summary.scanned_bytes, 0)
            self.assertFalse(empty_report.strings_summary.truncated)
            self.assertIsNone(empty_report.zip_inspection)

            one_byte_bin = tmp_path / "one_byte_bin.bin"
            one_byte_bin.write_bytes(b"\x7f")
            bin_report = parser.analyze_artifact(one_byte_bin)
            self.assertEqual(bin_report.size_bytes, 1)
            self.assertEqual(bin_report.file_type, "UNKNOWN")
            self.assertEqual(bin_report.sha256, hashlib.sha256(b"\x7f").hexdigest())
            self.assertEqual(bin_report.strings_summary.strings, [])
            self.assertEqual(bin_report.strings_summary.scanned_bytes, 1)
            self.assertFalse(bin_report.strings_summary.truncated)

            one_byte_ascii = tmp_path / "one_byte_ascii.txt"
            one_byte_ascii.write_bytes(b"A")
            ascii_default = parser.analyze_artifact(one_byte_ascii)
            self.assertEqual(ascii_default.strings_summary.strings, [])
            ascii_min1 = parser.analyze_artifact(one_byte_ascii, min_string_length=1)
            self.assertEqual(ascii_min1.strings_summary.strings, ["A"])

    def test_elf_png_pdf_gzip_magic_headers_end_to_end(self) -> None:
        magic_cases = [
            ("sample.elf", b"\x7fELF", "ELF"),
            ("sample.png", b"\x89PNG\r\n\x1a\n", "PNG"),
            ("sample.pdf", b"%PDF-", "PDF"),
            ("sample.gz", b"\x1f\x8b", "GZIP"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for filename, header, expected_type in magic_cases:
                with self.subTest(expected_type=expected_type):
                    fpath = tmp_path / filename
                    fpath.write_bytes(header)
                    report = parser.analyze_artifact(fpath)
                    self.assertEqual(report.file_type, expected_type)
                    self.assertEqual(report.size_bytes, len(header))
                    self.assertIsNone(report.zip_inspection)

            # Near-miss truncated headers must remain UNKNOWN
            for truncated in (b"\x7fEL", b"\x89PNG\r\n\x1a", b"%PDF", b"\x1f"):
                detected, _ = parser.identify_magic_bytes(truncated)
                self.assertEqual(detected, "UNKNOWN")

    def test_zip_null_byte_in_entry_name_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            null_zip = tmp_path / "null_byte_entry.zip"
            with zipfile.ZipFile(null_zip, "w") as zf:
                zf.writestr("clean.txt", b"ok")
                info_nul = zipfile.ZipInfo("placeholder_a")
                info_nul.filename = "evil\x00.txt"
                zf.writestr(info_nul, b"payload_a")

                info_combo = zipfile.ZipInfo("placeholder_b")
                info_combo.filename = "safe\x00/../escape.txt"
                zf.writestr(info_combo, b"payload_b")

            report = parser.analyze_artifact(null_zip)
            self.assertEqual(report.file_type, "ZIP")
            zi = report.zip_inspection
            assert zi is not None
            self.assertTrue(zi.is_zip)
            self.assertFalse(zi.safe)
            self.assertEqual(zi.entry_count, 3)

            findings_by_name = {f.entry_name: f.reasons for f in zi.findings}
            self.assertNotIn("clean.txt", findings_by_name)
            self.assertIn("null_byte_in_name", findings_by_name["evil\x00.txt"])
            self.assertIn("null_byte_in_name", findings_by_name["safe\x00/../escape.txt"])
            self.assertIn(
                "parent_directory_traversal",
                findings_by_name["safe\x00/../escape.txt"],
            )
            self.assertEqual(list(tmp_path.iterdir()), [null_zip])

    def test_missing_and_non_regular_files_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing = tmp_path / "does_not_exist.bin"

            with self.assertRaises(FileNotFoundError):
                parser.analyze_artifact(missing)
            with self.assertRaises(FileNotFoundError):
                parser.inspect_zip_safety(missing)
            with self.assertRaises(FileNotFoundError):
                parser.analyze_artifact(tmp_path)

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = parser.main([str(missing)])
            self.assertEqual(rc, 1)
            self.assertIn("Error:", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
