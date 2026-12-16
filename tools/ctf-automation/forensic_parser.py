#!/usr/bin/env python3
"""Safe read-only forensic artifact parser (Python stdlib only).

Performs strictly non-destructive, zero-execution triage on local files:
- Magic-byte identification (ELF, Mach-O, PE, PNG, JPEG, PDF, ZIP, GZIP, SQLite3)
- Streaming SHA-256 and MD5 checksums
- Bounded printable ASCII string extraction (configurable max bytes & min length)
- Read-only ZIP archive inspection for Zip Slip path traversal and symlink entries
  (NEVER extracts or executes archive contents)
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
from typing import Dict, List, Optional, Sequence, Tuple
import zipfile

HASH_CHUNK_SIZE = 65536
DEFAULT_MIN_STRING_LENGTH = 4
DEFAULT_MAX_SCAN_BYTES = 1024 * 1024  # 1 MiB safety budget
DEFAULT_MAX_STRINGS = 500
DEFAULT_MAX_STRING_LENGTH = 256
ZIP_BOMB_RATIO_THRESHOLD = 100.0
ZIP_BOMB_MIN_UNCOMPRESSED_BYTES = 10 * 1024 * 1024  # 10 MiB
ZIP_BOMB_MAX_TOTAL_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O (32-bit big-endian)",
    b"\xce\xfa\xed\xfe": "Mach-O (32-bit little-endian)",
    b"\xfe\xed\xfa\xcf": "Mach-O (64-bit big-endian)",
    b"\xcf\xfa\xed\xfe": "Mach-O (64-bit little-endian)",
    b"\xca\xfe\xba\xbe": "Mach-O (Universal/Fat)",
    b"\xbe\xba\xfe\xca": "Mach-O (Universal/Fat byte-swapped)",
    b"\xca\xfe\xba\xbf": "Mach-O (Universal/Fat 64-bit)",
    b"\xbf\xba\xfe\xca": "Mach-O (Universal/Fat 64-bit byte-swapped)",
}

WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class StringExtractionResult:
    """Bounded printable ASCII string extraction summary."""

    strings: List[str]
    scanned_bytes: int
    truncated: bool
    min_length: int
    max_scan_bytes: int
    max_strings: int


@dataclass(frozen=True)
class ZipEntryFinding:
    """Single security finding on a ZIP entry name or metadata."""

    entry_name: str
    reasons: List[str]
    compressed_size: int
    uncompressed_size: int


@dataclass(frozen=True)
class ZipInspectionResult:
    """Read-only ZIP Zip Slip and metadata inspection report."""

    is_zip: bool
    entry_count: int
    safe: bool
    findings: List[ZipEntryFinding]
    error: Optional[str] = None


@dataclass(frozen=True)
class ForensicReport:
    """Complete read-only forensic triage report for a file."""

    path: str
    size_bytes: int
    file_type: str
    file_type_detail: str
    sha256: str
    md5: str
    strings_summary: StringExtractionResult
    zip_inspection: Optional[ZipInspectionResult]


def identify_magic_bytes(header: bytes, full_file_path: Optional[Path] = None) -> Tuple[str, str]:
    """Identify common binary/document/archive formats from leading magic bytes.

    Returns (canonical_type, detail_description).
    """
    if header.startswith(b"\x7fELF"):
        return "ELF", "ELF executable/object"
    if len(header) >= 4 and header[:4] in MACHO_MAGICS:
        return "Mach-O", MACHO_MAGICS[header[:4]]
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG", "PNG image"
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG", "JPEG image"
    if header.startswith(b"%PDF-"):
        return "PDF", "PDF document"
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP", "ZIP archive"
    if header.startswith(b"\x1f\x8b"):
        return "GZIP", "GZIP compressed stream"
    if header.startswith(b"SQLite format 3\x00"):
        return "SQLite3", "SQLite 3 database"
    if header.startswith(b"MZ"):
        # Check PE signature at e_lfanew if safely readable and bounded
        if len(header) >= 64:
            e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
            if e_lfanew <= len(header) - 4 and header[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                return "PE", "PE/COFF Windows executable"
            if full_file_path is not None and 0 < e_lfanew <= 1024 * 1024:
                try:
                    with full_file_path.open("rb") as fh:
                        fh.seek(e_lfanew)
                        if fh.read(4) == b"PE\x00\x00":
                            return "PE", "PE/COFF Windows executable"
                except OSError:
                    pass
        return "PE", "DOS/PE MZ executable header"
    return "UNKNOWN", "Unrecognized magic bytes"


def compute_checksums(path: Path) -> Dict[str, str]:
    """Compute SHA-256 and MD5 checksums via bounded streaming reads."""
    sha256_hasher = hashlib.sha256()
    md5_hasher = hashlib.md5()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            sha256_hasher.update(chunk)
            md5_hasher.update(chunk)
    return {
        "sha256": sha256_hasher.hexdigest(),
        "md5": md5_hasher.hexdigest(),
    }


def extract_ascii_strings(
    path: Path,
    *,
    min_length: int = DEFAULT_MIN_STRING_LENGTH,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    max_strings: int = DEFAULT_MAX_STRINGS,
    max_string_length: int = DEFAULT_MAX_STRING_LENGTH,
) -> StringExtractionResult:
    """Extract printable ASCII strings with strict memory and byte-scan bounds."""
    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    if max_scan_bytes < 0:
        raise ValueError("max_scan_bytes must be >= 0")
    if max_strings < 0:
        raise ValueError("max_strings must be >= 0")

    file_size = path.stat().st_size
    bytes_to_read = min(file_size, max_scan_bytes)
    truncated = file_size > max_scan_bytes

    strings: List[str] = []
    current = bytearray()
    scanned = 0

    with path.open("rb") as fh:
        while scanned < bytes_to_read:
            read_len = min(HASH_CHUNK_SIZE, bytes_to_read - scanned)
            chunk = fh.read(read_len)
            if not chunk:
                break
            scanned += len(chunk)
            for byte in chunk:
                if 0x20 <= byte <= 0x7E:
                    if len(current) < max_string_length:
                        current.append(byte)
                else:
                    if len(current) >= min_length:
                        if len(strings) < max_strings:
                            strings.append(current.decode("ascii"))
                        else:
                            truncated = True
                            current.clear()
                            break
                    current.clear()
            if len(strings) >= max_strings:
                truncated = truncated or scanned < file_size
                break

    if len(current) >= min_length:
        if len(strings) < max_strings:
            strings.append(current.decode("ascii"))
        else:
            truncated = True

    return StringExtractionResult(
        strings=strings,
        scanned_bytes=scanned,
        truncated=truncated,
        min_length=min_length,
        max_scan_bytes=max_scan_bytes,
        max_strings=max_strings,
    )


def check_zip_entry_name(entry_name: str, external_attr: int = 0) -> List[str]:
    """Return list of Zip Slip / path-safety violations for a single ZIP entry."""
    reasons: List[str] = []
    if "\x00" in entry_name:
        reasons.append("null_byte_in_name")
    if entry_name.startswith("/") or entry_name.startswith("\\"):
        reasons.append("absolute_path")
    if WINDOWS_DRIVE_RE.match(entry_name):
        reasons.append("windows_drive_path")
    if "\\" in entry_name:
        reasons.append("backslash_separator")

    normalized_parts = re.split(r"[/\\]", entry_name)
    if ".." in normalized_parts:
        reasons.append("parent_directory_traversal")

    # Also verify pure-POSIX collapse never escapes relative root
    posix_parts = PurePosixPath(entry_name.replace("\\", "/")).parts
    if ".." in posix_parts and "parent_directory_traversal" not in reasons:
        reasons.append("parent_directory_traversal")

    # Unix symlink check from upper 16 bits of external_attr
    unix_mode = (external_attr >> 16) & 0xFFFF
    if unix_mode and stat.S_ISLNK(unix_mode):
        reasons.append("symlink_entry")

    return reasons


def inspect_zip_safety(path: Path, expected_zip: bool = False) -> ZipInspectionResult:
    """Read-only inspection of ZIP entries for Zip Slip and suspicious metadata.

    Never calls extract(), extractall(), or reads decompressed entry payloads.
    """
    zip_path = Path(path)
    if not zip_path.is_file():
        raise FileNotFoundError(f"Artifact does not exist or is not a regular file: {zip_path}")

    if not zipfile.is_zipfile(zip_path):
        if expected_zip:
            return ZipInspectionResult(
                is_zip=False,
                entry_count=0,
                safe=False,
                findings=[],
                error="Truncated or invalid ZIP structure",
            )
        return ZipInspectionResult(
            is_zip=False,
            entry_count=0,
            safe=True,
            findings=[],
        )

    findings: List[ZipEntryFinding] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            total_uncompressed_bytes = 0
            total_compressed_bytes = 0
            for info in infos:
                total_uncompressed_bytes += info.file_size
                total_compressed_bytes += info.compress_size
                # Check orig_filename because zipfile truncates info.filename at NUL bytes.
                raw_name = getattr(info, "orig_filename", None) or info.filename
                reasons = check_zip_entry_name(raw_name, info.external_attr)
                if info.filename != raw_name:
                    for reason in check_zip_entry_name(info.filename, info.external_attr):
                        if reason not in reasons:
                            reasons.append(reason)
                if info.file_size >= ZIP_BOMB_MIN_UNCOMPRESSED_BYTES and info.compress_size == 0:
                    reasons.append("spoofed_zero_compressed_size")
                elif (
                    info.file_size >= ZIP_BOMB_MIN_UNCOMPRESSED_BYTES
                    and info.compress_size > 0
                    and (info.file_size / info.compress_size) >= ZIP_BOMB_RATIO_THRESHOLD
                ):
                    reasons.append("high_compression_ratio")
                if reasons:
                    findings.append(
                        ZipEntryFinding(
                            entry_name=raw_name,
                            reasons=reasons,
                            compressed_size=info.compress_size,
                            uncompressed_size=info.file_size,
                        )
                    )
            if total_uncompressed_bytes > ZIP_BOMB_MAX_TOTAL_UNCOMPRESSED_BYTES:
                findings.append(
                    ZipEntryFinding(
                        entry_name="<archive>",
                        reasons=["aggregate_uncompressed_size_exceeded"],
                        compressed_size=total_compressed_bytes,
                        uncompressed_size=total_uncompressed_bytes,
                    )
                )
            return ZipInspectionResult(
                is_zip=True,
                entry_count=len(infos),
                safe=len(findings) == 0,
                findings=findings,
            )
    except zipfile.BadZipFile as exc:
        return ZipInspectionResult(
            is_zip=False,
            entry_count=0,
            safe=False,
            findings=[],
            error=f"Malformed ZIP archive: {exc}",
        )


def analyze_artifact(
    path: Path,
    *,
    min_string_length: int = DEFAULT_MIN_STRING_LENGTH,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    max_strings: int = DEFAULT_MAX_STRINGS,
) -> ForensicReport:
    """Perform complete safe read-only triage on a local artifact."""
    artifact_path = Path(path)
    if not artifact_path.is_file():
        raise FileNotFoundError(f"Artifact does not exist or is not a regular file: {artifact_path}")

    size_bytes = artifact_path.stat().st_size
    with artifact_path.open("rb") as fh:
        header = fh.read(512)

    file_type, file_type_detail = identify_magic_bytes(header, full_file_path=artifact_path)
    checksums = compute_checksums(artifact_path)
    strings_summary = extract_ascii_strings(
        artifact_path,
        min_length=min_string_length,
        max_scan_bytes=max_scan_bytes,
        max_strings=max_strings,
    )

    zip_inspection: Optional[ZipInspectionResult] = None
    if file_type == "ZIP" or zipfile.is_zipfile(artifact_path):
        zip_inspection = inspect_zip_safety(
            artifact_path,
            expected_zip=(file_type == "ZIP"),
        )

    return ForensicReport(
        path=str(artifact_path),
        size_bytes=size_bytes,
        file_type=file_type,
        file_type_detail=file_type_detail,
        sha256=checksums["sha256"],
        md5=checksums["md5"],
        strings_summary=strings_summary,
        zip_inspection=zip_inspection,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safe read-only forensic artifact triage (magic bytes, hashes, bounded strings, Zip Slip check)."
    )
    parser.add_argument("artifact", help="Path to the artifact file to inspect.")
    parser.add_argument(
        "--min-len",
        type=int,
        default=DEFAULT_MIN_STRING_LENGTH,
        help="Minimum printable ASCII string length (default: 4).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_SCAN_BYTES,
        help="Maximum bytes to scan for ASCII strings (default: 1048576).",
    )
    parser.add_argument(
        "--max-strings",
        type=int,
        default=DEFAULT_MAX_STRINGS,
        help="Maximum number of ASCII strings to collect (default: 500).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)

    try:
        report = analyze_artifact(
            Path(args.artifact),
            min_string_length=args.min_len,
            max_scan_bytes=args.max_bytes,
            max_strings=args.max_strings,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json_output:
        print(json.dumps(asdict(report), indent=2))
    else:
        print(f"File:    {report.path}")
        print(f"Size:    {report.size_bytes} bytes")
        print(f"Type:    {report.file_type} ({report.file_type_detail})")
        print(f"SHA-256: {report.sha256}")
        print(f"MD5:     {report.md5}")
        print(
            f"Strings: {len(report.strings_summary.strings)} extracted "
            f"(scanned {report.strings_summary.scanned_bytes} bytes, "
            f"truncated={report.strings_summary.truncated})"
        )
        if report.zip_inspection is not None:
            zi = report.zip_inspection
            print(
                f"ZIP:     entries={zi.entry_count}, safe={zi.safe}, "
                f"findings={len(zi.findings)}"
            )
            for finding in zi.findings:
                print(f"  [!] {finding.entry_name!r}: {', '.join(finding.reasons)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
