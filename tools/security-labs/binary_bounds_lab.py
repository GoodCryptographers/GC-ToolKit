#!/usr/bin/env python3
"""Synthetic binary bounds & TLV parser lab (Python 3.9+ stdlib only).

Compares a vulnerable TLV (Type-Length-Value) binary packet parser against a
hardened implementation:

- `parse_tlv_vulnerable(data, depth=0)`:
  Simulates C-style 16-bit unsigned integer wraparound (`(offset + length) & 0xFFFF`),
  unchecked out-of-bounds/backwards slicing, silently ignored trailing bytes,
  and unbounded recursion on nested container tags (`TAG_CONTAINER`).

- `parse_tlv_hardened(data, max_depth=8, max_records=64)`:
  Enforces arbitrary-precision integer bounds without wraparound, exact payload
  length validation, strict rejection of truncated headers or trailing bytes,
  container recursion depth caps, and global record-count caps via `TLVParseError`.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import List, Sequence, Tuple

HEADER_FORMAT = "!HH"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

TAG_RAW = 0x0001
TAG_CONTAINER = 0x00FF

DEFAULT_MAX_DEPTH = 8
DEFAULT_MAX_RECORDS = 64


class TLVParseError(ValueError):
    """Raised when a TLV packet violates framing, bounds, depth, or count rules."""


@dataclass(frozen=True)
class TLVRecord:
    """Decoded TLV record with optional nested child records."""

    tag: int
    length: int
    value: bytes
    children: Tuple["TLVRecord", ...] = ()


def encode_tlv(tag: int, value: bytes) -> bytes:
    """Encode a single TLV record using big-endian 16-bit tag and length fields."""
    if not (0 <= tag <= 0xFFFF):
        raise ValueError(f"tag out of 16-bit unsigned range: {tag}")
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError("value must be bytes or bytearray")
    if len(value) > 0xFFFF:
        raise ValueError(f"value length exceeds 16-bit unsigned range: {len(value)}")
    return struct.pack(HEADER_FORMAT, tag, len(value)) + bytes(value)


def encode_container(children: Sequence[bytes], tag: int = TAG_CONTAINER) -> bytes:
    """Encode a container TLV record wrapping serialized child TLV records."""
    body = b"".join(children)
    return encode_tlv(tag, body)


def parse_tlv_vulnerable(data: bytes, depth: int = 0) -> List[TLVRecord]:
    """Vulnerable TLV parser exhibiting integer wraparound, OOB slicing, and unbounded recursion.

    For educational demonstration only:
    - Computes ``(payload_start + length) & 0xFFFF`` (16-bit wraparound).
    - Slices ``data[payload_start:end]`` without verifying ``payload_start <= end <= len(data)``.
    - Silently stops if trailing bytes are shorter than a 4-byte header.
    - Recurses into ``TAG_CONTAINER`` payloads with no depth or record-count limit.
    """
    offset = 0
    records: List[TLVRecord] = []
    while offset + HEADER_SIZE <= len(data):
        tag, length = struct.unpack_from(HEADER_FORMAT, data, offset)
        payload_start = (offset + HEADER_SIZE) & 0xFFFF
        end = (payload_start + length) & 0xFFFF
        value = data[payload_start:end]
        children: Tuple[TLVRecord, ...] = ()
        if tag == TAG_CONTAINER:
            children = tuple(parse_tlv_vulnerable(value, depth + 1))
        records.append(TLVRecord(tag=tag, length=length, value=value, children=children))
        offset = end
    return records


def _parse_tlv_hardened_level(
    data: bytes,
    *,
    depth: int,
    max_depth: int,
    max_records: int,
    record_counter: List[int],
) -> List[TLVRecord]:
    offset = 0
    total_len = len(data)
    records: List[TLVRecord] = []

    while offset < total_len:
        if total_len - offset < HEADER_SIZE:
            raise TLVParseError(
                f"Truncated TLV header or trailing bytes at offset {offset} "
                f"(remaining={total_len - offset})"
            )

        tag, length = struct.unpack_from(HEADER_FORMAT, data, offset)
        payload_start = offset + HEADER_SIZE
        end = payload_start + length
        if end > total_len:
            raise TLVParseError(
                f"TLV payload length {length} at offset {offset} exceeds buffer size {total_len}"
            )

        record_counter[0] += 1
        if record_counter[0] > max_records:
            raise TLVParseError(f"TLV record count exceeds max_records={max_records}")

        value = data[payload_start:end]
        if len(value) != length:  # pragma: no cover - invariant check
            raise TLVParseError("TLV payload length mismatch")

        children: Tuple[TLVRecord, ...] = ()
        if tag == TAG_CONTAINER:
            if depth >= max_depth:
                raise TLVParseError(
                    f"TLV container nesting depth {depth + 1} exceeds max_depth={max_depth}"
                )
            children = tuple(
                _parse_tlv_hardened_level(
                    value,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_records=max_records,
                    record_counter=record_counter,
                )
            )

        records.append(TLVRecord(tag=tag, length=length, value=value, children=children))
        offset = end

    return records


def parse_tlv_hardened(
    data: bytes,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> List[TLVRecord]:
    """Hardened TLV parser with strict bounds, framing, depth, and record-count enforcement."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TLVParseError("data must be bytes-like")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("max_depth must be a non-negative integer")
    if isinstance(max_records, bool) or not isinstance(max_records, int) or max_records < 1:
        raise ValueError("max_records must be a positive integer")

    return _parse_tlv_hardened_level(
        bytes(data),
        depth=0,
        max_depth=max_depth,
        max_records=max_records,
        record_counter=[0],
    )
