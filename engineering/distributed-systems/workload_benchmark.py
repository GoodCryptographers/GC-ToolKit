#!/usr/bin/env python3
"""Reproducible distributed-workload benchmark for serialization and queueing.

Compares:
1. Serialization: compact canonical JSON vs. length-prefixed binary framing
   (struct.pack + UTF-8) over N deterministic seeded TaskEnvelope messages.
2. Queueing & backpressure: unbounded vs. bounded single-lock Condition + deque
   buffer under a deterministic bursty producer and fixed-rate consumer.

Uses Python 3.9+ standard library only (zero external dependencies).
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import asdict, dataclass
import json
import platform
import random
import struct
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple


BINARY_MAGIC = b"GC"
BINARY_VERSION = 1
_FRAME_LEN_STRUCT = struct.Struct("!I")
_HEADER_STRUCT = struct.Struct("!2sBBBBQ")
_STR_LEN_STRUCT = struct.Struct("!H")

_TENANTS = ("tenant-alpha", "tenant-beta", "tenant-gamma", "tenant-delta")
_OPERATIONS = (
    "hash_verify",
    "shard_rebalance",
    "index_compact",
    "audit_flush",
    "token_rotate",
)

DEFAULT_COUNT = 2000
DEFAULT_SEED = 20261214
DEFAULT_MAXSIZE = 64
DEFAULT_CONSUMER_SERVICE_S = 0.00015
DEFAULT_INTER_BURST_PAUSE_S = 0.003


@dataclass(frozen=True)
class BenchmarkProfile:
    """Named seeded configuration for reproducible benchmark runs."""

    name: str
    description: str
    count: int
    seed: int
    maxsize: int
    consumer_service_s: float
    inter_burst_pause_s: float
    num_producers: int = 1
    num_consumers: int = 1


PROFILES: Dict[str, BenchmarkProfile] = {
    "balanced": BenchmarkProfile(
        name="balanced",
        description="Moderate burst load with ample queue capacity and steady draining.",
        count=400,
        seed=20261214,
        maxsize=64,
        consumer_service_s=0.00005,
        inter_burst_pause_s=0.003,
        num_producers=1,
        num_consumers=1,
    ),
    "bursty_shed": BenchmarkProfile(
        name="bursty_shed",
        description="Rapid bursts outpacing consumer service to exercise bounded load shedding.",
        count=400,
        seed=20261215,
        maxsize=16,
        consumer_service_s=0.0002,
        inter_burst_pause_s=0.001,
        num_producers=1,
        num_consumers=1,
    ),
    "tight_backpressure": BenchmarkProfile(
        name="tight_backpressure",
        description="Strict minimal queue capacity (maxsize=4) under sustained burst pressure.",
        count=300,
        seed=20261216,
        maxsize=4,
        consumer_service_s=0.00015,
        inter_burst_pause_s=0.0005,
        num_producers=1,
        num_consumers=1,
    ),
    "high_fanout": BenchmarkProfile(
        name="high_fanout",
        description="Concurrent multi-producer / multi-consumer contention on a bounded queue.",
        count=400,
        seed=20261217,
        maxsize=16,
        consumer_service_s=0.00005,
        inter_burst_pause_s=0.0,
        num_producers=4,
        num_consumers=4,
    ),
}


@dataclass(frozen=True)
class TaskEnvelope:
    """Synthetic distributed task envelope used across serialization & queue tests."""

    task_id: str
    tenant: str
    operation: str
    priority: int
    created_ns: int
    payload: str
    retries: int
    trace_flags: int


@dataclass(frozen=True)
class SerializationFormatResult:
    """Measured serialization metrics for a single wire format."""

    format_name: str
    message_count: int
    total_wire_bytes: int
    mean_wire_bytes: float
    encode_elapsed_s: float
    decode_elapsed_s: float
    encode_throughput_msgs_per_s: float
    decode_throughput_msgs_per_s: float
    encode_p50_us: float
    encode_p95_us: float
    encode_p99_us: float
    decode_p50_us: float
    decode_p95_us: float
    decode_p99_us: float


@dataclass(frozen=True)
class SerializationComparison:
    """Comparison summary between JSON and length-prefixed binary framing."""

    json_result: SerializationFormatResult
    binary_result: SerializationFormatResult
    wire_bytes_saved: int
    wire_size_reduction_pct: float


@dataclass(frozen=True)
class QueueModeResult:
    """Measured queueing and backpressure metrics for a single queue policy."""

    mode: str
    maxsize: int
    submitted_count: int
    completed_count: int
    shed_count: int
    shed_rate_pct: float
    max_queue_depth: int
    bounded_invariant_held: bool
    elapsed_s: float
    throughput_completed_per_s: float
    queue_p50_us: float
    queue_p95_us: float
    queue_p99_us: float


@dataclass(frozen=True)
class QueueComparison:
    """Comparison summary between unbounded and bounded queueing policies."""

    unbounded: QueueModeResult
    bounded: QueueModeResult
    burst_count: int
    consumer_service_us: float
    inter_burst_pause_ms: float


def percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute a linear-interpolated percentile from an already-sorted sequence."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    fraction = rank - low
    return float(sorted_values[low] + (sorted_values[high] - sorted_values[low]) * fraction)


def generate_envelopes(count: int, seed: int) -> List[TaskEnvelope]:
    """Generate a deterministic list of synthetic TaskEnvelope instances."""
    if count <= 0:
        raise ValueError(f"count must be positive, got {count}")

    rng = random.Random(seed)
    base_ns = 1_765_700_000_000_000_000
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_"
    envelopes: List[TaskEnvelope] = []

    for idx in range(count):
        payload_len = rng.randint(64, 224)
        payload = "".join(rng.choice(alphabet) for _ in range(payload_len))
        suffix = f"{rng.getrandbits(32):08x}"
        envelopes.append(
            TaskEnvelope(
                task_id=f"tsk-{idx:06d}-{suffix}",
                tenant=rng.choice(_TENANTS),
                operation=rng.choice(_OPERATIONS),
                priority=rng.randint(0, 3),
                created_ns=base_ns + idx * 1_000_000 + rng.randint(0, 999_999),
                payload=payload,
                retries=rng.randint(0, 5),
                trace_flags=rng.randint(0, 255),
            )
        )
    return envelopes


def encode_json(envelope: TaskEnvelope) -> bytes:
    """Serialize a TaskEnvelope as compact canonical UTF-8 JSON."""
    return json.dumps(asdict(envelope), separators=(",", ":"), sort_keys=True).encode("utf-8")


def decode_json(raw: bytes) -> TaskEnvelope:
    """Deserialize a TaskEnvelope from compact UTF-8 JSON bytes."""
    obj = json.loads(raw.decode("utf-8"))
    return TaskEnvelope(
        task_id=str(obj["task_id"]),
        tenant=str(obj["tenant"]),
        operation=str(obj["operation"]),
        priority=int(obj["priority"]),
        created_ns=int(obj["created_ns"]),
        payload=str(obj["payload"]),
        retries=int(obj["retries"]),
        trace_flags=int(obj["trace_flags"]),
    )


def _pack_utf8(value: str, field_name: str) -> bytes:
    encoded = value.encode("utf-8")
    if len(encoded) > 0xFFFF:
        raise ValueError(f"{field_name} exceeds uint16 UTF-8 length limit: {len(encoded)}")
    return _STR_LEN_STRUCT.pack(len(encoded)) + encoded


def _unpack_utf8(buf: memoryview, offset: int, field_name: str) -> Tuple[str, int]:
    if offset + _STR_LEN_STRUCT.size > len(buf):
        raise ValueError(f"Truncated length prefix for {field_name}")
    (length,) = _STR_LEN_STRUCT.unpack_from(buf, offset)
    offset += _STR_LEN_STRUCT.size
    if offset + length > len(buf):
        raise ValueError(f"Truncated payload bytes for {field_name}")
    text = bytes(buf[offset : offset + length]).decode("utf-8")
    return text, offset + length


def encode_binary(envelope: TaskEnvelope) -> bytes:
    """Serialize a TaskEnvelope using length-prefixed binary framing.

    Wire layout:
      [4B uint32 frame_len]
      [2B magic "GC"][1B version=1][1B priority][1B retries][1B trace_flags][8B uint64 created_ns]
      [2B len + UTF-8 task_id][2B len + UTF-8 tenant][2B len + UTF-8 operation][2B len + UTF-8 payload]
    """
    if not (0 <= envelope.priority <= 255):
        raise ValueError(f"priority out of uint8 range: {envelope.priority}")
    if not (0 <= envelope.retries <= 255):
        raise ValueError(f"retries out of uint8 range: {envelope.retries}")
    if not (0 <= envelope.trace_flags <= 255):
        raise ValueError(f"trace_flags out of uint8 range: {envelope.trace_flags}")
    if envelope.created_ns < 0:
        raise ValueError(f"created_ns must be non-negative: {envelope.created_ns}")

    body = b"".join(
        (
            _HEADER_STRUCT.pack(
                BINARY_MAGIC,
                BINARY_VERSION,
                envelope.priority,
                envelope.retries,
                envelope.trace_flags,
                envelope.created_ns,
            ),
            _pack_utf8(envelope.task_id, "task_id"),
            _pack_utf8(envelope.tenant, "tenant"),
            _pack_utf8(envelope.operation, "operation"),
            _pack_utf8(envelope.payload, "payload"),
        )
    )
    return _FRAME_LEN_STRUCT.pack(len(body)) + body


def decode_binary(frame: bytes) -> TaskEnvelope:
    """Deserialize a TaskEnvelope from a length-prefixed binary frame."""
    if len(frame) < _FRAME_LEN_STRUCT.size:
        raise ValueError("Truncated binary frame: missing outer length prefix")

    (body_len,) = _FRAME_LEN_STRUCT.unpack_from(frame, 0)
    expected_total = _FRAME_LEN_STRUCT.size + body_len
    if len(frame) != expected_total:
        raise ValueError(
            f"Frame length mismatch: header declares {expected_total} bytes, got {len(frame)}"
        )

    body = memoryview(frame)[_FRAME_LEN_STRUCT.size :]
    if len(body) < _HEADER_STRUCT.size:
        raise ValueError("Truncated binary frame: missing fixed header")

    magic, version, priority, retries, trace_flags, created_ns = _HEADER_STRUCT.unpack_from(
        body, 0
    )
    if magic != BINARY_MAGIC:
        raise ValueError(f"Invalid frame magic: {magic!r}")
    if version != BINARY_VERSION:
        raise ValueError(f"Unsupported frame version: {version}")

    offset = _HEADER_STRUCT.size
    task_id, offset = _unpack_utf8(body, offset, "task_id")
    tenant, offset = _unpack_utf8(body, offset, "tenant")
    operation, offset = _unpack_utf8(body, offset, "operation")
    payload, offset = _unpack_utf8(body, offset, "payload")

    if offset != len(body):
        raise ValueError(f"Unexpected trailing bytes in binary frame: {len(body) - offset}")

    return TaskEnvelope(
        task_id=task_id,
        tenant=tenant,
        operation=operation,
        priority=priority,
        created_ns=created_ns,
        payload=payload,
        retries=retries,
        trace_flags=trace_flags,
    )


def _benchmark_single_format(
    format_name: str,
    envelopes: Sequence[TaskEnvelope],
    encoder: Any,
    decoder: Any,
) -> SerializationFormatResult:
    encoded_frames: List[bytes] = []
    encode_latencies_us: List[float] = []
    decode_latencies_us: List[float] = []

    enc_total_start = time.perf_counter_ns()
    for env in envelopes:
        t0 = time.perf_counter_ns()
        raw = encoder(env)
        t1 = time.perf_counter_ns()
        encoded_frames.append(raw)
        encode_latencies_us.append((t1 - t0) / 1_000.0)
    enc_total_end = time.perf_counter_ns()

    dec_total_start = time.perf_counter_ns()
    for idx, raw in enumerate(encoded_frames):
        t0 = time.perf_counter_ns()
        decoded = decoder(raw)
        t1 = time.perf_counter_ns()
        if decoded != envelopes[idx]:
            raise AssertionError(
                f"{format_name} round-trip mismatch at index {idx}: {decoded!r} != {envelopes[idx]!r}"
            )
        decode_latencies_us.append((t1 - t0) / 1_000.0)
    dec_total_end = time.perf_counter_ns()

    count = len(envelopes)
    total_wire_bytes = sum(len(frame) for frame in encoded_frames)
    encode_elapsed_s = max((enc_total_end - enc_total_start) / 1_000_000_000.0, 1e-9)
    decode_elapsed_s = max((dec_total_end - dec_total_start) / 1_000_000_000.0, 1e-9)

    encode_sorted = sorted(encode_latencies_us)
    decode_sorted = sorted(decode_latencies_us)

    return SerializationFormatResult(
        format_name=format_name,
        message_count=count,
        total_wire_bytes=total_wire_bytes,
        mean_wire_bytes=total_wire_bytes / count,
        encode_elapsed_s=encode_elapsed_s,
        decode_elapsed_s=decode_elapsed_s,
        encode_throughput_msgs_per_s=count / encode_elapsed_s,
        decode_throughput_msgs_per_s=count / decode_elapsed_s,
        encode_p50_us=percentile(encode_sorted, 50.0),
        encode_p95_us=percentile(encode_sorted, 95.0),
        encode_p99_us=percentile(encode_sorted, 99.0),
        decode_p50_us=percentile(decode_sorted, 50.0),
        decode_p95_us=percentile(decode_sorted, 95.0),
        decode_p99_us=percentile(decode_sorted, 99.0),
    )


def run_serialization_benchmark(envelopes: Sequence[TaskEnvelope]) -> SerializationComparison:
    """Benchmark JSON vs. length-prefixed binary framing over the same envelopes."""
    if not envelopes:
        raise ValueError("envelopes must not be empty")

    json_res = _benchmark_single_format("json", envelopes, encode_json, decode_json)
    bin_res = _benchmark_single_format("binary_framed", envelopes, encode_binary, decode_binary)

    bytes_saved = json_res.total_wire_bytes - bin_res.total_wire_bytes
    reduction_pct = (bytes_saved / json_res.total_wire_bytes) * 100.0

    return SerializationComparison(
        json_result=json_res,
        binary_result=bin_res,
        wire_bytes_saved=bytes_saved,
        wire_size_reduction_pct=reduction_pct,
    )


def _build_burst_schedule(count: int, seed: int) -> List[int]:
    """Build a deterministic sequence of burst sizes summing to count."""
    rng = random.Random(seed ^ 0x517CC1B7)
    min_burst = min(48, count)
    max_burst = min(96, count)
    remaining = count
    bursts: List[int] = []
    while remaining > 0:
        if remaining <= max_burst:
            bursts.append(remaining)
            break
        size = rng.randint(min_burst, max_burst)
        bursts.append(size)
        remaining -= size
    return bursts


class _BoundedBuffer:
    """Single-lock bounded/unbounded FIFO buffer with atomic max-depth tracking."""

    def __init__(self, maxsize: int = 0) -> None:
        if maxsize < 0:
            raise ValueError(f"maxsize must be non-negative, got {maxsize}")
        self.maxsize = maxsize
        self._buf: deque[Tuple[int, bytes]] = deque()
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._not_full = threading.Condition(self._lock)
        self._closed = False
        self.max_depth = 0

    def try_put(self, item: Tuple[int, bytes]) -> bool:
        """Attempt non-blocking enqueue; return False if bounded buffer is full."""
        with self._not_full:
            if self._closed:
                raise RuntimeError("Cannot enqueue onto closed buffer")
            if self.maxsize > 0 and len(self._buf) >= self.maxsize:
                return False
            self._buf.append(item)
            depth = len(self._buf)
            if depth > self.max_depth:
                self.max_depth = depth
            self._not_empty.notify()
            return True

    def put_blocking(self, item: Tuple[int, bytes]) -> None:
        """Enqueue an item, blocking if the bounded buffer is currently full."""
        with self._not_full:
            if self._closed:
                raise RuntimeError("Cannot enqueue onto closed buffer")
            while self.maxsize > 0 and len(self._buf) >= self.maxsize:
                self._not_full.wait()
                if self._closed:
                    raise RuntimeError("Cannot enqueue onto closed buffer")
            self._buf.append(item)
            depth = len(self._buf)
            if depth > self.max_depth:
                self.max_depth = depth
            self._not_empty.notify()

    def get(self) -> Optional[Tuple[int, bytes]]:
        """Dequeue the next item, or return None once closed and drained."""
        with self._not_empty:
            while not self._buf and not self._closed:
                self._not_empty.wait()
            if not self._buf:
                return None
            item = self._buf.popleft()
            self._not_full.notify()
            return item

    def close(self) -> None:
        """Mark the buffer closed and wake all waiting producers/consumers."""
        with self._not_empty:
            self._closed = True
            self._not_empty.notify_all()
            self._not_full.notify_all()


def _run_single_queue_mode(
    mode: str,
    maxsize: int,
    frames: Sequence[bytes],
    burst_schedule: Sequence[int],
    consumer_service_s: float,
    inter_burst_pause_s: float,
    num_producers: int = 1,
    num_consumers: int = 1,
) -> QueueModeResult:
    """Execute one bursty-producer / fixed-rate-consumer queue experiment."""
    if num_producers < 1:
        raise ValueError(f"num_producers must be >= 1, got {num_producers}")
    if num_consumers < 1:
        raise ValueError(f"num_consumers must be >= 1, got {num_consumers}")

    buf = _BoundedBuffer(maxsize=maxsize)
    consumer_latencies: List[List[float]] = [[] for _ in range(num_consumers)]
    consumer_completed: List[int] = [0 for _ in range(num_consumers)]
    producer_shed: List[int] = [0 for _ in range(num_producers)]
    worker_errors: List[BaseException] = []
    error_lock = threading.Lock()

    def consumer(cid: int) -> None:
        local_latencies = consumer_latencies[cid]
        local_completed = 0
        try:
            while True:
                item = buf.get()
                if item is None:
                    break
                enqueued_ns, _ = item
                dequeued_ns = time.perf_counter_ns()
                local_latencies.append((dequeued_ns - enqueued_ns) / 1_000.0)
                if consumer_service_s > 0:
                    time.sleep(consumer_service_s)
                local_completed += 1
        except BaseException as exc:  # pragma: no cover - surfaced to caller
            with error_lock:
                worker_errors.append(exc)
        finally:
            consumer_completed[cid] = local_completed

    consumer_threads = [
        threading.Thread(
            target=consumer,
            args=(cid,),
            name=f"gc04-consumer-{mode}-{cid}",
            daemon=True,
        )
        for cid in range(num_consumers)
    ]
    start_ns = time.perf_counter_ns()
    for t in consumer_threads:
        t.start()

    if num_producers == 1:
        frame_idx = 0
        local_shed = 0
        for burst_idx, burst_size in enumerate(burst_schedule):
            for _ in range(burst_size):
                payload = frames[frame_idx]
                frame_idx += 1
                enqueued_ns = time.perf_counter_ns()
                if not buf.try_put((enqueued_ns, payload)):
                    local_shed += 1
            if burst_idx + 1 < len(burst_schedule) and inter_burst_pause_s > 0:
                time.sleep(inter_burst_pause_s)
        producer_shed[0] = local_shed
    else:
        producer_slices = [frames[pid::num_producers] for pid in range(num_producers)]

        def producer(pid: int) -> None:
            local_shed = 0
            try:
                for payload in producer_slices[pid]:
                    enqueued_ns = time.perf_counter_ns()
                    if not buf.try_put((enqueued_ns, payload)):
                        local_shed += 1
            except BaseException as exc:  # pragma: no cover - surfaced to caller
                with error_lock:
                    worker_errors.append(exc)
            finally:
                producer_shed[pid] = local_shed

        producer_threads = [
            threading.Thread(
                target=producer,
                args=(pid,),
                name=f"gc04-producer-{mode}-{pid}",
                daemon=True,
            )
            for pid in range(num_producers)
        ]
        for t in producer_threads:
            t.start()
        for t in producer_threads:
            t.join(timeout=10.0)
            if t.is_alive():
                raise RuntimeError(f"Producer thread failed to exit cleanly in {mode} mode")

    # Signal EOF after all producers finish so consumers drain remaining buffered items.
    buf.close()
    for t in consumer_threads:
        t.join(timeout=10.0)
    end_ns = time.perf_counter_ns()

    if worker_errors:
        raise RuntimeError(f"Worker failed in {mode} mode: {worker_errors[0]}")
    if any(t.is_alive() for t in consumer_threads):
        raise RuntimeError(f"Consumer thread failed to exit cleanly in {mode} mode")

    completed_count = sum(consumer_completed)
    shed_count = sum(producer_shed)
    max_queue_depth = buf.max_depth
    latencies_us = [lat for sub in consumer_latencies for lat in sub]

    submitted_count = len(frames)
    if completed_count + shed_count != submitted_count:
        raise AssertionError(
            f"Conservation invariant violated: completed ({completed_count}) + shed ({shed_count}) != {submitted_count}"
        )

    bounded_ok = True if maxsize == 0 else (max_queue_depth <= maxsize)
    elapsed_s = max((end_ns - start_ns) / 1_000_000_000.0, 1e-9)
    sorted_lat = sorted(latencies_us)

    return QueueModeResult(
        mode=mode,
        maxsize=maxsize,
        submitted_count=submitted_count,
        completed_count=completed_count,
        shed_count=shed_count,
        shed_rate_pct=(shed_count / submitted_count) * 100.0,
        max_queue_depth=max_queue_depth,
        bounded_invariant_held=bounded_ok,
        elapsed_s=elapsed_s,
        throughput_completed_per_s=completed_count / elapsed_s,
        queue_p50_us=percentile(sorted_lat, 50.0),
        queue_p95_us=percentile(sorted_lat, 95.0),
        queue_p99_us=percentile(sorted_lat, 99.0),
    )


def run_queue_benchmark(
    frames: Sequence[bytes],
    seed: int,
    maxsize: int = 64,
    consumer_service_s: float = 0.00015,
    inter_burst_pause_s: float = 0.003,
    num_producers: int = 1,
    num_consumers: int = 1,
) -> QueueComparison:
    """Compare unbounded vs. bounded queueing under bursty load."""
    if not frames:
        raise ValueError("frames must not be empty")
    if maxsize <= 0:
        raise ValueError(f"maxsize must be positive, got {maxsize}")

    burst_schedule = _build_burst_schedule(len(frames), seed)

    unbounded_res = _run_single_queue_mode(
        mode="unbounded",
        maxsize=0,
        frames=frames,
        burst_schedule=burst_schedule,
        consumer_service_s=consumer_service_s,
        inter_burst_pause_s=inter_burst_pause_s,
        num_producers=num_producers,
        num_consumers=num_consumers,
    )
    bounded_res = _run_single_queue_mode(
        mode="bounded",
        maxsize=maxsize,
        frames=frames,
        burst_schedule=burst_schedule,
        consumer_service_s=consumer_service_s,
        inter_burst_pause_s=inter_burst_pause_s,
        num_producers=num_producers,
        num_consumers=num_consumers,
    )

    return QueueComparison(
        unbounded=unbounded_res,
        bounded=bounded_res,
        burst_count=len(burst_schedule),
        consumer_service_us=consumer_service_s * 1_000_000.0,
        inter_burst_pause_ms=inter_burst_pause_s * 1_000.0,
    )


def run_benchmark(
    count: Optional[int] = None,
    seed: Optional[int] = None,
    maxsize: Optional[int] = None,
    profile: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the full serialization and queueing benchmark suite and return structured results."""
    if profile is not None:
        if profile not in PROFILES:
            valid = ", ".join(sorted(PROFILES))
            raise ValueError(f"Unknown benchmark profile {profile!r}; expected one of: {valid}")
        prof = PROFILES[profile]
        eff_count = prof.count if count is None else count
        eff_seed = prof.seed if seed is None else seed
        eff_maxsize = prof.maxsize if maxsize is None else maxsize
        consumer_service_s = prof.consumer_service_s
        inter_burst_pause_s = prof.inter_burst_pause_s
        num_producers = prof.num_producers
        num_consumers = prof.num_consumers
    else:
        eff_count = DEFAULT_COUNT if count is None else count
        eff_seed = DEFAULT_SEED if seed is None else seed
        eff_maxsize = DEFAULT_MAXSIZE if maxsize is None else maxsize
        consumer_service_s = DEFAULT_CONSUMER_SERVICE_S
        inter_burst_pause_s = DEFAULT_INTER_BURST_PAUSE_S
        num_producers = 1
        num_consumers = 1

    envelopes = generate_envelopes(count=eff_count, seed=eff_seed)
    serialization = run_serialization_benchmark(envelopes)
    binary_frames = [encode_binary(env) for env in envelopes]
    queueing = run_queue_benchmark(
        frames=binary_frames,
        seed=eff_seed,
        maxsize=eff_maxsize,
        consumer_service_s=consumer_service_s,
        inter_burst_pause_s=inter_burst_pause_s,
        num_producers=num_producers,
        num_consumers=num_consumers,
    )

    metadata: Dict[str, Any] = {
        "count": eff_count,
        "seed": eff_seed,
        "bounded_maxsize": eff_maxsize,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }
    if profile is not None:
        metadata["profile"] = profile
        metadata["num_producers"] = num_producers
        metadata["num_consumers"] = num_consumers

    return {
        "metadata": metadata,
        "serialization": {
            "json": asdict(serialization.json_result),
            "binary_framed": asdict(serialization.binary_result),
            "wire_bytes_saved": serialization.wire_bytes_saved,
            "wire_size_reduction_pct": round(serialization.wire_size_reduction_pct, 2),
        },
        "queueing": {
            "burst_count": queueing.burst_count,
            "consumer_service_us": queueing.consumer_service_us,
            "inter_burst_pause_ms": queueing.inter_burst_pause_ms,
            "unbounded": asdict(queueing.unbounded),
            "bounded": asdict(queueing.bounded),
        },
    }


def format_markdown(results: Dict[str, Any]) -> str:
    """Render benchmark results as concise Markdown tables."""
    meta = results["metadata"]
    ser = results["serialization"]
    j = ser["json"]
    b = ser["binary_framed"]
    q_meta = results["queueing"]
    qu = q_meta["unbounded"]
    qb = q_meta["bounded"]

    profile_prefix = f"**Profile:** `{meta['profile']}` | " if "profile" in meta else ""
    lines = [
        "# GC-04 Distributed Workload Benchmark Results",
        "",
        (
            f"- {profile_prefix}**Count:** {meta['count']} envelopes | **Seed:** `{meta['seed']}` | "
            f"**Bounded `maxsize`:** {meta['bounded_maxsize']} | **Python:** {meta['python_version']}"
        ),
        "",
        "## 1. Serialization Comparison (JSON vs. Length-Prefixed Binary Framing)",
        "",
        "| Metric | Compact JSON | Binary Framed | Delta |",
        "| --- | ---: | ---: | ---: |",
        (
            f"| Total Wire Bytes | {j['total_wire_bytes']:,} B | {b['total_wire_bytes']:,} B | "
            f"-{ser['wire_bytes_saved']:,} B ({ser['wire_size_reduction_pct']:.2f}%) |"
        ),
        (
            f"| Mean Payload Bytes | {j['mean_wire_bytes']:.2f} B | {b['mean_wire_bytes']:.2f} B | "
            f"-{j['mean_wire_bytes'] - b['mean_wire_bytes']:.2f} B |"
        ),
        (
            f"| Encode Throughput | {j['encode_throughput_msgs_per_s']:,.1f} msg/s | "
            f"{b['encode_throughput_msgs_per_s']:,.1f} msg/s | "
            f"{b['encode_throughput_msgs_per_s'] / j['encode_throughput_msgs_per_s']:.2f}x |"
        ),
        (
            f"| Decode Throughput | {j['decode_throughput_msgs_per_s']:,.1f} msg/s | "
            f"{b['decode_throughput_msgs_per_s']:,.1f} msg/s | "
            f"{b['decode_throughput_msgs_per_s'] / j['decode_throughput_msgs_per_s']:.2f}x |"
        ),
        (
            f"| Encode Latency p50 / p95 / p99 (us) | "
            f"{j['encode_p50_us']:.2f} / {j['encode_p95_us']:.2f} / {j['encode_p99_us']:.2f} | "
            f"{b['encode_p50_us']:.2f} / {b['encode_p95_us']:.2f} / {b['encode_p99_us']:.2f} | - |"
        ),
        (
            f"| Decode Latency p50 / p95 / p99 (us) | "
            f"{j['decode_p50_us']:.2f} / {j['decode_p95_us']:.2f} / {j['decode_p99_us']:.2f} | "
            f"{b['decode_p50_us']:.2f} / {b['decode_p95_us']:.2f} / {b['decode_p99_us']:.2f} | - |"
        ),
        "",
        "## 2. Queueing & Backpressure Comparison (Unbounded vs. Bounded Buffer)",
        "",
        (
            f"- **Bursts:** {q_meta['burst_count']} | "
            f"**Consumer service target:** {q_meta['consumer_service_us']:.0f} us/msg | "
            f"**Inter-burst pause:** {q_meta['inter_burst_pause_ms']:.1f} ms"
        ),
        "",
        "| Metric | Unbounded (`maxsize=0`) | Bounded (`maxsize=" + str(meta["bounded_maxsize"]) + "`) |",
        "| --- | ---: | ---: |",
        f"| Submitted | {qu['submitted_count']:,} | {qb['submitted_count']:,} |",
        f"| Completed | {qu['completed_count']:,} | {qb['completed_count']:,} |",
        (
            f"| Shed (Dropped) | {qu['shed_count']:,} ({qu['shed_rate_pct']:.2f}%) | "
            f"{qb['shed_count']:,} ({qb['shed_rate_pct']:.2f}%) |"
        ),
        f"| Max Queue Depth | {qu['max_queue_depth']:,} | {qb['max_queue_depth']:,} |",
        (
            f"| Bounded Invariant Held | {qu['bounded_invariant_held']} | "
            f"{qb['bounded_invariant_held']} |"
        ),
        (
            f"| Completed Throughput | {qu['throughput_completed_per_s']:,.1f} msg/s | "
            f"{qb['throughput_completed_per_s']:,.1f} msg/s |"
        ),
        (
            f"| Queueing Latency p50 / p95 / p99 (us) | "
            f"{qu['queue_p50_us']:.1f} / {qu['queue_p95_us']:.1f} / {qu['queue_p99_us']:.1f} | "
            f"{qb['queue_p50_us']:.1f} / {qb['queue_p95_us']:.1f} / {qb['queue_p99_us']:.1f} |"
        ),
        f"| Total Run Elapsed | {qu['elapsed_s']:.4f} s | {qb['elapsed_s']:.4f} s |",
    ]
    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="GC-04 distributed workload serialization & queueing benchmark."
    )
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILES.keys()),
        default=None,
        help="Optional named workload profile (balanced, bursty_shed, tight_backpressure, high_fanout).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=None,
        help="Number of synthetic task envelopes to generate (default: 2000, or profile default).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Deterministic PRNG seed (default: 20261214, or profile default).",
    )
    parser.add_argument(
        "--maxsize",
        type=int,
        default=None,
        help="Bounded queue capacity maxsize (default: 64, or profile default).",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Output benchmark results as JSON.",
    )
    output_group.add_argument(
        "--markdown",
        action="store_true",
        help="Output benchmark results as Markdown (default).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    results = run_benchmark(
        count=args.count,
        seed=args.seed,
        maxsize=args.maxsize,
        profile=args.profile,
    )
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(format_markdown(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
