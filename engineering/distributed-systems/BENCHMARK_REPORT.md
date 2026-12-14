# Distributed Workload Benchmark Report (GC-04)

## 1. Purpose & Methodology

This report records a reproducible, zero-dependency benchmark comparing wire serialization formats and queue backpressure policies in [`workload_benchmark.py`](./workload_benchmark.py).

- **Workload generator:** `generate_envelopes(count=2000, seed=20261214)` deterministically generates 2,000 `TaskEnvelope` records (`task_id`, `tenant`, `operation`, `priority`, `created_ns`, 64–224 byte `payload`, `retries`, `trace_flags`).
- **Serialization experiment:** Encodes and decodes all 2,000 envelopes sequentially in-memory, verifying exact round-trip equality and measuring per-message latency (`time.perf_counter_ns`), throughput, and wire payload bytes:
  1. **Compact canonical JSON:** `json.dumps(..., separators=(",", ":"), sort_keys=True)` encoded as UTF-8.
  2. **Length-prefixed binary framing:** 4-byte big-endian frame length (`!I`), 14-byte fixed header (`!2sBBBBQ` with magic `b"GC"` and version `1`), and four `!H` length-prefixed UTF-8 string fields.
- **Queueing & backpressure experiment:** Replays the 2,000 binary frames through a bursty producer thread (29 seeded bursts of 48–96 messages with 3.0 ms inter-burst pauses) and a fixed-rate consumer thread (`150 us` simulated service delay per message):
  1. **Unbounded queue:** `queue.Queue(maxsize=0)` accepting every burst without shedding.
  2. **Bounded queue:** `queue.Queue(maxsize=64)` using `put_nowait` and explicitly shedding items on `queue.Full`.

## 2. Environment & Reproduction Command

- **Python:** `3.9.6` (standard library only; zero external dependencies)
- **Platform:** `macOS-15.7.2-arm64-arm-64bit`
- **Command:**

```bash
python3 engineering/distributed-systems/workload_benchmark.py --seed 20261214 --count 2000 --markdown
python3 engineering/distributed-systems/workload_benchmark.py --seed 20261214 --count 2000 --json
```

## 3. Observed Results (`--seed 20261214 --count 2000`)

### 3.1 Serialization Comparison

| Metric | Compact JSON | Binary Framed | Delta |
| --- | ---: | ---: | ---: |
| Total Wire Bytes | 632,004 B | 424,850 B | -207,154 B (-32.78%) |
| Mean Payload Bytes | 316.00 B | 212.43 B | -103.58 B |
| Encode Elapsed | 0.026590 s | 0.004082 s | -84.65% |
| Encode Throughput | 75,217.3 msg/s | 489,950.9 msg/s | 6.51x |
| Encode p50 / p95 / p99 (us) | 12.08 / 14.79 / 39.93 | 1.83 / 2.08 / 2.38 | - |
| Decode Elapsed | 0.010328 s | 0.010913 s | +5.66% |
| Decode Throughput | 193,643.6 msg/s | 183,271.9 msg/s | 0.95x |
| Decode p50 / p95 / p99 (us) | 4.04 / 4.38 / 6.29 | 3.88 / 4.46 / 17.01 | - |

*Note: Wire byte counts are exact and deterministic for a given `(count, seed)`; microsecond latency and throughput numbers reflect the recorded local run above and vary slightly with OS scheduling.*

### 3.2 Queueing & Backpressure Comparison

- **Burst schedule:** 29 seeded bursts totaling 2,000 submitted frames
- **Consumer service target:** 150 us/msg | **Inter-burst pause:** 3.0 ms

| Metric | Unbounded (`maxsize=0`) | Bounded (`maxsize=64`) |
| --- | ---: | ---: |
| Submitted | 2,000 | 2,000 |
| Completed | 2,000 | 564 |
| Shed (Dropped) | 0 (0.00%) | 1,436 (71.80%) |
| Max Queue Depth | 1,520 | 64 |
| Bounded Invariant Held | `True` | `True` |
| Completed Throughput | 4,645.3 msg/s | 4,890.3 msg/s |
| Queueing Latency p50 (us) | 171,418.6 | 11,042.9 |
| Queueing Latency p95 (us) | 290,390.0 | 12,839.0 |
| Queueing Latency p99 (us) | 303,492.2 | 13,229.6 |
| Total Run Elapsed | 0.4305 s | 0.1153 s |

## 4. Trade-Off Analysis

1. **Wire efficiency vs. schema flexibility:**
   - Binary framing eliminated **207,154 B (32.78%)** of wire overhead over 2,000 messages by omitting repeated JSON field keys, quotes, and ASCII decimal timestamps, and using a 4-byte frame length prefix directly usable over stream sockets.
   - Binary encoding was **6.51x faster** than `json.dumps` with `dataclasses.asdict` and `sort_keys=True`. However, decoding throughput was roughly at parity (**183.3k vs. 193.6k msg/s**) because CPython's `_json` C extension parses JSON in native code whereas `decode_binary` executes multiple pure-Python `struct` unpacks and UTF-8 slices per message.
   - JSON remains preferable for low-volume control-plane debugging and loose schema evolution; binary framing is preferable on bandwidth-constrained or high-fanout hot paths where explicit frame boundaries and compact headers matter.

2. **Tail latency & memory safety vs. zero-drop completeness:**
   - Because burst arrivals exceeded the consumer drain rate (~4,645–4,890 msg/s effective drain under OS sleep granularity), the unbounded queue accumulated a peak backlog of **1,520 messages** (76% of the entire workload), driving **p99 queueing latency to 303.5 ms**.
   - Bounding the queue at `maxsize=64` strictly held `max_queue_depth <= 64`, cut **p99 queueing latency by ~22.9x (to 13.2 ms)**, and kept memory bounded, at the cost of explicitly shedding **71.80%** of burst traffic when downstream capacity was saturated.
   - In production systems, shedding must be paired with upstream backpressure signaling (HTTP 429 / gRPC `RESOURCE_EXHAUSTED`), retry with exponential backoff and jitter, or durable spill-to-disk queues depending on durability requirements.

## 5. Limitations

- **Single-process concurrency:** Producer and consumer run as threads inside one CPython process sharing the GIL rather than across separate hosts or sockets.
- **OS timer granularity:** `time.sleep(0.00015)` on macOS wakes at roughly 200+ us effective intervals (~4.6k–4.9k msg/s), which is coarser than true microsecond hardware timers.
- **Drop-on-full policy:** The bounded queue models immediate load shedding (`put_nowait`) rather than blocking producers or dead-lettering rejected frames.
- **Fixed message schema:** Envelopes carry 64–224 byte ASCII payloads; larger binary blobs would shrink the relative framing percentage saving while keeping fixed per-message overhead constant.
