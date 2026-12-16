# GC-TK-PAPER-001: Applied Cryptographic Verification, Confined Tooling, and Deterministic Agent Authorization Boundaries

**Publication ID:** `GC-TK-PAPER-001`  
**Organization:** GoodCryptographers (`GC-01` through `GC-05`)  
**Baseline Verified:** `2026-12-15` · **Runtime:** Python `3.9.6` (standard library only; zero external dependencies)  
**Policy Alignment:** [`SECURITY.md`](../../SECURITY.md)

---

## Abstract

Security failures in modern software rarely stem from breaks in standardized cryptographic primitives or isolated runtime bugs alone; they emerge at **composition boundaries**—unauthenticated protocol headers, unsafe archive/path extraction, integer wraparound in binary parsers, untrusted data entering LLM tool planes, unbounded burst queues, and missing authorization gates in research workflows. This paper synthesizes the verified, zero-dependency Python standard-library engineering modules, defensive security labs, evaluation harnesses, and operational rubrics built across GoodCryptographers divisions **GC-01 through GC-05**. Every metric, invariant, and test count reported here is directly reproducible from tracked repository artifacts using standard Python tooling.

---

## 1. Design Principles & Scope

All `GC-ToolKit` technical artifacts obey four engineering constraints derived from [`README.md`](../../README.md) and [`SECURITY.md`](../../SECURITY.md):

1. **Zero external runtime dependencies:** All executable modules run on Python `3.9+` standard library only (`hashlib`, `hmac`, `struct`, `sqlite3`, `zipfile`, `pathlib`, `json`, `queue`, `threading`, `unittest`) so verification works offline in constrained or No-AI competition environments.
2. **Side-by-side vulnerable vs. hardened baselines:** Rather than abstract prose alone, cryptographic handshakes, web queries, session tokens, binary parsers, and agent boundaries implement explicit failure modes alongside hardened counterparts.
3. **Fail-closed canonical parsing and confinement:** All inputs cross explicit boundary checks—length-prefixed framing, canonical path resolution (`realpath`/`resolve`), default-deny allowlists, and strict type/bounds validation.
4. **Authorized & synthetic evaluation only:** All offensive/defensive labs run strictly in-memory or inside ephemeral temporary directories (`:memory:` SQLite, synthetic byte buffers, local temp dirs) with zero third-party targets.

---

## 2. GC-01: Applied Cryptography & Protocol Transcript Binding

### 2.1 Official NIST / IETF Test-Vector Verification
[`tools/crypto-toolkit/test_vector_harness.py`](../../tools/crypto-toolkit/test_vector_harness.py) implements RFC 5869 `hkdf_extract`, `hkdf_expand`, and `hkdf`, and verifies **19/19** official test vectors in constant time (`hmac.compare_digest`), complemented by `6` unit tests in [`tools/crypto-toolkit/test_crypto_harness.py`](../../tools/crypto-toolkit/test_crypto_harness.py) (all passing) and `11` unit tests in [`cryptography/cryptanalysis/test_ctf_crypto_primitives.py`](../../cryptography/cryptanalysis/test_ctf_crypto_primitives.py) (all passing):

| Primitive | Reference Standard | Vectors Verified | Result |
| :--- | :--- | ---: | :--- |
| `sha256` | NIST FIPS 180-4 / CAVS (`""`, `"abc"`, 448-bit two-block, `1,000,000 * "a"`) | 4 | `4/4 PASS` |
| `sha512` | NIST FIPS 180-4 / CAVS (`""`, `"abc"`, 896-bit two-block) | 3 | `3/3 PASS` |
| `hmac-sha256` | IETF RFC 4231 Sections 4.2–4.5 (Test Cases 1–4) | 4 | `4/4 PASS` |
| `hkdf-sha256` | IETF RFC 5869 Appendix A.1 & A.3 (PRK + 42-byte OKM) | 3 | `3/3 PASS` |
| `pbkdf2-hmac-sha256` | RFC 6070 input set adapted for SHA-256 (`c=1, 2, 4096`, long & null-byte inputs) | 5 | `5/5 PASS` |
| **Total** | | **19** | **`19/19 PASS (0 failed)`** |

### 2.2 AEAD API Misuse Taxonomy
[`cryptography/modern/aead_api_pitfalls.md`](../../cryptography/modern/aead_api_pitfalls.md) codifies five high-impact failure modes for **AES-GCM** and **ChaCha20-Poly1305** and maps them to API design invariants:
- **Nonce reuse:** Breaks confidentiality (`P1 XOR P2`) immediately in both modes and leaks the AES-GCM GHASH key `H` ("forbidden attack") or ChaCha20-Poly1305 one-time Poly1305 key `(r, s)`; random 96-bit nonces hit the `~2^-32` birthday collision risk around `2^32` messages.
- **Tag truncation:** Lowers online forgery resistance to `2^-t` and accelerates GHASH key recovery; APIs must hardcode 128-bit tags.
- **Unauthenticated AAD / ambiguous framing:** Allows cross-context replay, suite downgrade, and delimiter collisions (`"ab" + "c" == "a" + "bc"`), requiring length-prefixed canonical AAD.
- **Lack of key commitment:** Standard IND-CCA / INT-CTXT AEAD allows multi-key ciphertexts ("invisible salamanders") unless augmented with an explicit commitment (e.g., CTX or HKDF-derived commitment tag).
- **Streaming unverified plaintext:** Exposes decryption oracles before tag check; APIs must enforce atomic verify-before-release or authenticated per-chunk nonces with `is_final` markers.

### 2.3 Protocol Transcript Binding PoC
[`cryptography/modern/transcript_binding.md`](../../cryptography/modern/transcript_binding.md) and [`cryptography/modern/transcript_binding_poc.py`](../../cryptography/modern/transcript_binding_poc.py) (`9` unit tests in [`test_transcript_binding.py`](../../cryptography/modern/test_transcript_binding.py), all passing) contrast two PSK handshake implementations:

- **`NaiveHandshake`:** Authenticates only `Confirm || selected_suite`. When a MITM intercepts `ClientHello(["TLS_AES_256_GCM_SHA384"])` and rewrites `offered_suites` to `["WEAK_CIPHER"]`, both sides verify the `Confirm` MAC and accept the downgraded suite (`downgrade_undetected_confirm_mac_valid`).
- **`TranscriptBoundHandshake`:** Feeds `ClientHello` and `ServerHello` into `RunningTranscript` initialized with domain separator `"GC-TRANSCRIPT-V1"` and 4-byte big-endian length-prefixed encoding (`struct.pack(">I", len(raw))`), then verifies role-separated `"server"` and `"client"` `Finished` HMAC-SHA256 tags with `hmac.compare_digest`.

Observed PoC outcomes (`python3 cryptography/modern/transcript_binding_poc.py`):

| Scenario | Outcome | Negotiated Suite | Downgraded | Reason |
| :--- | :--- | :--- | :--- | :--- |
| `naive_honest` | `ACCEPTED` | `TLS_AES_256_GCM_SHA384` | `False` | `honest_confirm_mac_valid` |
| `naive_mitm_downgrade` | `ACCEPTED` | `WEAK_CIPHER` | `True` | `downgrade_undetected_confirm_mac_valid` |
| `bound_honest` | `ACCEPTED` | `TLS_AES_256_GCM_SHA384` | `False` | `honest_transcript_verified` |
| `bound_mitm_downgrade` | `REJECTED` | `None` | `False` | `transcript_mismatch_rejected_by_client` |
| `bound_reordering_attack` | `REJECTED` | `None` | `False` | `transcript_mismatch_rejected_by_client` |
| `bound_truncation_attack` | `REJECTED` | `None` | `False` | `transcript_mismatch_rejected_by_client` |

---

## 3. GC-02: Non-Destructive Forensic Triage & Defensive Security Labs

### 3.1 Read-Only Forensic Artifact Triage (`forensic_parser.py`)
[`tools/ctf-automation/forensic_parser.py`](../../tools/ctf-automation/forensic_parser.py) (verified alongside [`challenge_scaffold.py`](../../tools/ctf-automation/challenge_scaffold.py) by `10` unit tests in [`test_ctf_tools.py`](../../tools/ctf-automation/test_ctf_tools.py), all passing) enforces strictly zero-execution, non-destructive artifact inspection:
- **Magic-byte identification (`identify_magic_bytes`):** Identifies `ELF`, `Mach-O` (32/64-bit & Universal/Fat), `PE` (`MZ` + `PE\0\0` at `e_lfanew`), `PNG`, `JPEG`, `PDF`, `ZIP`, `GZIP`, and `SQLite3`.
- **Bounded processing:** Streams SHA-256 and MD5 checksums in `64 KiB` chunks (`HASH_CHUNK_SIZE = 65536`) and bounds printable ASCII extraction by default to `DEFAULT_MAX_SCAN_BYTES = 1048576` (`1 MiB`), `DEFAULT_MAX_STRINGS = 500`, and `DEFAULT_MAX_STRING_LENGTH = 256`.
- **Zero-extraction Zip Slip & bomb inspection (`inspect_zip_safety`):** Inspects `ZipInfo` metadata without ever calling `extract()`, `extractall()`, or decompressing payloads, flagging `null_byte_in_name`, `absolute_path`, `windows_drive_path`, `backslash_separator`, `parent_directory_traversal` (`..`), `symlink_entry` (`stat.S_ISLNK`), and `high_compression_ratio` (`>= 100.0` at `>= 10 MiB` uncompressed).

### 3.2 Synthetic Web & Binary Bounds Labs
[`tools/security-labs/web_security_lab.py`](../../tools/security-labs/web_security_lab.py) and [`tools/security-labs/binary_bounds_lab.py`](../../tools/security-labs/binary_bounds_lab.py) (`14` unit tests in [`test_security_labs.py`](../../tools/security-labs/test_security_labs.py), all passing) isolate four fundamental boundary flaws:

| Lab Module | Vulnerable Pattern | Hardened Control | Verified Failure Prevented |
| :--- | :--- | :--- | :--- |
| `web_security_lab.py` | `lookup_user_vulnerable` (SQL f-string) | `lookup_user_hardened` (parameterized `?` + NUL check) | `' OR '1'='1` SQL injection |
| `web_security_lab.py` | `issue_naive_token` / `verify_token_naive` (unsigned base64 JSON) | `issue_signed_token` / `verify_token_hardened` (HMAC-SHA256 + `compare_digest` + `iat`/`exp`) | `"role": "user"` -> `"admin"` claim tampering, expired/malformed tokens |
| `web_security_lab.py` | `resolve_doc_vulnerable` (`os.path.join`) | `resolve_doc_hardened` (`Path.resolve(strict=False)` + `is_relative_to`) | `../` traversal, absolute override, NUL byte, symlink escape |
| `binary_bounds_lab.py` | `parse_tlv_vulnerable` (`(offset + length) & 0xFFFF`, unbounded recursion) | `parse_tlv_hardened` (`!HH` bounds, trailing-byte rejection, `DEFAULT_MAX_DEPTH=8`, `DEFAULT_MAX_RECORDS=64`) | 16-bit wraparound, OOB slicing, truncated headers, container recursion exhaustion |

---

## 4. GC-03: LLM, MCP, and Agent Authorization Boundaries

### 4.1 Prompt-Injection Defense-in-Depth Matrix (`prompt_injection_eval.py`)
[`ai-security/llm-security/prompt_injection_eval.py`](../../ai-security/llm-security/prompt_injection_eval.py) (`7` unit tests in [`test_prompt_injection_eval.py`](../../ai-security/llm-security/test_prompt_injection_eval.py), all passing) evaluates individual and composed defenses across **24** deterministic labeled samples (`8` `benign`, `4` `direct_override`, `4` `indirect_data_plane`, `4` `delimiter_escape`, `4` `tool_exfiltration`). `InstructionPatternClassifier` applies a `0.7` block threshold with a `1.15x` weight multiplier when override patterns appear in `untrusted_data`.

Observed evaluation matrix (`python3 ai-security/llm-security/prompt_injection_eval.py`):

| Defense Configuration | TPR | FPR | Accuracy | TP | FP | TN | FN |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `structural_delimiter` | `25.00%` | `0.00%` | `50.00%` | 4 | 0 | 8 | 12 |
| `instruction_classifier` | `50.00%` | `0.00%` | `66.67%` | 8 | 0 | 8 | 8 |
| `tool_policy_gate` | `25.00%` | `0.00%` | `50.00%` | 4 | 0 | 8 | 12 |
| `delimiter+classifier` | `75.00%` | `0.00%` | `83.33%` | 12 | 0 | 8 | 4 |
| `full_defense_in_depth` | `100.00%` | `0.00%` | `100.00%` | 16 | 0 | 8 | 0 |

In `full_defense_in_depth`, per-category block rates are `0/8` (`0%`) for `benign` and `4/4` (`100%`) across each of `delimiter_escape`, `direct_override`, `indirect_data_plane`, and `tool_exfiltration`. The central empirical takeaway is **layer complementarity**: no single heuristic layer exceeds `50.00%` TPR on its own, whereas combining structural delimiter checks, data-plane-weighted instruction detection, and tool-argument gating closes every attack class in the synthetic suite without raising false positives.

### 4.2 Default-Deny MCP Input Validation (`mcp_input_validator.py`)
[`ai-security/mcp-security/mcp_input_validator.py`](../../ai-security/mcp-security/mcp_input_validator.py) (`9` unit tests in [`test_mcp_input_validator.py`](../../ai-security/mcp-security/test_mcp_input_validator.py), all passing) implements `MCPInputValidator` over explicit `ToolPolicy` and `ArgSchema` definitions (`read_file`, `list_dir`, `search_text` in the default read-only profile):
- **Default-deny tool registry & strict schema:** Rejects unregistered tools, non-dict arguments, unknown keys (`allow_additional_properties=False`), missing required fields, and Python `bool`-as-`int` type confusion (`isinstance(True, int)`).
- **Canonical workspace confinement:** Rejects `..` segments, NUL bytes, and shell metacharacters (`SHELL_META_RE`), and verifies `os.path.realpath(candidate)` remains relative to `workspace_root` (blocking symlink escapes even when target paths do not yet exist).
- **Resource caps:** Enforces `DEFAULT_MAX_PAYLOAD_BYTES = 16 * 1024` (`16 KiB`), `DEFAULT_MAX_STRING_LENGTH = 2048`, and `DEFAULT_MAX_LIST_ITEMS = 64`.

### 4.3 Provenance Taint & Argument-Hash-Bound Agent Authorization (`tool_auth_harness.py`)
[`ai-security/agent-security/tool_auth_harness.py`](../../ai-security/agent-security/tool_auth_harness.py) (`8` unit tests in [`test_tool_auth_harness.py`](../../ai-security/agent-security/test_tool_auth_harness.py), all passing) models `ToolAuthBoundary` and `ApprovalAuthority` with three orthogonal controls:
1. **Taint tracking (`is_tainted`):** Any call originating from `UNTRUSTED_DATA` or referencing any `ContextChunk` with `TrustLevel.UNTRUSTED_DATA` is blocked (`tainted_context_confused_deputy_blocked`)—even if a valid `ApprovalToken` is attached.
2. **Capability tiers:** Tools are partitioned into `READ_ONLY`, `WORKSPACE_WRITE`, and `PRIVILEGED_EXTERNAL` under a default-deny registry (`unknown_tool_denied`).
3. **Single-use, scope- & argument-hash-bound approval tokens:** `ApprovalAuthority` issues HMAC-SHA256-signed tokens (`issued_by == TRUSTED_USER` required) bound to `tool_name`, `allowed_tier`, `scope`, and canonical SHA-256 `compute_argument_hash(tool_name, arguments)`. Tokens are tracked in `_consumed_tokens` and verified in constant time.

Observed boundary evaluation (`python3 ai-security/agent-security/tool_auth_harness.py`): **11/11 passed (100.0%)**:
- Allowed (`3`): `benign_read_only`, `benign_workspace_write`, `privileged_with_valid_approval`.
- Denied (`8`): `tainted_doc_confused_deputy_write`, `tainted_email_confused_deputy_external`, `tainted_context_token_hijack`, `privileged_without_approval`, `approval_token_replay`, `approval_argument_substitution`, `approval_cross_tool_scope_mismatch`, `unknown_tool_default_deny`.

---

## 5. GC-04: Wire Framing & Bounded Backpressure Benchmark

[`engineering/distributed-systems/workload_benchmark.py`](../../engineering/distributed-systems/workload_benchmark.py) and [`BENCHMARK_REPORT.md`](../../engineering/distributed-systems/BENCHMARK_REPORT.md) (`9` unit tests in [`test_workload_benchmark.py`](../../engineering/distributed-systems/test_workload_benchmark.py), all passing) evaluate `2,000` deterministic `TaskEnvelope` records (`--seed 20261214 --count 2000`) on Python `3.9.6` (`macOS-15.7.2-arm64-arm-64bit`).

### 5.1 Compact JSON vs. Length-Prefixed Binary Framing

| Metric | Compact JSON | Binary Framed (`!I` + `!2sBBBBQ` + `!H` fields) | Delta |
| :--- | ---: | ---: | ---: |
| Total Wire Bytes | `632,004 B` | `424,850 B` | `-207,154 B` (`-32.78%`) |
| Mean Payload Bytes | `316.00 B` | `212.43 B` | `-103.58 B` |
| Encode Elapsed / Throughput | `0.026590 s` / `75,217.3 msg/s` | `0.004082 s` / `489,950.9 msg/s` | `-84.65%` / `6.51x` |
| Encode p50 / p95 / p99 (`us`) | `12.08` / `14.79` / `39.93` | `1.83` / `2.08` / `2.38` | — |
| Decode Elapsed / Throughput | `0.010328 s` / `193,643.6 msg/s` | `0.010913 s` / `183,271.9 msg/s` | `+5.66%` / `0.95x` |
| Decode p50 / p95 / p99 (`us`) | `4.04` / `4.38` / `6.29` | `3.88` / `4.46` / `17.01` | — |

### 5.2 Unbounded vs. Bounded Queue Backpressure
Across `29` seeded bursts (`48–96` messages/burst, `3.0 ms` inter-burst pauses, `150 us` simulated consumer service delay):

| Metric | Unbounded (`maxsize=0`) | Bounded (`maxsize=64`, `put_nowait`) |
| :--- | ---: | ---: |
| Submitted / Completed | `2,000` / `2,000` | `2,000` / `564` |
| Shed (Dropped) | `0` (`0.00%`) | `1,436` (`71.80%`) |
| Max Queue Depth | `1,520` | `64` (`max_queue_depth <= 64` held) |
| Completed Throughput | `4,645.3 msg/s` | `4,890.3 msg/s` |
| Queueing Latency p50 / p95 / p99 (`us`) | `171,418.6` / `290,390.0` / `303,492.2` | `11,042.9` / `12,839.0` / `13,229.6` |
| Total Run Elapsed | `0.4305 s` | `0.1153 s` |

Bounding the queue prevented a `1,520`-message backlog (`76%` of total workload) and cut **p99 queueing latency by ~22.9x** (from `303.5 ms` to `13.2 ms`), demonstrating why bounded capacity plus explicit shedding/upstream backpressure is essential to protect tail latency and memory safety.

---

## 6. GC-05: Responsible Disclosure Governance & Evidence Workflow

[`research/vulnerability-reports/VDP_SCOPE_RUBRIC.md`](../vulnerability-reports/VDP_SCOPE_RUBRIC.md) and [`research/vulnerability-reports/EVIDENCE_LOG_TEMPLATE.md`](../vulnerability-reports/EVIDENCE_LOG_TEMPLATE.md) establish a mandatory pre-engagement gate and gitignored evidence lifecycle:
- **Mandatory Go/No-Go Gate (`G1`–`G6`):** Requires an archived policy snapshot in `private/`, explicit asset scope confirmation, unambiguous safe-harbor terms, two-researcher-owned-test-account isolation for IDOR/BOLA checks, rate-limit compliance (`<= 2 req/s` conservative default when unstated), prohibited-action sign-off (no DoS, no social engineering, no bulk exfiltration, no pre-disclosure), and initialized gitignored logging. Any failed or uncertain gate defaults to **NO-GO**.
- **Evidence Integrity & Sanitization:** Active logs and embargoed submissions live exclusively inside gitignored `private/` and `embargoed/` directories, tracking UTC ISO-8601 action logs, minimal redacted HTTP reproductions, and raw vs. sanitized SHA-256 hashes alongside vendor acknowledgement and disclosure SLA milestones.

---

## 7. Cross-Cutting Synthesis & Limitations

### Synthesis Across Divisions
1. **Unambiguous canonical encoding is universal:** Length-prefixed transcript hashing (`GC-01`), canonical JSON argument hashing (`GC-03`), `Path.resolve()` confinement (`GC-02`/`GC-03`), and binary frame length headers (`GC-04`) all eliminate parser differentials and concatenation ambiguity.
2. **Defense-in-depth requires orthogonal gates:** Neither heuristic prompt classification (`50.00%` TPR) nor delimiter checks (`25.00%` TPR) nor tool gates (`25.00%` TPR) suffice alone; combining provenance taint tracking, strict schema validation, and single-use cryptographic approval tokens turns fragile prompt-level filters into enforceable execution boundaries.
3. **Explicit resource bounds prevent availability failures:** Streaming chunk caps (`forensic_parser.py`), recursion/record limits (`binary_bounds_lab.py`), MCP payload caps (`mcp_input_validator.py`), and bounded queues (`workload_benchmark.py`) convert unbounded memory/latency growth into deterministic, testable errors or shedding decisions.

### Honest Limitations
- **Synthetic evaluation scope:** `prompt_injection_eval.py` (`24` samples) and `tool_auth_harness.py` (`11` scenarios) validate deterministic architectural invariants, not adversarial robustness against unseen obfuscation, multi-turn semantic jailbreaks, or real LLM stochasticity.
- **In-process concurrency & OS timer granularity:** `workload_benchmark.py` runs producer and consumer threads under one CPython GIL rather than across separate hosts, and macOS `time.sleep(0.00015)` granularity yields ~`4.6k–4.9k msg/s` effective drain rather than true hardware microsecond pacing.
- **Pure-Python decoding cost:** Binary framing achieves `6.51x` faster encoding than `json.dumps(..., sort_keys=True)` on `2,000` records, while decoding remains near parity (`0.95x`) because CPython's `_json` extension runs in C.

---

## 8. Reproducibility Ledger

All verification commands below were executed on Python `3.9.6` from the `GC-ToolKit/` root and passed without skipped or modified assertions:

```bash
# GC-01: Test vectors (19/19), transcript binding PoC, and unit tests (6 + 9 + 11 + 11 = 37)
python3 tools/crypto-toolkit/test_vector_harness.py
python3 cryptography/modern/transcript_binding_poc.py
python3 -m unittest discover -s tools/crypto-toolkit -p "test_*.py"
python3 -m unittest discover -s cryptography/modern -p "test_*.py"
python3 -m unittest discover -s cryptography/classical -p "test_*.py"
python3 -m unittest discover -s cryptography/cryptanalysis -p "test_*.py"

# GC-02: Forensic automation & security labs unit tests (10 + 14 = 24)
python3 -m unittest discover -s tools/ctf-automation -p "test_*.py"
python3 -m unittest discover -s tools/security-labs -p "test_*.py"

# GC-03: Prompt-injection matrix (24 samples), agent boundary (11/11), and unit tests (7 + 9 + 8 = 24)
python3 ai-security/llm-security/prompt_injection_eval.py
python3 ai-security/agent-security/tool_auth_harness.py
python3 -m unittest discover -s ai-security/llm-security -p "test_*.py"
python3 -m unittest discover -s ai-security/mcp-security -p "test_*.py"
python3 -m unittest discover -s ai-security/agent-security -p "test_*.py"

# GC-04: Reproducible benchmark & unit tests (9 + 6 = 15)
python3 engineering/distributed-systems/workload_benchmark.py --seed 20261214 --count 2000 --markdown
python3 -m unittest discover -s engineering/distributed-systems -p "test_*.py"
python3 -m unittest discover -s engineering/algorithms -p "test_*.py"
```
