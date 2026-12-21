# GC-ToolKit Handoff — Resume the Public Competition and Research Toolkit

**Date:** 2026-12-16  
**Branch:** `main`  
**Base commit:** `5c23d78` (`Complete remaining GC-ToolKit tracks, classical/algorithms modules, 2027 roadmap, and GC-TK-PAPER-001`)  
**Workspace:** `/Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-ToolKit`  
**Mission:** Continue GC-ToolKit as an authorized, Python-standard-library-first competition and security-research toolkit.

## 1. Repository purpose

GC-ToolKit is the public-facing GoodCryptographers toolkit for:

- Cryptography and cryptanalysis.
- CTF and defensive automation.
- LLM, agent, and MCP security evaluation.
- Algorithms and distributed-systems lab code.
- Competition planning and reproducible research.

The repository must remain public-safe:

- No private challenge solutions or flags.
- No embargoed details.
- No customer, personal, or credential data.
- No unauthorized exploit or vulnerability claims.
- Keep private and embargoed material outside tracked public paths.

Read `README.md`, `SECURITY.md`, `docs/REPOSITORY_MAP.md`, and `CONTRIBUTING.md` before changing repository behavior.

## 2. Current worktree state

The repository is on `main` at `5c23d78` with 14 modified tracked files. Major changed areas:

- `.github/workflows/ci.yml`
- AI agent-security harness and tests
- MCP input-validator implementation and tests
- Cryptanalytic primitives and tests
- Transcript-binding proof and tests
- Distributed-systems workload benchmark and tests
- CTF forensic parser and tests
- Competition tracker
- GC-TK-PAPER-001 publication

Do not assume the worktree is clean or wholesale-revert any file. Review diffs before edits and preserve unrelated user changes.

## 3. Verification baseline

All focused unittest suites currently pass (129 tests across 12 suites on Python 3.9.6):

- Crypto toolkit (`tools/crypto-toolkit`): 6 tests (+ 19/19 official RFC/NIST test vectors via `test_vector_harness.py`)
- Modern cryptography (`cryptography/modern`): 9 tests (+ `transcript_binding_poc.py` demo)
- Classical cryptography (`cryptography/classical`): 11 tests
- Cryptanalysis (`cryptography/cryptanalysis`): 16 tests
- CTF automation (`tools/ctf-automation`): 14 tests
- Security labs (`tools/security-labs`): 14 tests
- Wireshark tail (`tools/wireshark-tail`): 8 tests
- LLM security (`ai-security/llm-security`): 7 tests
- MCP security (`ai-security/mcp-security`): 13 tests
- Agent security (`ai-security/agent-security`): 12 tests
- Distributed systems (`engineering/distributed-systems`): 13 tests
- Algorithms (`engineering/algorithms`): 6 tests

The CI workflow verifies:

- Python 3.9 and 3.11.
- Future annotations in every Python source file.
- Standard-library-only imports in repository modules.
- Private/embargoed directories are not tracked.
- Unittest suites across every division.

## 4. Current design conventions

### Python constraints

- Runtime code uses the Python standard library unless a directory or test explicitly documents an exception.
- Source files should include `from __future__ import annotations`.
- CI rejects external imports not already represented by a local module or the Python standard library.
- Use `unittest`, not pytest, as the primary test framework.
- Keep CLIs deterministic and reproducible when practical.

### Public/private boundary

- `private/` and `embargoed/` are local-only or intentionally excluded public areas.
- Challenge-specific private material belongs outside public repository paths.
- Competition write-ups must not publish flags or solutions before event/rules permit it.
- Authorized scope and responsible-disclosure constraints apply to all security research.

### Competition tracking

Primary planning files:

- `competitions/COMPETITION_TRACKER.csv`
- `competitions/SCORECARD.md`
- `competitions/STATUS_DASHBOARD.md`
- `competitions/2026/`
- `competitions/2027/`

Track entries, placements, solved challenges, permitted write-ups, tools, accepted submissions, disclosed findings, and prizes separately. Registration or practice-platform badges are not placements.

## 5. Recommended next work

### Priority 1: Complete and inspect CI modifications

Review the diff in `.github/workflows/ci.yml` and preserve or improve the existing CI matrix and guards.

Before merging or committing:

```bash
python3 -m unittest discover -s . -p 'test_*.py' -v
python3 tools/crypto-toolkit/test_vector_harness.py
python3 -m unittest discover -s tools/security-labs -p 'test_*.py' -v
```

If tests pass locally, also verify the CI AST guard for future annotations and external imports.

### Priority 2: Harden AI and MCP security modules

Focus on:

- `ai-security/agent-security/tool_auth_harness.py`
- `ai-security/agent-security/test_tool_auth_harness.py`
- `ai-security/mcp-security/mcp_input_validator.py`
- `ai-security/mcp-security/test_mcp_input_validator.py`

Potential resume goals:

- Add adversarial parser cases.
- Ensure fail-closed behavior.
- Verify that tool authorization and input validation do not rely on untrusted string shape assumptions.
- Keep demonstrations synthetic and bounded.

### Priority 3: Verify cryptographic and CTF tooling

Inspect:

- `cryptography/cryptanalysis/ctf_crypto_primitives.py`
- `cryptography/cryptanalysis/test_ctf_crypto_primitives.py`
- `cryptography/modern/transcript_binding_poc.py`
- `tools/ctf-automation/forensic_parser.py`
- `tools/ctf-automation/test_ctf_tools.py`

Goals:

- Ensure test vectors are reproducible.
- Keep cryptographic educational implementations clearly separated from production claims.
- Verify parser and forensic behavior against malformed, binary, and boundary inputs.
- Avoid adding secrets or real challenge artifacts to public fixtures.

### Priority 4: Improve distributed-systems benchmark coverage

Inspect:

- `engineering/distributed-systems/workload_benchmark.py`
- `engineering/distributed-systems/test_workload_benchmark.py`

Goals:

- Add reproducible workload profiles.
- Verify queue bounds, framing, shutdown, and seeded behavior.
- Preserve stdlib-only design and CLI output stability.

### Priority 5: Complete competition and publication backlog

Review:

- `research/RESEARCH_BACKLOG.md`
- `research/publications/GC-TK-PAPER-001-Applied-Crypto-And-AI-Security-Boundaries.md`
- `competitions/COMPETITION_TRACKER.csv`
- `competitions/2026/` and `competitions/2027/`

Goals:

- Update only verified competition entries and outcomes.
- Publish write-ups only when competition rules permit.
- Keep private preparation and embargoed work outside public tracked files.

## 6. First resume commands

```bash
cd /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-ToolKit
git --no-pager status --short
git branch --show-current
git --no-pager log -1 --oneline
python3 -m unittest discover -s . -p 'test_*.py' -v
```

Then run scoped suites based on the active thread:

```bash
python3 -m unittest discover -s ai-security/mcp-security -p 'test_*.py' -v
python3 -m unittest discover -s ai-security/agent-security -p 'test_*.py' -v
python3 -m unittest discover -s cryptography/cryptanalysis -p 'test_*.py' -v
python3 -m unittest discover -s tools/ctf-automation -p 'test_*.py' -v
python3 -m unittest discover -s engineering/distributed-systems -p 'test_*.py' -v
```

## 7. Resume instruction

Priorities 1–4 are complete with **129/129** unittest tests across all 12 suites + **19/19** official crypto vectors (`tools/crypto-toolkit/test_vector_harness.py`) + `cryptography/modern/transcript_binding_poc.py` + **26/26** Python files passing the CI AST `from __future__ import annotations` and stdlib-only import guard on Python 3.9.6:

- **Priority 1 & 2:** CI Python matrix + AST stdlib/annotations guard verification, and AI/MCP boundary hardening across `ai-security/mcp-security/mcp_input_validator.py` and `ai-security/agent-security/tool_auth_harness.py`.
- **Priority 3:** Adversarial/boundary unit test coverage in `cryptography/cryptanalysis/test_ctf_crypto_primitives.py` (16/16 tests) and `tools/ctf-automation/test_ctf_tools.py` (14/14 tests), plus `tools/ctf-automation/forensic_parser.py` hardening (`orig_filename` inspection for NUL-byte ZIP entry names and `FileNotFoundError` check in `inspect_zip_safety`).
- **Priority 4:** Named seeded workload profiles (`"balanced"`, `"bursty_shed"`, `"tight_backpressure"`, `"high_fanout"`) via `PROFILES` and `--profile` in `engineering/distributed-systems/workload_benchmark.py` (preserving backward-compatible default CLI output) and `engineering/distributed-systems/test_workload_benchmark.py` (13/13 tests).
- **Priority 5 (Dec 21 checkpoint):** Recorded `BSides Algiers 2026` and `BackdoorCTF 2026` as `Did not participate` (keeping all `SCORECARD.md` competition counters strictly at `0`), marked `ASIS CTF Finals 2026` as `Postponed` per CTFtime (`2026-12-20`), refreshed `competitions/STATUS_DASHBOARD.md` and `competitions/COMPETITION_TRACKER.csv`, completed all 6 Q1 2027 prep checklists under `competitions/2027/` (`gaianspace-perihelion-2027`, `uoftctf-2027`, `rawstrix-ctf-2027`, `bitsctf-2027`, `la-ctf-2027`, `ehax-ctf-2027`), updated `competitions/2027/Q1_2027_ROADMAP.md` and `competitions/STATUS_DASHBOARD.md` with all prep links, refreshed countdowns, and 7 additional gitignored starter workspaces (11 Q1 2027 total under `private/competitions/`), and populated `competitions/SCORECARD.md` Section 4 (`Released Tools` = `6`, synced to `STATUS_DASHBOARD.md`) while keeping all other scorecard counters at `0`.

Continue Priority 5 incrementally without breaking Python 3.9+ stdlib-only constraints or tracking `private/` / `embargoed/`.
