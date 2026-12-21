# BackdoorCTF 2026 — Preparation Checklist

**Last Verified:** `2026-12-21T07:00:47Z` (`2026-12-21 12:30:47 IST / Asia/Kolkata`)  
**Registration / Outcome Status:** `Did not participate` (`eligibility_checked = Yes`; event window closed `2026-12-20T12:00:00Z`; `0` entries/placements recorded in `competitions/SCORECARD.md`)

## Event Summary
- **Event:** BackdoorCTF 2026 (organized by InfoSecIITR, IIT Roorkee)
- **Track:** CTF / Cryptography (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2026-12-19T12:00:00Z`
- **Start (IST / `Asia/Kolkata`):** `2026-12-19 17:30:00 IST`
- **End (UTC):** `2026-12-20T12:00:00Z` (24 hours)
- **End (IST / `Asia/Kolkata`):** `2026-12-20 17:30:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: `77.38`)
- **CTFtime URL:** https://ctftime.org/event/3472/
- **Official Registration & Competition Portal:** https://backdoor.infoseciitr.in/
- **Participation Mode:** Team (two divisions: **Open Division** [LLM-assisted, default] and **Human-Led Division** [Low-LLM, opt-in during registration])

## 1. Eligibility, Registration & Rules
- [x] Register `GoodCryptographers` on https://backdoor.infoseciitr.in/ (`registration_status = Registered`, `eligibility_checked = Yes`).
- [ ] Confirm selected target division and teammate invite-code joins prior to `2026-12-19T11:00:00Z` (`16:30 IST`):
  - **Open Division:** LLM-assisted (default).
  - **Human-Led Division:** Low-LLM usage (opt-in required during registration; separate prize pool & special category bonuses such as Pwn/Rev achievements).
- [ ] Confirm team-size caps, prize-verification write-up requirements, and CTFtime team linking (`GoodCryptographers`).
- [ ] Join the official BackdoorCTF Discord linked on https://backdoor.infoseciitr.in/ and review official rules (no DoS/infrastructure attacks, dynamic instance rules, rate limits, flag format).
- [ ] Confirm write-up embargo window and submission requirements (high-weight events often require timely write-ups for prize/placement verification).
- [x] Update `registration_status` (`Registered`) and `eligibility_checked` (`Yes`) in `competitions/COMPETITION_TRACKER.csv`.

## 2. Local Workspace, Operational Hygiene & Ready-to-Run Commands
Pre-scaffolded local starter directory (strictly gitignored under `private/competitions/`):
- `private/competitions/backdoorctf-2026/starter-crypto/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored
git status --ignored

# 2. Pre-flight check of offline NIST/RFC crypto test vectors
python3 tools/crypto-toolkit/test_vector_harness.py
python3 tools/crypto-toolkit/test_vector_harness.py --primitive sha256 --json

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event backdoorctf-2026 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/backdoorctf-2026/<challenge>/artifacts/<artifact-file>
```

Checklist:
- [ ] Confirm `private/` and `embargoed/` remain strictly gitignored (`git status --ignored`).
- [ ] Keep all flags, instance endpoints, credentials, and raw challenge sources inside `private/competitions/backdoorctf-2026/` during the event.

## 3. Cryptography Readiness Checklist (Primary Track)
- [ ] Verify local Python 3 environment with standard cryptanalysis libraries (`pycryptodome`, `sympy`, `gmpy2`, `z3-solver`) and optional SageMath availability in a dedicated local venv (outside git).
- [ ] Prepare clean local reference snippets for common CTF cryptography classes:
  - RSA pitfalls (small `e`, Wiener/Boneh-Durfee, Franklin-Reiter, Hastad broadcast, Coppersmith/partial key exposure, LSB/padding oracles).
  - Block cipher & AEAD misuse (ECB cut-and-paste, CBC bit-flipping/padding oracle, CTR/GCM nonce reuse and GHASH forgery).
  - Elliptic curves & discrete log (Pohlig-Hellman, invalid-curve attacks, anomalous curves / Smart's attack, biased-nonce ECDSA / LLL HNP).
  - PRNG & hash weaknesses (MT19937 state recovery, LCG parameter recovery, length extension, weak lattice/knapsack constructions).
- [ ] Verify `GC-ToolKit` crypto utilities and unit tests pass locally before kickoff (`python3 -m unittest discover -s . -p "test_*.py" -v`).

## 4. General CTF Readiness Checklist (Secondary Tracks)
- [ ] **Web:** Local HTTP inspection client, JWT/cookie decoder, SSRF/template/deserialization checklist (only against authorized challenge instances).
- [ ] **Reversing & Pwn:** Disassembler/decompiler ready, `gdb` + `pwntools` in local venv, container/VM isolation notes for untrusted binaries.
- [ ] **Forensics & Misc:** File-carving, archive/image/pcap inspection utilities (`file`, `strings`, `tshark`/`scapy`, `exiftool`).
- [ ] **Pacing for 24-hour sprint:**
  - Hours 0–2: Full board triage, prioritize Crypto track first and fast secondary-track solves.
  - Hours 2–16: Deep dives on medium/hard Crypto and Web/Rev challenges with 60–90 minute checkpoints.
  - Hours 16–24: Finalize partially solved challenges, double-check flag submissions, and archive clean solve scripts locally.

## 5. Post-Event Wrap-Up
- [ ] Record final official placement, score, and category solve totals in `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md`.
- [ ] Prepare and publish permitted write-ups using `writeups/TEMPLATE.md` only after the event ends and publication is allowed.
- [ ] Extract generalized, challenge-agnostic primitives or test vectors into `tools/` or `cryptography/` as tracked research items.
