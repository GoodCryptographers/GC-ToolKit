# ASIS CTF Finals 2026 — Preparation Checklist

**Last Verified:** `2026-12-21T07:00:47Z` (`2026-12-21 12:30:47 IST / Asia/Kolkata`)  
**Status:** `Postponed` per CTFtime (`2026-12-20`) — original window countdown `6d 6h 59m`

## Event Summary
- **Event:** ASIS CTF Finals 2026
- **Track:** Cryptography / CTF (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2026-12-27T14:00:00Z`
- **Start (IST / `Asia/Kolkata`):** `2026-12-27 19:30:00 IST`
- **End (UTC):** `2026-12-28T14:00:00Z` (24 hours)
- **End (IST / `Asia/Kolkata`):** `2026-12-28 19:30:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** CTFtime weight: `99.38` — **Eligibility verification required** (see Section 1)
- **CTFtime URL:** https://ctftime.org/event/3062/
- **Official Portal:** https://asisctf.com/
- **Participation Mode:** Team (single unified team name; dynamic scoring)

> [!WARNING]
> **Postponed & Qualification / Invitation Check Required:** As of `2026-12-20`, CTFtime reports **ASIS CTF Finals 2026** as **Postponed** (originally scheduled `2026-12-27T14:00:00Z` – `2026-12-28T14:00:00Z`). ASIS CTF Finals is also traditionally **invitation-only** for teams that qualified via **ASIS CTF Quals 2026** (held August 29–30, 2026). Monitor https://asisctf.com/ and https://ctftime.org/event/3062/ for rescheduled dates and whether `GoodCryptographers` has a qualifying invitation/token or an open/unranked track.

## 1. Eligibility, Registration & Rules
- [ ] Verify qualification/invitation status on https://asisctf.com/ and https://ctftime.org/event/3062/ (confirm whether registration is invite-only from ASIS CTF Quals 2026 or open to non-qualifiers).
- [ ] If eligible, register the team under a single unified name (`GoodCryptographers`) prior to `2026-12-27T13:00:00Z` (`18:30 IST`) and link the CTFtime profile.
- [ ] Confirm official flag format (standard ASIS format is `ASIS{...}` unless overridden per challenge), dynamic scoring rules, and any AI/automation or write-up submission requirements.
- [ ] Review anti-cheating and infrastructure rules (no flag sharing across teams, no platform sabotage or DoS).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once confirmed.

## 2. Local Workspace, Operational Hygiene & Ready-to-Run Commands
Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored
git status --ignored

# 2. Pre-flight check of offline NIST/RFC crypto test vectors
python3 tools/crypto-toolkit/test_vector_harness.py

# 3. Scaffold a local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event asis-ctf-finals-2026 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/asis-ctf-finals-2026/<challenge>/artifacts/<artifact-file>
```

Checklist:
- [ ] Confirm `private/` and `embargoed/` remain strictly gitignored (`git status --ignored`).
- [ ] Keep all flags, credentials, challenge files, and live solve scripts inside `private/competitions/asis-ctf-finals-2026/`.

## 3. Research-Grade Cryptography & CTF Readiness
ASIS CTF Finals is known for deep, research-grade cryptography alongside hard pwn/rev/web challenges. Prepare the local (non-git) environment ahead of time:
- [ ] Verify local Python 3 + `pycryptodome`, `sympy`, `gmpy2`, `z3-solver`, and **SageMath** (for LLL/BKZ lattice reduction, Gröbner bases, Coppersmith univariate/multivariate bounds, and elliptic-curve / finite-field algebra).
- [ ] Refresh high-frequency advanced crypto patterns:
  - Lattice-based attacks (HNP/biased ECDSA, truncated LCGs, knapsack/subset-sum, NTRU/LWE toy parameter breaks).
  - Algebraic & number-theoretic cryptanalysis (Coppersmith variants, resultant/Gröbner root finding, Pohlig-Hellman / pairing / isogeny reductions).
  - Custom block/stream cipher & sponge/MAC constructions (differential/linear trails, algebraic degree, slide/meet-in-the-middle, nonce-reuse forgery).
- [ ] **Secondary tracks (Pwn / Rev / Web / Misc):** Ensure isolated container/VM environment for untrusted binaries and clean HTTP inspection tooling.
- [ ] **24-hour pacing:**
  - Hours 0–2 (`19:30–21:30 IST`): Full board triage; identify tractable Crypto challenges and verify challenge attachments locally.
  - Hours 2–16: Deep algebraic/lattice cryptanalysis sprints with 90-minute progress checkpoints.
  - Hours 16–24: Converge on near-solves, submit verified flags, and archive reproducible local solve scripts.

## 4. Post-Event Wrap-Up
- [ ] Record final official placement, score, and category solve totals in `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (if eligible and competing).
- [ ] Publish permitted write-ups using `writeups/TEMPLATE.md` only after the event ends and organizer rules allow, stripping any restricted artifacts.
- [ ] Log generalized cryptanalysis techniques or reusable test vectors via `.github/ISSUE_TEMPLATE/research-item.md`.
