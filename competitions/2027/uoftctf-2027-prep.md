# UofTCTF 2027 — Preparation Checklist

**Last Verified:** `2026-12-21T07:00:47Z` (`2026-12-21 12:30:47 IST / Asia/Kolkata`)  
**Registration Status:** `Not started` (`eligibility_checked = No`)

## Event Summary
- **Event:** UofTCTF 2027
- **Track:** CTF / Cryptography (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2027-01-09T00:00:00Z`
- **Start (IST / `Asia/Kolkata`):** `2027-01-09 05:30:00 IST`
- **End (UTC):** `2027-01-11T00:00:00Z` (48 hours)
- **End (IST / `Asia/Kolkata`):** `2027-01-11 05:30:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: `50.00`; `Days 16-30 target` in tracker)
- **CTFtime URL:** https://ctftime.org/event/3508/
- **Official Portal:** https://ctf.uoftctf.org/
- **Participation Mode:** Team (historically **Open Division** globally + **UofT Division** with no strict team-size cap; verify final 2027 team-size and AI/LLM rules on official portal/Discord closer to launch)

## 1. Eligibility, Registration & Rules
- [ ] Confirm Open Division eligibility, final team-size policy, and registration instructions on https://ctf.uoftctf.org/ and https://ctftime.org/event/3508/.
- [ ] Register `GoodCryptographers` before `2027-01-08T23:00:00Z` (`2027-01-09 04:30 IST`) and link the CTFtime team profile.
- [ ] Join the official UofTCTF Discord and confirm final **AI/LLM policy**, flag format, dynamic instance rules, rate limits, and write-up embargo window.
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once confirmed.

## 2. Local Workspace & Ready-to-Run `GC-ToolKit` Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/uoftctf-2027/starter-crypto/`
- `private/competitions/uoftctf-2027/starter-web/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight checks of offline NIST/RFC crypto vectors and cryptanalysis primitives
python3 tools/crypto-toolkit/test_vector_harness.py
python3 -m unittest discover -s cryptography/cryptanalysis -p "test_*.py" -v

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event uoftctf-2027 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/uoftctf-2027/<challenge>/artifacts/<artifact-file>
```

Checklist:
- [ ] Verify `git status --ignored` shows `private/` and `embargoed/` are ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/uoftctf-2027/`.
- [ ] If final organizer rules restrict AI usage, launch VS Code in an isolated Strict No-AI profile pointed at `private/competitions/uoftctf-2027/`.

## 3. 48-Hour Pacing & Category Triage Plan
- [ ] **Opening triage (Hours 0–2, `05:30–07:30 IST` Sat):** Map all categories (Crypto, Web, Pwn, Rev, Forensics, Misc), claim fast warm-up solves, and prioritize `GC-01` Crypto (`ctf_crypto_primitives.py`, `cryptography/modern/`) plus `GC-02` Web/Forensics.
- [ ] **Weekend shift coverage (Hours 2–36):** Rotate across IST daytime/evening focus blocks; cap stuck challenges at 60 minutes before sharing notes or switching tracks.
- [ ] **Endgame convergence (Hours 36–48, Sun evening into `05:30 IST` Mon):** Prioritize high-point near-solves, verify flag submissions, and archive clean local reproduction scripts.
- [ ] **Target:** First high-weight (`50.00`) 48-hour team push of 2027; aim for strong scoreboard placement and 2+ post-embargo write-ups.

## 4. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (track entries, placements, and solved challenges separately).
- [ ] Publish 2+ rule-compliant write-ups using `writeups/TEMPLATE.md` after embargo ends, stripping all secrets/private artifacts.
- [ ] Log reusable tooling improvements or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
