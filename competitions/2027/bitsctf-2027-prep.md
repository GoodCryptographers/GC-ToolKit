# BITSCTF 2027 — Preparation Checklist

**Last Verified:** `2026-12-21T11:38:44Z` (`2026-12-21 17:08:44 IST / Asia/Kolkata`)  
**Registration Status:** `Not started` (`eligibility_checked = No`)

## Event Summary
- **Event:** BITSCTF 2027
- **Track:** CTF / Cryptography (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2027-02-05T06:30:00Z`
- **Start (IST / `Asia/Kolkata`):** `2027-02-05 12:00:00 IST`
- **End (UTC):** `2027-02-07T06:30:00Z` (48 hours)
- **End (IST / `Asia/Kolkata`):** `2027-02-07 12:00:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: `28.32`)
- **CTFtime URL:** https://ctftime.org/event/3533/
- **Official Portal:** https://ctf.bitskrieg.in/
- **Participation Mode:** Team (Open; verify final team-size cap and AI/LLM rules on official portal/Discord)

## 1. Eligibility, Registration & Rules
- [ ] Confirm open international online eligibility, final team-size cap, and registration instructions on https://ctf.bitskrieg.in/ and https://ctftime.org/event/3533/.
- [ ] Register `GoodCryptographers` before `2027-02-05T05:30:00Z` (`11:00 IST`) and link the CTFtime team profile.
- [ ] Join the official BITSCTF Discord and confirm final **AI/LLM policy**, flag format, dynamic instance rules, rate limits, and write-up embargo window.
- [ ] Confirm prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once registration and rules are verified.

## 2. Local Workspace & Ready-to-Run `GC-ToolKit` Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/bitsctf-2027/starter-crypto/`
- `private/competitions/bitsctf-2027/starter-web/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight checks of offline NIST/RFC crypto vectors and cryptanalysis primitives
python3 tools/crypto-toolkit/test_vector_harness.py
python3 -m unittest discover -s cryptography/cryptanalysis -p "test_*.py" -v

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event bitsctf-2027 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/bitsctf-2027/<challenge>/artifacts/<artifact-file>
```

> [!TIP]
> If final organizer rules prohibit AI tools/assistants, launch VS Code in an isolated Strict No-AI profile (`--disable-extensions` with separate `--user-data-dir` and `--extensions-dir`, and built-in `chat.disableAIFeatures: true`, `chat.agent.enabled: false`, `chat.mcp.enabled: false`, `editor.inlineSuggest.enabled: false`) pointed at `private/competitions/bitsctf-2027/`.

Checklist:
- [ ] Verify `git status --ignored` shows `private/` and `embargoed/` are ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/bitsctf-2027/`.

## 3. 48-Hour Pacing & Category Triage Plan
- [ ] **Opening triage (Hours 0–12, `12:00–00:00 IST` Fri):** Leverage the IST-noon start to map all categories (Crypto, Web, Pwn, Rev, Forensics, OSINT) and sweep easy/medium solves across the board.
- [ ] **Mid-event depth (Hours 12–36):** Stress-test `ctf/forensics/FORENSICS_TRIAGE_PLAYBOOK.md`, `ctf/pwn/PWN_EXPLOIT_PLAYBOOK.md`, `ctf/osint/OSINT_METHODOLOGY_PLAYBOOK.md`, and `ctf/web/WEB_TRIAGE_PLAYBOOK.md` alongside `GC-01` Crypto scripts; cap stuck challenges at 60 minutes before rotating.
- [ ] **Endgame convergence (Hours 36–48, Sun morning into `12:00 IST`):** Prioritize high-point near-solves, double-check flag submissions, and archive clean local reproduction scripts.

## 4. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (track entries, placements, and solved challenges separately).
- [ ] Publish rule-compliant write-ups using `writeups/TEMPLATE.md` only after the organizer embargo ends, stripping all secrets/private artifacts.
- [ ] Log reusable tooling improvements or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
