# LA CTF 2027 — Preparation Checklist

**Last Verified:** `2026-12-21T11:38:44Z` (`2026-12-21 17:08:44 IST / Asia/Kolkata`)  
**Registration Status:** `Not started` (`eligibility_checked = No`)

## Event Summary
- **Event:** LA CTF 2027
- **Track:** Cryptography / CTF (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2027-02-20T02:00:00Z`
- **Start (IST / `Asia/Kolkata`):** `2027-02-20 07:30:00 IST`
- **End (UTC):** `2027-02-22T02:00:00Z` (48 hours)
- **End (IST / `Asia/Kolkata`):** `2027-02-22 07:30:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: `75.96`; strong crypto & web tracks)
- **CTFtime URL:** https://ctftime.org/event/3515/
- **Official Portal:** https://lac.tf/
- **Participation Mode:** Team (Open; verify final team-size cap and AI/LLM rules on official portal/Discord)

## 1. Eligibility, Registration & Rules
- [ ] Confirm open international online eligibility, final team-size cap, and registration instructions on https://lac.tf/ and https://ctftime.org/event/3515/.
- [ ] Register `GoodCryptographers` before `2027-02-20T01:00:00Z` (`06:30 IST`) and link the CTFtime team profile.
- [ ] Join the official LA CTF Discord and confirm final **AI/LLM policy**, flag format, dynamic instance rules, rate limits, and write-up embargo window.
- [ ] Confirm prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once registration and rules are verified.

## 2. Local Workspace & Ready-to-Run `GC-ToolKit` Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/la-ctf-2027/starter-crypto/`
- `private/competitions/la-ctf-2027/starter-web/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight checks of offline NIST/RFC crypto vectors, transcript binding, and cryptanalysis primitives
python3 tools/crypto-toolkit/test_vector_harness.py
python3 cryptography/modern/transcript_binding_poc.py
python3 -m unittest discover -s cryptography/cryptanalysis -p "test_*.py" -v

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event la-ctf-2027 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/la-ctf-2027/<challenge>/artifacts/<artifact-file>
```

> [!TIP]
> If final organizer rules prohibit AI tools/assistants, launch VS Code in an isolated Strict No-AI profile (`--disable-extensions` with separate `--user-data-dir` and `--extensions-dir`, and built-in `chat.disableAIFeatures: true`, `chat.agent.enabled: false`, `chat.mcp.enabled: false`, `editor.inlineSuggest.enabled: false`) pointed at `private/competitions/la-ctf-2027/`.

Checklist:
- [ ] Verify `git status --ignored` shows `private/` and `embargoed/` are ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/la-ctf-2027/`.

## 3. 48-Hour Pacing & Category Triage Plan
- [ ] **Opening triage (Hours 0–2, `07:30–09:30 IST` Sat):** Map all categories (prioritizing **Crypto** and **Web**, plus Pwn/Rev/Forensics/Misc) and queue fast warm-up solves.
- [ ] **Flagship sprint (Hours 2–36):** Highest-weight event of Q1 2027 (`75.96`); keep `cryptography/modern/aead_api_pitfalls.md`, `cryptography/modern/transcript_binding.md`, `cryptography/cryptanalysis/ctf_crypto_primitives.py`, and `ctf/web/WEB_TRIAGE_PLAYBOOK.md` ready. Timebox stuck challenges at 60 minutes before rotating.
- [ ] **Endgame convergence (Hours 36–48, Sun evening into `07:30 IST` Mon):** Prioritize high-point near-solves, verify flag submissions, and archive clean local reproduction scripts.
- [ ] **Turnaround check:** Note the 5-day gap before `EHAX CTF 2027` (`2027-02-27T06:30:00Z`) — wrap up LA CTF notes promptly.

## 4. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (track entries, placements, and solved challenges separately).
- [ ] Publish flagship crypto/web write-ups using `writeups/TEMPLATE.md` only after the organizer embargo ends, stripping all secrets/private artifacts.
- [ ] Log reusable tooling improvements or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
