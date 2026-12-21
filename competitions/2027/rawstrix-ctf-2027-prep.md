# Rawstrix CTF 2027 — Preparation Checklist

**Last Verified:** `2026-12-21T11:38:44Z` (`2026-12-21 17:08:44 IST / Asia/Kolkata`)  
**Registration Status:** `Not started` (`eligibility_checked = No`)

## Event Summary
- **Event:** Rawstrix CTF 2027
- **Track:** CTF (GC-02 CTF & Offensive Security, GC-01 Cryptography)
- **Start (UTC):** `2027-01-26T04:30:00Z`
- **Start (IST / `Asia/Kolkata`):** `2027-01-26 10:00:00 IST`
- **End (UTC):** `2027-01-27T04:30:00Z` (24 hours)
- **End (IST / `Asia/Kolkata`):** `2027-01-27 10:00:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: unlisted/pending)
- **CTFtime URL:** https://ctftime.org/event/3530/
- **Official Portal:** https://rawstrix.com/ctf/
- **Participation Mode:** Solo or Team (**up to 4 members**; verify final rules on official portal/Discord)

## 1. Eligibility, Registration & Rules
- [ ] Confirm open international online eligibility and team-size cap (**Solo or Team up to 4 members**, unique individual accounts, single team per participant).
- [ ] Register `GoodCryptographers` on https://rawstrix.com/ctf/ before `2027-01-26T03:30:00Z` (`09:00 IST`) and link the CTFtime team profile.
- [ ] Verify final official AI/LLM policy, CTFtime weight status, flag format, rate limits, dynamic instance rules, and write-up embargo window on the event portal and Discord.
- [ ] Confirm prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once registration and rules are verified.

## 2. Local Workspace & Ready-to-Run `GC-ToolKit` Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/rawstrix-ctf-2027/starter-web/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight check of offline NIST/RFC crypto test vectors
python3 tools/crypto-toolkit/test_vector_harness.py

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event rawstrix-ctf-2027 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/rawstrix-ctf-2027/<challenge>/artifacts/<artifact-file>
```

> [!TIP]
> If final organizer rules prohibit AI tools/assistants, launch VS Code in an isolated Strict No-AI profile (`--disable-extensions` with separate `--user-data-dir` and `--extensions-dir`, and built-in `chat.disableAIFeatures: true`, `chat.agent.enabled: false`, `chat.mcp.enabled: false`, `editor.inlineSuggest.enabled: false`) pointed at `private/competitions/rawstrix-ctf-2027/`.

Checklist:
- [ ] Verify `git status --ignored` shows `private/` and `embargoed/` are ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/rawstrix-ctf-2027/`.

## 3. 24-Hour Category Readiness & Triage Plan
- [ ] **Triage (first 60 minutes, `10:00–11:00 IST`):** Enumerate all categories (Web, Forensics, OSINT, Crypto, Rev, Pwn, Misc), record point values, and benchmark 60-minute triage speed across quick wins.
- [ ] **Sprint blocks (Hours 1–18):** Keep `ctf/web/WEB_TRIAGE_PLAYBOOK.md`, `ctf/forensics/FORENSICS_TRIAGE_PLAYBOOK.md`, `ctf/osint/OSINT_METHODOLOGY_PLAYBOOK.md`, and `cryptography/cryptanalysis/ctf_crypto_primitives.py` ready; timebox stuck challenges at 45–60 minutes before rotating.
- [ ] **Closing window (Hours 18–24):** Focus on near-solves, double-check flag submissions, and archive reproducible local solve notes before `10:00 IST` on `2027-01-27`.

## 4. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (track entries, placements, and solved challenges separately).
- [ ] Publish at least 1 rule-compliant write-up using `writeups/TEMPLATE.md` only after the organizer embargo ends, stripping all secrets/private artifacts.
- [ ] Log reusable helper ideas or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
