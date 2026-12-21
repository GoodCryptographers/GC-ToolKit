# GaianSpace Perihelion CTF 2027 — Preparation Checklist

**Last Verified:** `2026-12-21T07:00:47Z` (`2026-12-21 12:30:47 IST / Asia/Kolkata`)  
**Registration Status:** `Not started` (`eligibility_checked = No`)

## Event Summary
- **Event:** GaianSpace Perihelion CTF 2027
- **Track:** CTF (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2027-01-02T18:00:00Z`
- **Start (IST / `Asia/Kolkata`):** `2027-01-02 23:30:00 IST`
- **End (UTC):** `2027-01-03T18:00:00Z` (24 hours)
- **End (IST / `Asia/Kolkata`):** `2027-01-03 23:30:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: `25.00`)
- **CTFtime URL:** https://ctftime.org/event/3492/
- **Official Portal:** https://gaian.space/ctf
- **Participation Mode:** Team (**1–3 members**; solo allowed or up to 2 teammates; unique individual accounts required; no multi-team membership)

## 1. Eligibility, Registration & Rules
- [ ] Confirm open international online eligibility and team-size cap (**1–3 members**, unique individual accounts, single team per participant).
- [ ] Register `GoodCryptographers` on https://gaian.space/ctf before `2027-01-02T17:00:00Z` (`22:30 IST`) and link the CTFtime team profile.
- [ ] Verify final official AI/LLM policy, flag format, rate limits, dynamic instance rules, and write-up embargo window on the event portal and Discord.
- [ ] Confirm prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once registration and rules are verified.

## 2. Local Workspace & Ready-to-Run `GC-ToolKit` Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/gaianspace-perihelion-2027/starter-crypto/`
- `private/competitions/gaianspace-perihelion-2027/starter-web/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight check of offline NIST/RFC crypto test vectors
python3 tools/crypto-toolkit/test_vector_harness.py

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event gaianspace-perihelion-2027 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/gaianspace-perihelion-2027/<challenge>/artifacts/<artifact-file>
```

> [!TIP]
> If final organizer rules prohibit AI tools/assistants, launch VS Code in an isolated Strict No-AI profile (`--disable-extensions` with separate `--user-data-dir` and `--extensions-dir`, and built-in `chat.disableAIFeatures: true`, `chat.agent.enabled: false`, `chat.mcp.enabled: false`, `editor.inlineSuggest.enabled: false`) pointed at `private/competitions/gaianspace-perihelion-2027/`.

Checklist:
- [ ] Verify `git status --ignored` shows `private/` and `embargoed/` are ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/gaianspace-perihelion-2027/`.

## 3. 24-Hour Category Readiness & Triage Plan
- [ ] **Triage (first 60 minutes, `23:30–00:30 IST`):** Enumerate all categories (Crypto, Web, Forensics, Rev, Pwn, Misc), record point values, and queue quick wins plus core `GC-01` Crypto / `GC-02` Web targets.
- [ ] **Sprint blocks (Hours 1–18):** Keep `GC-01` (`cryptography/cryptanalysis/ctf_crypto_primitives.py`, `cryptography/modern/`) and `GC-02` playbooks ready; timebox stuck challenges at 45–60 minutes before rotating.
- [ ] **Closing window (Hours 18–24):** Focus on near-solves, double-check flag submissions, and archive reproducible local solve notes.

## 4. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (track entries, placements, and solved challenges separately).
- [ ] Publish at least 1 rule-compliant write-up using `writeups/TEMPLATE.md` only after the organizer embargo ends, stripping all secrets/private artifacts.
- [ ] Log reusable helper ideas or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
