# BSides Algiers 2026 — Preparation Checklist

**Last Verified:** `2026-12-15T10:25:00Z` (`2026-12-15 15:55 IST / Asia/Kolkata`)  
**Countdown at Verification:** `2d 8h 35m` until kickoff

## Event Summary
- **Event:** BSides Algiers 2026 (8th Edition)
- **Track:** CTF (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2026-12-17T19:00:00Z`
- **Start (IST / `Asia/Kolkata`):** `2026-12-18 00:30:00 IST`
- **End (UTC):** `2026-12-19T07:00:00Z` (36 hours)
- **End (IST / `Asia/Kolkata`):** `2026-12-19 12:30:00 IST`
- **Format:** Jeopardy (Online internationally; onsite component at ESI Algiers / Oued Smar for eligible local teams)
- **Access / Weight:** Open online (CTFtime weight: `22.90`)
- **CTFtime URL:** https://ctftime.org/event/3475/
- **Official Organizer / Registration Portal:** https://shellmates.club/
- **Participation Mode:** Team (up to **5 members** per team; solo play also allowed)

## 1. Eligibility & Registration
- [ ] Confirm open international online eligibility (onsite ESI Algiers track has local/Algerian eligibility and verification rules).
- [ ] Register individual player accounts on the official Shellmates / BSides Algiers 2026 CTF portal linked from https://shellmates.club/ or https://ctftime.org/event/3475/.
- [ ] First teammate creates the team to generate a **unique team token**, then shares the token with teammates (max 5 members) to join the same team.
- [ ] Verify CTFtime team profile (`GoodCryptographers`) is linked and active before `2026-12-17T18:00:00Z` (`23:30 IST`).
- [ ] Join the official event announcement channel (Discord / portal announcements) for infrastructure updates and hints.
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` after manual registration completes.

## 2. Rules, Scope & Publication Policy
- [ ] **Strict No-AI Policy:** BSides Algiers rules explicitly **prohibit any Artificial Intelligence tools** (e.g., ChatGPT, Claude, Gemini, DeepSeek, automated agents, or AI-assisted coding/debugging extensions) for solving challenges. Ensure all live challenge work is strictly human-authored.
- [ ] Read the official competition rules, acceptable-use policy, and rate-limiting restrictions in full.
- [ ] Confirm explicit rules on prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Record the exact write-up publication policy and embargo end time (do not publish flags, challenge files, or solutions while the event is live or before permitted).

## 3. Local Notes, Pre-Scaffolded Workspace & Ready-to-Run Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/bsides-algiers-2026/starter-crypto/`
- `private/competitions/bsides-algiers-2026/starter-web/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ remains strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight check of offline NIST/RFC crypto test vectors
python3 tools/crypto-toolkit/test_vector_harness.py

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event bsides-algiers-2026 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/bsides-algiers-2026/<challenge>/artifacts/<artifact-file>
```

Checklist:
- [ ] Verify `git status --ignored` shows `private/` is ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/bsides-algiers-2026/`.
- [ ] Prepare quick-reference verification commands and local Python virtual environment (separate from public repo state).

## 4. Category Readiness & Triage Plan
- [ ] **Triage (first 60 minutes):** Enumerate all categories (Crypto, Web, Pwn, Rev, Forensics, Misc), record point values, and prioritize quick wins plus core crypto/web targets.
- [ ] **Timeboxing:** Cap stuck challenges at 45–60 minutes before rotating or documenting blockers in local notes.
- [ ] **Handoff / Overlap Note:** Event ends `2026-12-19T07:00:00Z`, five hours before BackdoorCTF 2026 starts (`2026-12-19T12:00:00Z`). Schedule rest and wrap-up triage cleanly between events.

## 5. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard freeze/finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (entries, placements, and solved challenges tracked separately).
- [ ] Select 1–2 high-value solves for public write-ups using `writeups/TEMPLATE.md`, publishing only after organizer rules permit and stripping all secrets/private artifacts.
- [ ] Log reusable helper ideas or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
