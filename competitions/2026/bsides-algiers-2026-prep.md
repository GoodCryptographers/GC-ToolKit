# BSides Algiers 2026 — Preparation Checklist

## Event Summary
- **Event:** BSides Algiers 2026
- **Track:** CTF (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2026-12-17T19:00:00Z`
- **End (UTC):** `2026-12-19T07:00:00Z` (36 hours)
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: 22.90)
- **CTFtime URL:** https://ctftime.org/event/3475/
- **Official Organizer URL:** https://shellmates.club/
- **Participation Mode:** Team (verify team size and eligibility caps during registration)

## 1. Eligibility & Registration
- [ ] Confirm open international eligibility and any division/student vs. open-track rules on the official portal.
- [ ] Verify CTFtime team profile (`GoodCryptographers`) is linked and active.
- [ ] Register on the official BSides Algiers 2026 CTF platform before `2026-12-17T18:00:00Z`.
- [ ] Join the official event announcement channel (e.g., Discord/announcements page) for infrastructure updates and hints.
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv`.

## 2. Rules, Scope & Publication Policy
- [ ] Read the official competition rules, acceptable-use policy, and rate-limiting restrictions in full.
- [ ] Confirm explicit rules on prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Confirm policy on automated tooling and AI assistance permitted by the organizers.
- [ ] Record the exact write-up publication policy and embargo end time (do not publish flags, challenge files, or solutions while the event is live or before permitted).

## 3. Local Notes & Evidence Workflow
- [ ] Create a local gitignored event directory at `private/bsides-algiers-2026/` for live notes, challenge downloads, and solver scripts.
- [ ] Set up per-challenge note stubs (`<category>-<challenge>/notes.md`, `solve.py`, `artifacts/`) strictly inside `private/bsides-algiers-2026/`.
- [ ] Verify `git status --ignored` shows `private/` is ignored before saving any challenge files.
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
