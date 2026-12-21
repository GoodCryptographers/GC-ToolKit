# Q1 2027 Competition Roadmap (January–February 2027)

**Source of Truth:** [`competitions/COMPETITION_TRACKER.csv`](../COMPETITION_TRACKER.csv) | **Scorecard:** [`competitions/SCORECARD.md`](../SCORECARD.md)  
**Timezone Standard:** All schedules below list **UTC** alongside **IST (`Asia/Kolkata`, UTC+05:30)**.

> [!NOTE]
> Per `competitions/SCORECARD.md` and `docs/90_DAY_PLAN.md`, registrations alone do not count toward Competition Entries or Official Placements. All 6 tracked 2027 events are currently `Not started` (`eligibility_checked = No`) and require portal verification before each window opens.

---

## 1. Master Q1 2027 Schedule (All 6 Tracked Events)

| # | Event | Track | Start (UTC) | Start (IST / `Asia/Kolkata`) | End (UTC) | End (IST / `Asia/Kolkata`) | Duration | Weight | Mode / Access | Official & CTFtime Links |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| 1 | **GaianSpace Perihelion CTF 2027** | CTF | `2027-01-02T18:00:00Z` | `2027-01-02 23:30:00 IST` | `2027-01-03T18:00:00Z` | `2027-01-03 23:30:00 IST` | 24h | 25.00 | Team (1–3 members) / Open | [CTFtime](https://ctftime.org/event/3492/) · [Portal](https://gaian.space/ctf) · [Prep](gaianspace-perihelion-2027-prep.md) |
| 2 | **UofTCTF 2027** | CTF / Cryptography | `2027-01-09T00:00:00Z` | `2027-01-09 05:30:00 IST` | `2027-01-11T00:00:00Z` | `2027-01-11 05:30:00 IST` | 48h | 50.00 | Team / Open | [CTFtime](https://ctftime.org/event/3508/) · [Portal](https://ctf.uoftctf.org/) · [Prep](uoftctf-2027-prep.md) |
| 3 | **Rawstrix CTF 2027** | CTF | `2027-01-26T04:30:00Z` | `2027-01-26 10:00:00 IST` | `2027-01-27T04:30:00Z` | `2027-01-27 10:00:00 IST` | 24h | — | Solo or Team (up to 4) / Open | [CTFtime](https://ctftime.org/event/3530/) · [Portal](https://rawstrix.com/ctf/) · [Prep](rawstrix-ctf-2027-prep.md) |
| 4 | **BITSCTF 2027** | CTF / Cryptography | `2027-02-05T06:30:00Z` | `2027-02-05 12:00:00 IST` | `2027-02-07T06:30:00Z` | `2027-02-07 12:00:00 IST` | 48h | 28.32 | Team / Open | [CTFtime](https://ctftime.org/event/3533/) · [Portal](https://ctf.bitskrieg.in/) · [Prep](bitsctf-2027-prep.md) |
| 5 | **LA CTF 2027** | Cryptography / CTF | `2027-02-20T02:00:00Z` | `2027-02-20 07:30:00 IST` | `2027-02-22T02:00:00Z` | `2027-02-22 07:30:00 IST` | 48h | 75.96 | Team / Open | [CTFtime](https://ctftime.org/event/3515/) · [Portal](https://lac.tf/) · [Prep](la-ctf-2027-prep.md) |
| 6 | **EHAX CTF 2027** | AI Security / CTF / Cryptography | `2027-02-27T06:30:00Z` | `2027-02-27 12:00:00 IST` | `2027-02-28T18:30:00Z` | `2027-03-01 00:00:00 IST` | 36h | 31.47 | Team / Open | [CTFtime](https://ctftime.org/event/3522/) · [Portal](https://ctf.ehax.in/) · [Prep](ehax-ctf-2027-prep.md) |

---

## 2. Event-by-Event Tracks, Focus & Operational Goals

### 1) GaianSpace Perihelion CTF 2027
- **Prep Checklist:** [gaianspace-perihelion-2027-prep.md](gaianspace-perihelion-2027-prep.md)
- **Window:** `2027-01-02T18:00:00Z` – `2027-01-03T18:00:00Z` (`2027-01-02 23:30 IST` – `2027-01-03 23:30 IST`, 24h)
- **Weight & Format:** Weight `25.00`, Jeopardy (Online), Open, Team (**1–3 members**, solo or up to 2 teammates; unique individual accounts; no multi-team membership)
- **Primary Divisions:** `GC-01` (Cryptography), `GC-02` (Web, Forensics, Rev/Pwn)
- **Goals:**
  - Execute clean New Year kickoff workflow using `tools/ctf-automation/challenge_scaffold.py` and `forensic_parser.py` inside `private/competitions/gaianspace-perihelion-2027/`.
  - Capture early Jeopardy solves across Crypto/Web/Forensics and publish at least 1 post-embargo write-up via `writeups/TEMPLATE.md`.

### 2) UofTCTF 2027
- **Prep Checklist:** [uoftctf-2027-prep.md](uoftctf-2027-prep.md)
- **Window:** `2027-01-09T00:00:00Z` – `2027-01-11T00:00:00Z` (`2027-01-09 05:30 IST` – `2027-01-11 05:30 IST`, 48h)
- **Weight & Format:** Weight `50.00`, Jeopardy (Online), Open, Team (`Days 16-30 target` in tracker)
- **Primary Divisions:** `GC-01` (Cryptography), `GC-02` (Web, Pwn, Reversing, Forensics)
- **Goals:**
  - Anchor our first high-weight (`50.00`) 48-hour team push of 2027 with full weekend shift coverage across IST daytime/evening blocks.
  - Prioritize Cryptography (`ctf_crypto_primitives.py`) and Web/Pwn playbook execution; target top-quartile scoreboard placement and 2+ post-event write-ups.

### 3) Rawstrix CTF 2027
- **Prep Checklist:** [rawstrix-ctf-2027-prep.md](rawstrix-ctf-2027-prep.md)
- **Window:** `2027-01-26T04:30:00Z` – `2027-01-27T04:30:00Z` (`2027-01-26 10:00 IST` – `2027-01-27 10:00 IST`, 24h)
- **Weight & Format:** Weight unlisted/pending in tracker, Jeopardy (Online), Open, Solo or Team up to 4
- **Primary Divisions:** `GC-02` (General CTF), `GC-01` (Crypto)
- **Goals:**
  - Mid-week 24-hour sprint aligned neatly with IST daytime start (`10:00 IST`); validate strict team size cap (`<= 4`) and No-AI/tooling rules before launch.
  - Benchmark 60-minute triage speed across Web, Forensics, OSINT, and Crypto categories.

### 4) BITSCTF 2027
- **Prep Checklist:** [bitsctf-2027-prep.md](bitsctf-2027-prep.md)
- **Window:** `2027-02-05T06:30:00Z` – `2027-02-07T06:30:00Z` (`2027-02-05 12:00 IST` – `2027-02-07 12:00 IST`, 48h)
- **Weight & Format:** Weight `28.32`, Jeopardy (Online), Open, Team
- **Primary Divisions:** `GC-01` (Cryptography), `GC-02` (Web, Pwn, Rev, Forensics, OSINT)
- **Goals:**
  - IST-noon start/end makes full 48h pacing straightforward; aim for broad category coverage and zero-missed easy/medium solves in the first 12 hours.
  - Stress-test updated playbooks (`FORENSICS_TRIAGE_PLAYBOOK.md`, `PWN_EXPLOIT_PLAYBOOK.md`, `OSINT_METHODOLOGY_PLAYBOOK.md`) and log any reusable script improvements.

### 5) LA CTF 2027
- **Prep Checklist:** [la-ctf-2027-prep.md](la-ctf-2027-prep.md)
- **Window:** `2027-02-20T02:00:00Z` – `2027-02-22T02:00:00Z` (`2027-02-20 07:30 IST` – `2027-02-22 07:30 IST`, 48h)
- **Weight & Format:** Weight `75.96`, Jeopardy (Online), Open, Team (`Strong crypto & web tracks`)
- **Primary Divisions:** `GC-01` (Cryptography), `GC-02` (Web, Pwn, Rev)
- **Goals:**
  - Highest-weight event of Q1 2027 (`75.96`); dedicate pre-event prep to classical/modern cryptanalysis, lattice/RSA/AEAD/transcript pitfalls (`cryptography/modern/`), and modern web triage (`WEB_TRIAGE_PLAYBOOK.md`).
  - Target strong CTFtime points contribution and produce flagship crypto/web write-ups after embargo lifts.

### 6) EHAX CTF 2027
- **Prep Checklist:** [ehax-ctf-2027-prep.md](ehax-ctf-2027-prep.md)
- **Window:** `2027-02-27T06:30:00Z` – `2027-02-28T18:30:00Z` (`2027-02-27 12:00 IST` – `2027-03-01 00:00 IST`, 36h)
- **Weight & Format:** Weight `31.47`, Jeopardy (Online), Open, Team (`Includes AI/ML security track`)
- **Primary Divisions:** `GC-03` (AI Security), `GC-01` (Cryptography), `GC-02` (Web, Rev, Forensics)
- **Goals:**
  - Flagship Q1 testbed for **GC-03 AI Security** alongside Crypto and CTF tracks; apply boundary lessons from `ai-security/` (indirect prompt injection, delimiter escape, MCP schema validation, confused-deputy tool authorization).
  - Note the 5-day turnaround after LA CTF 2027 closes (`2027-02-22T02:00:00Z` -> `2027-02-27T06:30:00Z`); complete LA CTF wrap-up early to preserve focus for EHAX.

---

## 3. Standard Pre-Event & Post-Event Execution Protocol

1. **T-72h Verification:** Check portal registration, team size limits, division rules (Open vs. No-AI/Human-Led), and Discord/announcement channels; update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv`.
2. **T-24h Local Setup:** Verify `git status --ignored` keeps `private/` untracked; pre-scaffold initial challenge directories inside `private/competitions/<event-slug>/` via `tools/ctf-automation/challenge_scaffold.py`.
3. **Rule Compliance:** Strictly follow organizer AI policies (offline/No-AI playbooks when AI is restricted), rate limits, and platform rules.
4. **T+24h Wrap-Up:** Record final placement, score, and category solve counts in `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md`; publish permitted write-ups using `writeups/TEMPLATE.md` only after the organizer embargo ends.

---

## Local Pre-Scaffolded Starter Workspaces (Gitignored)

Pre-scaffolded inside gitignored `private/competitions/` via `tools/ctf-automation/challenge_scaffold.py`:
- `private/competitions/gaianspace-perihelion-2027/starter-crypto/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/gaianspace-perihelion-2027/starter-web/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/uoftctf-2027/starter-crypto/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/uoftctf-2027/starter-web/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/rawstrix-ctf-2027/starter-web/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/bitsctf-2027/starter-crypto/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/bitsctf-2027/starter-web/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/la-ctf-2027/starter-crypto/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/la-ctf-2027/starter-web/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/ehax-ctf-2027/starter-ai-security/` (`notes.md`, `artifacts/`, `scripts/`)
- `private/competitions/ehax-ctf-2027/starter-crypto/` (`notes.md`, `artifacts/`, `scripts/`)
