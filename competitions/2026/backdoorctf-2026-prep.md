# BackdoorCTF 2026 — Preparation Checklist

## Event Summary
- **Event:** BackdoorCTF 2026
- **Track:** CTF / Cryptography (GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2026-12-19T12:00:00Z`
- **End (UTC):** `2026-12-20T12:00:00Z` (24 hours)
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: 77.38)
- **CTFtime URL:** https://ctftime.org/event/3472/
- **Official Organizer URL:** https://backdoor.infoseciitr.in/
- **Participation Mode:** Team (verify team size cap and prize/write-up eligibility rules during registration)

## 1. Eligibility, Registration & Rules
- [ ] Confirm open international eligibility, team-size constraints, and any prize-verification write-up requirements on the official BackdoorCTF portal.
- [ ] Register team account and link CTFtime profile prior to `2026-12-19T11:00:00Z`.
- [ ] Review official rules covering scope, dynamic instances, rate limits, flag format, and permitted tooling/AI usage.
- [ ] Confirm write-up embargo window and submission requirements (some high-weight events require timely write-ups for top placements).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv`.

## 2. Local Workspace & Operational Hygiene
- [ ] Create local gitignored event directory at `private/backdoorctf-2026/` for challenge attachments, pcaps, binaries, and live solver scripts.
- [ ] Confirm `private/` and `embargoed/` remain strictly gitignored (`git status --ignored`).
- [ ] Keep all flags, instance endpoints, credentials, and raw challenge sources out of tracked git directories during the event.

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
