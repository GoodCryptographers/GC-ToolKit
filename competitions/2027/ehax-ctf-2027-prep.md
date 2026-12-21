# EHAX CTF 2027 — Preparation Checklist

**Last Verified:** `2026-12-21T11:38:44Z` (`2026-12-21 17:08:44 IST / Asia/Kolkata`)  
**Registration Status:** `Not started` (`eligibility_checked = No`)

## Event Summary
- **Event:** EHAX CTF 2027
- **Track:** AI Security / CTF / Cryptography (GC-03 AI Security, GC-01 Cryptography, GC-02 CTF & Offensive Security)
- **Start (UTC):** `2027-02-27T06:30:00Z`
- **Start (IST / `Asia/Kolkata`):** `2027-02-27 12:00:00 IST`
- **End (UTC):** `2027-02-28T18:30:00Z` (36 hours)
- **End (IST / `Asia/Kolkata`):** `2027-03-01 00:00:00 IST`
- **Format:** Jeopardy (Online)
- **Access / Weight:** Open (CTFtime weight: `31.47`; includes AI/ML security track)
- **CTFtime URL:** https://ctftime.org/event/3522/
- **Official Portal:** https://ctf.ehax.in/
- **Participation Mode:** Team (Open; verify final team-size cap and AI/LLM rules on official portal/Discord)

## 1. Eligibility, Registration & Rules
- [ ] Confirm open international online eligibility, final team-size cap, and registration instructions on https://ctf.ehax.in/ and https://ctftime.org/event/3522/.
- [ ] Register `GoodCryptographers` before `2027-02-27T05:30:00Z` (`11:00 IST`) and link the CTFtime team profile.
- [ ] Join the official EHAX CTF Discord and confirm final **AI/LLM policy** (especially rules for AI Security vs. general tracks), flag format, dynamic instance rules, rate limits, and write-up embargo window.
- [ ] Confirm prohibited actions (no infrastructure attacks, no brute-forcing platform endpoints, no flag sharing or cross-team collaboration).
- [ ] Update `registration_status` and `eligibility_checked` in `competitions/COMPETITION_TRACKER.csv` once registration and rules are verified.

## 2. Local Workspace & Ready-to-Run `GC-ToolKit` Commands
Pre-scaffolded local starter directories (strictly gitignored under `private/competitions/`):
- `private/competitions/ehax-ctf-2027/starter-ai-security/`
- `private/competitions/ehax-ctf-2027/starter-crypto/`

Ready-to-run `GC-ToolKit` commands (run from repository root `GC-ToolKit/`):

```bash
# 1. Verify private/ and embargoed/ remain strictly gitignored before saving any challenge files
git status --ignored

# 2. Pre-flight checks of GC-03 AI Security boundary suites and GC-01 crypto vectors
python3 -m unittest discover -s ai-security/llm-security -p "test_*.py" -v
python3 -m unittest discover -s ai-security/mcp-security -p "test_*.py" -v
python3 -m unittest discover -s ai-security/agent-security -p "test_*.py" -v
python3 tools/crypto-toolkit/test_vector_harness.py

# 3. Scaffold a new local challenge workspace inside gitignored private/competitions/
python3 tools/ctf-automation/challenge_scaffold.py \
  --event ehax-ctf-2027 \
  --challenge <category>-<slug> \
  --category <category> \
  --output-dir private/competitions

# 4. Run safe read-only forensic triage on downloaded challenge files (magic bytes, hashes, strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/ehax-ctf-2027/<challenge>/artifacts/<artifact-file>
```

> [!TIP]
> If final organizer rules prohibit AI tools/assistants, launch VS Code in an isolated Strict No-AI profile (`--disable-extensions` with separate `--user-data-dir` and `--extensions-dir`, and built-in `chat.disableAIFeatures: true`, `chat.agent.enabled: false`, `chat.mcp.enabled: false`, `editor.inlineSuggest.enabled: false`) pointed at `private/competitions/ehax-ctf-2027/`.

Checklist:
- [ ] Verify `git status --ignored` shows `private/` and `embargoed/` are ignored before saving any challenge files.
- [ ] Keep all flags, credentials, endpoints, and downloaded challenge files inside `private/competitions/ehax-ctf-2027/`.

## 3. 36-Hour Category Readiness & Triage Plan
- [ ] **Opening triage (Hours 0–2, `12:00–14:00 IST` Sat):** Map all categories with flagship priority on **AI Security (`GC-03`)** and **Cryptography (`GC-01`)**, plus Web/Rev/Forensics (`GC-02`).
- [ ] **Core sprint blocks (Hours 2–28):** Apply boundary patterns from `ai-security/llm-security/prompt_injection_eval.py`, `ai-security/mcp-security/mcp_input_validator.py`, and `ai-security/agent-security/tool_auth_harness.py` (indirect prompt injection, delimiter escape, MCP schema validation, confused-deputy tool authorization) alongside `cryptography/cryptanalysis/ctf_crypto_primitives.py`. Timebox stuck challenges at 45–60 minutes before rotating.
- [ ] **Endgame convergence (Hours 28–36, Sun evening into `00:00 IST` Mon):** Prioritize high-point near-solves, double-check flag submissions, and archive reproducible local solve notes.

## 4. Post-Event Wrap-Up
- [ ] Capture final official placement, score, and category solve breakdown after scoreboard finalization.
- [ ] Update `competitions/COMPETITION_TRACKER.csv` and `competitions/SCORECARD.md` (track entries, placements, and solved challenges separately).
- [ ] Publish rule-compliant write-ups using `writeups/TEMPLATE.md` only after the organizer embargo ends, stripping all secrets/private artifacts.
- [ ] Log reusable tooling improvements or research follow-ups via `.github/ISSUE_TEMPLATE/research-item.md`.
