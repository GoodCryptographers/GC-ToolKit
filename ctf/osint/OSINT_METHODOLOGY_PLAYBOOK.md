# OSINT Methodology Playbook (Offline / No-AI & Authorized Passive Only)

> **Scope & Authorization (`SECURITY.md`):** Strict **passive, public-source, and CTF-authorized OSINT only**. Respect competition rules (no platform attacks, no AI assistance, no contacting third parties). Store all challenge artifacts, notes, and flags inside gitignored `private/competitions/`.

---

## 1. Hard Boundaries: Permitted vs. Prohibited Activity

Every OSINT action must stay strictly inside the published CTF challenge boundary:

| Permitted (Passive / Challenge-Scoped) | Prohibited (Hard Stop) |
| :--- | :--- |
| Inspecting challenge-supplied images, PDFs, repos, and metadata offline | Port scanning, vulnerability scanning, directory brute-forcing (`gobuster`, `nmap`, `sqlmap`) |
| Passive DNS (`dig`), RDAP/WHOIS, and public Certificate Transparency (CT) logs | Credential stuffing, password spraying, or login brute-forcing on any service |
| Public web archives (e.g., Wayback Machine) and public challenge-scoped profiles | Phishing, pretexting, messaging, or social-engineering real humans or support staff |
| Public geospatial/imagery matching (landmarks, sun angle, road signs) | Doxxing real private individuals, accessing leaked breach/PII dumps, or probing out-of-scope hosts |

> **Hard Stop Rule:** If a clue accidentally leads to real-world private PII, credentials, or infrastructure clearly unrelated to the CTF challenge, stop immediately, do not enumerate or save private data, and verify the challenge prompt/organizer clarification.

---

## 2. Step 1 — Offline Artifact & Metadata Triage First

Always inspect downloaded challenge files locally before touching any external lookup:

```bash
# 1. Safe file type, hashes, bounded strings, and archive safety
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/<event>/<challenge>/artifacts/<file>

# 2. Extract EXIF / XMP / IPTC / document metadata locally
exiftool <artifact>
pdfinfo <document.pdf>

# 3. If a Git repository or archive is provided, inspect commit history & authors locally
git -C <repo_dir> log --stat --pretty=fuller
```

- **Check for:** Camera make/model, lens, software (`Photoshop`, `GIMP`), creation/modification timestamps + timezone offsets, embedded GPS coordinates, author/creator strings, and thumbnail previews (`exiftool -b -ThumbnailImage`).

---

## 3. Step 2 — Domain, DNS, WHOIS/RDAP & Certificate Transparency

Use passive queries for domains explicitly named in the challenge:

```bash
# DNS records (TXT often hides verification tokens, SPF/DMARC, or challenge clues)
dig +noall +answer <domain> A AAAA MX NS TXT CNAME SOA
dig +noall +answer _dmarc.<domain> TXT

# Registration & ASN context
whois <domain>
whois <ip_address>
```

- **Certificate Transparency (CT) logs:** Inspect public CT logs (e.g., `crt.sh`) to discover historical TLS certificates, Subject Alternative Names (SANs), and subdomain naming patterns without sending packets to target hosts.
- **Passive DNS / ASN correlation:** Note hosting provider, ASN, and historical IP changes rather than actively probing every subdomain.

---

## 4. Step 3 — Web Archives, Code Trails & Public Handle Correlation

- **Historical Snapshots:** Query public web archive snapshots (Wayback Machine) for removed pages, older robots/sitemap files, or earlier contact/version strings on challenge-owned URLs.
- **Public Code & Commit Trails:** Inspect commit authors, commit timestamps, tags, branches, `README` links, and PGP key fingerprints in challenge-linked repositories.
- **Handle Correlation:** Pivot on exact unique handles/usernames explicitly seeded by the challenge author; treat common/ambiguous names with high skepticism until corroborated.

---

## 5. Step 4 — Geolocation & Visual Verification

Work systematically from macro clues to micro verification:

1. **Macro region:** Driving side (left vs. right), road lines/bollards, electrical pole style, language/script on signage, currency/domain suffixes (`.de`, `.jp`, `.br`).
2. **Environmental cues:** Sun/shadow direction combined with local clock or EXIF timestamp (using solar azimuth checks), terrain/elevation, climate/vegetation, and transit branding.
3. **Micro triangulation:** Cross-reference visible business names, street furniture, building facades, bridge geometry, and intersection angles against public satellite/street-level maps.
4. **Precision check:** Match at least **two independent visual landmarks** (e.g., building angle + street sign + road geometry) before concluding an exact coordinate or place name.

---

## 6. Step 5 — Corroboration & Timeboxing
- **Two-source rule:** Never lock an attribution, handle link, or coordinate on a single weak match; require independent corroboration.
- **Audit trail:** Log every observed artifact hash, DNS/CT query output, and reasoning step in `private/competitions/<event>/<challenge>/notes.md`.
- **Timeboxing:** Cap dead-end visual searches or handle pivots at 30–45 minutes before stepping back to re-read the challenge prompt and metadata for missed hints.
