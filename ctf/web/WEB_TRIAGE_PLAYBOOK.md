# Web CTF Triage Playbook (Offline / No-AI)

> **Scope:** Authorized CTF challenges and local challenge containers only. Respect event rules (no platform attacks, no automated scanner floods, no AI assistance). Keep all challenge files, endpoints, and flags in `private/competitions/`.

---

## 1. First 10 Minutes: Fast Reconnaissance & Source Triage

### A. If Source Code Is Provided (White-Box)
1. **Build & Run Locally First:** Inspect `Dockerfile`, `docker-compose.yml`, and startup scripts (`entrypoint.sh`, `package.json`, `requirements.txt`) to see ports, services (reverse proxy, DB, Redis, bot), and where the flag lives (env var vs `/flag*` file).
2. **Map Routes & Auth Boundaries:**
   - Locate route definitions (`app.route`, `router.get/post`, `urls.py`, `routes/`).
   - Trace authentication/session middleware and identify unauthenticated routes or admin-only guards.
3. **Check Dependencies & Config:**
   - Look for pinned old library versions with known parser/deserializer quirks.
   - Check hardcoded secrets, default credentials, debug flags (`DEBUG=True`), or permissive CORS/CSP.
4. **Search for Dangerous Sinks:**
   - **SQL:** string concatenation / f-strings in `.execute()`, raw ORM queries (`raw()`, `extra()`, `$where`).
   - **Templates:** `render_template_string`, unescaped template interpolation, user-controlled template paths.
   - **OS / Eval:** `subprocess(..., shell=True)`, `os.system`, `eval`, `exec`, `Function()`, `vm.runInNewContext`.
   - **Files:** `os.path.join` with leading-slash input, `send_file`, `tarfile`/`zipfile` extraction without canonical path checks.
   - **Serialization:** `pickle.loads`, `yaml.load` (unsafe Loader), `unserialize()`, `JSON.parse` fed into object-merge helpers.
   - **Outbound Requests:** `requests.get`, `fetch`, `urllib`, `curl` with user-controlled URLs or redirects.

### B. If Black-Box (Endpoint Only)
1. **Inspect Initial Response & Headers:**
   ```bash
   curl -i -sS http://<host>:<port>/
   ```
   Record `Server`, `X-Powered-By`, `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`), `Access-Control-Allow-*`, and `Content-Security-Policy`.
2. **Check Standard Metadata & Client Assets:**
   - `/robots.txt`, `/sitemap.xml`, `/.well-known/`, `/health`, `/swagger.json`, `/openapi.json`, `/graphql`.
   - View page source, inline `<script>` blocks, JS bundle source maps (`.map`), and HTML comments.
3. **Decode Tokens & Cookies Locally:**
   - Inspect JWT header/payload (base64url decode segments 1 and 2 locally) and Flask/Express session cookies (base64 + zlib check).

---

## 2. High-Yield CTF Vulnerability Checklist

| Area | What to Look For in Code / Behavior | Manual Verification Check |
| :--- | :--- | :--- |
| **Auth & Sessions** | Weak/default signing keys; JWT `alg` mismatch or missing `alg` whitelist; `kid` used in file/DB lookup; predictable reset tokens; client-trusted role claims | Decode token structure; compare claims across two test accounts (IDOR/BOLA); inspect cookie verification path |
| **Access Control** | Missing middleware on specific HTTP methods (`PUT`/`PATCH`/`DELETE`); path normalization mismatch between proxy (Nginx/Apache) and backend (`..;/`, trailing slash) | Compare proxy routing rules vs backend router behavior |
| **SQL / NoSQL** | Unparameterized query construction; dynamic `ORDER BY` / column names; MongoDB/JSON query objects passed directly from `req.body` | Check whether JSON body types (objects/arrays vs strings) are validated before DB queries |
| **SSTI** | User input passed directly as a template string rather than a template context variable | Check engine syntax in source (`Jinja2`, `Twig`, `EJS`, `Pug`, `Handlebars`, `Go html/template`) and sandbox restrictions |
| **SSRF** | Server-side URL fetcher without scheme/host allowlist, or TOCTOU between DNS check and HTTP fetch, or redirect-following enabled | Check internal service names in `docker-compose.yml` (`redis`, `internal-api`, `bot`) and URL parser differences |
| **Path Traversal** | File download/upload using `path.join` / `os.path.join` without `realpath` prefix verification; archive extraction (`zip`/`tar`) | Verify canonical path resolution (`realpath` starts with base directory + separator) |
| **Deserialization / Prototype** | Recursive object merge (`merge(target, src)`) without `__proto__`/`constructor` key filtering; unsafe `pickle`/`yaml`/PHP object decoding | Audit recursive merge/clone helpers and cookie/session decoders |
| **Client-Side / XSS** | Headless admin bot visiting user-supplied URLs; DOM sinks (`innerHTML`, `dangerouslySetInnerHTML`, `postMessage` without `event.origin` check) | Trace bot navigation flow, cookie `HttpOnly` status, and CSP `script-src` / `connect-src` / `base-uri` directives |
| **Race Conditions** | Check-then-act balance, coupon, or token state without DB transactions or row locks | Identify multi-step state updates lacking atomic DB constraints |

---

## 3. Practical Offline Triage Commands

```bash
# Inspect headers, redirects, and cookies cleanly
curl -sS -D - -o /dev/null http://<host>:<port>/

# Inspect a specific JSON API response with formatting
curl -sS -H "Content-Type: application/json" -d '{"key":"value"}' http://<host>:<port>/api/endpoint | python3 -m json.tool

# Decode JWT header and payload locally (no external web decoders needed)
python3 -c '
import base64, json, sys
for part in sys.argv[1].split(".")[:2]:
    padded = part + "=" * (-len(part) % 4)
    print(json.dumps(json.loads(base64.urlsafe_b64decode(padded)), indent=2))
' "<jwt_token>"

# Search extracted challenge source for common sink keywords
grep -rnE "eval\(|exec\(|system\(|render_template_string|pickle|yaml\.load|innerHTML|__proto__|SELECT " ./src/
```

---

## 4. Timeboxing & Pivot Discipline
- **15 min:** Understand architecture, flag location, and trust boundaries (proxy, app, DB, internal services, headless bot).
- **30 min:** Form one concrete hypothesis per suspicious sink and test locally against the Dockerized instance first.
- **45–60 min cap:** If stuck on a filter/WAF or blind guess, document exact observed responses and hypotheses in local notes, then rotate to another challenge or hand off to a teammate.
