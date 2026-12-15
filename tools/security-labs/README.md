# Synthetic Security Labs (`tools/security-labs`)

Educational, strictly local defensive security labs aligned with [SECURITY.md](../../SECURITY.md).

All exercises operate exclusively in-memory (`sqlite3` `:memory:`, synthetic byte buffers, and ephemeral `tempfile.TemporaryDirectory` sandboxes) with Python 3.9+ standard library modules only. They contain no external targets, no network access, and no real credentials.

## Modules

### `web_security_lab.py`
Side-by-side vulnerable vs. hardened pairs for three common web-security boundaries:

1. **SQLite query construction (`sqlite3` `:memory:`)**
   - `lookup_user_vulnerable(conn, username)` — unsafe string interpolation vulnerable to `' OR '1'='1` injection.
   - `lookup_user_hardened(conn, username)` — parameterized `?` binding that treats untrusted input strictly as data.
2. **Session token integrity & verification (`hmac`, `hashlib`)**
   - `issue_naive_token` / `verify_token_naive` — unsigned base64url JSON token susceptible to role tampering (`"user"` -> `"admin"`).
   - `issue_signed_token` / `verify_token_hardened` — HMAC-SHA256 authenticated token verified with `hmac.compare_digest` and strict expiration checks (`TokenVerificationError`).
3. **File path lookup confinement (`pathlib`)**
   - `resolve_doc_vulnerable(root, rel_path)` — naive `os.path.join` vulnerable to `../` traversal, absolute-path override, and symlink escapes.
   - `resolve_doc_hardened(root, rel_path)` — canonical `.resolve(strict=False)` confined strictly inside the resolved `root` (`PathConfinementError`).

### `binary_bounds_lab.py`
Synthetic TLV (`!HH` 2-byte tag, 2-byte length) packet parser comparing:

- `parse_tlv_vulnerable(data, depth=0)` — demonstrates C-style 16-bit wraparound (`(payload_start + length) & 0xFFFF`), unchecked out-of-bounds/backwards slicing, silently ignored trailing bytes, and unbounded recursion on nested `TAG_CONTAINER` records.
- `parse_tlv_hardened(data, max_depth=8, max_records=64)` — enforces exact non-wrapping bounds, strict framing/trailing-byte checks, recursion depth limits, and global record-count limits (`TLVParseError`).

## Verification

Run the `unittest` suite (verified on Python 3.9.6):

```bash
python3 -m unittest discover -s /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-ToolKit/tools/security-labs -p "test_*.py" -v
```
