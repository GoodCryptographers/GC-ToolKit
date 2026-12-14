# AEAD API Pitfalls: AES-GCM & ChaCha20-Poly1305

Authenticated Encryption with Associated Data (AEAD) provides confidentiality, integrity, and authenticity in one primitive, yet production failures routinely stem from API misuse rather than breaks in the underlying cipher. This reference summarizes the five most critical AEAD pitfalls for **AES-GCM** and **ChaCha20-Poly1305** and prescribes concrete defensive API rules.

## Comparison Matrix

| Pitfall | AES-GCM Impact | ChaCha20-Poly1305 Impact | Defensive API Rule |
|---|---|---|---|
| **Nonce reuse** | **Catastrophic.** Leaks `P1 XOR P2` *and* recovers the GHASH authentication key `H` ("forbidden attack"), enabling arbitrary future forgeries under the same key. | **Catastrophic.** Leaks `P1 XOR P2` *and* recovers the one-time Poly1305 key `(r, s)` for that nonce, enabling forgeries under the reused nonce. | Never accept caller-supplied random 96-bit nonces at scale (> 2^32 messages). Use deterministic counters with monotonic state, per-message derived keys (HKDF), or 192-bit nonces (`XChaCha20-Poly1305`) / nonce-misuse-resistant AEAD (`AES-GCM-SIV`). |
| **Tag truncation** | Directly lowers forgery resistance to `2^-t` *and* accelerates GHASH key recovery attacks when truncated below 96–128 bits. | Directly lowers forgery resistance to `2^-t` per attempt. | Hardcode full 128-bit (16-byte) tags in the API. Never expose a user-configurable tag-length parameter or derive tag length from untrusted ciphertext metadata. |
| **Unauthenticated AAD / headers** | Enables cross-context ciphertext replay, key-ID/version downgrade, recipient swapping, and chunk reordering/truncation. | Identical protocol-level risk; AEAD only authenticates bytes explicitly passed into AAD. | Bind every non-secret envelope field—protocol version, cipher suite ID, key ID, sender/recipient context, chunk sequence number, and `is_final` flag—into a length-prefixed canonical AAD encoding. |
| **Lack of key commitment** | **Vulnerable.** A single `(N, C, T)` can decrypt validly under multiple keys ("invisible salamanders"), breaking key-rotation, abuse-reporting, and envelope-encryption assumptions. | **Vulnerable.** Poly1305 + ChaCha20 is likewise non-key-committing without an external commitment. | When multiple keys may be tried or ciphertext provenance matters, use a key-committing construction (e.g., CTX, HKDF-derived commitment tag stored in the header, or Encrypt-then-MAC with SHA-256). |
| **Streaming release of unverified plaintext** | Turns decryption into an unauthenticated oracle; callers act on attacker-controlled plaintext before tag verification fails. | Identical risk when decryption streams bytes to parsers, files, or sockets prior to Poly1305 verification. | Enforce atomic **verify-before-release** for single messages. For large streams, split into bounded authenticated chunks (e.g., 64 KiB) with per-chunk nonces (`base_nonce XOR counter`), sequence numbers in AAD, and a mandatory final-chunk marker. |

## Detailed Failure Modes

### 1. Nonce Reuse & Birthday Bounds
Both AES-GCM and ChaCha20-Poly1305 use a 96-bit (12-byte) nonce by default. Repeating `(key, nonce)` breaks confidentiality immediately because both are stream-cipher-based (`C1 XOR C2 = P1 XOR P2`). In AES-GCM, nonce reuse is even worse: subtracting the two GHASH polynomials yields a low-degree equation over `GF(2^128)` whose roots reveal the long-term authentication key `H`, permitting forgeries on *fresh* nonces too.

With randomly generated 96-bit nonces, the birthday collision probability reaches `~2^-32` after roughly `2^32` messages (~4.29 billion) under a single key (NIST SP 800-38D). Multi-process services, VM snapshots, and container clones frequently cause silent counter rollback if counters are persisted carelessly.

### 2. Authentication Tag Truncation
Low-level libraries often allow 32-, 64-, or 96-bit tags for legacy bandwidth reasons. Short tags invite online forgery attempts and, in AES-GCM, shorten the work required to leak bits of `H` via Ferguson's attack. Always reject truncated tags unconditionally and use constant-time tag comparison (`hmac.compare_digest` or equivalent).

### 3. Unauthenticated AAD and Ambiguous Encoding
Leaving framing metadata outside AAD lets an attacker splice ciphertexts across endpoints, swap tenant IDs, or downgrade cipher suites. Even when AAD *is* used, naive concatenation (`aad = tenant_id + object_id`) suffers from canonicalization ambiguity (`"ab" + "c" == "a" + "bc"`). Always encode structured AAD fields unambiguously (fixed-width length prefixes or canonical CBOR/DER).

### 4. Key-Commitment Failures
Standard AEAD definitions guarantee IND-CCA and INT-CTXT under a *single* honest key, not that a ciphertext binds uniquely to one key. Attackers who know multiple keys (e.g., multi-recipient groups, password-based decryption trials, or content-moderation pipelines) can craft ciphertexts that decrypt to benign content under one key and malicious content under another. Adding a key-derived commitment (such as computing `K_enc, K_com = HKDF(K, nonce)` and authenticating `K_com`, or using the CTX transform) closes this gap with negligible overhead.

### 5. Unverified Plaintext Release
APIs modeled as `update(ciphertext) -> plaintext` followed by `finalize(tag)` invite developers to forward decrypted bytes to JSON parsers, decompressors, or disk before `finalize()` raises `InvalidTag`. Any error message, timing difference, or side effect triggered by unverified plaintext leaks information and creates an attack surface before authentication has even succeeded.

## Defensive API Design Checklist

1. **Hide raw nonces from application callers** — generate nonces internally via CSPRNG with strict rekeying limits, or derive per-message `(key, nonce)` pairs from a master key + 256-bit random salt via HKDF.
2. **Enforce 128-bit tags and constant-time verification** — remove tag-length knobs from high-level wrappers.
3. **Require explicit, structured AAD** — bind version, algorithm ID, key ID, and domain separation into every encryption call.
4. **Never return plaintext before tag verification** — return `(plaintext)` only on full verification success; zero/discard temporary buffers on failure.
5. **Use authenticated chunking for large payloads** — include `(stream_id, chunk_index, is_final)` in each chunk's AAD and abort/delete partial outputs on any chunk authentication failure.
6. **Add key commitment where multi-key decryption or envelope encryption applies** — document whether a scheme is key-committing in the API contract.

## References
- NIST SP 800-38D: *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*
- RFC 8439: *ChaCha20 and Poly1305 for IETF Protocols*
- RFC 8452: *AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption*
- Joux (2006): *Authentication Failures in NIST version of GCM*
- Grubbs, Lu, Ristenpart (2017) & Albertini et al. (2020): *Message Franking / Partitioning Oracle Attacks and Key-Committing AEAD*
