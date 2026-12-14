# Protocol Transcript Binding & Downgrade Resistance

Protocol handshakes frequently fail not because their underlying symmetric or asymmetric primitives are weak, but because negotiation messages are not cryptographically bound into a single unambiguous transcript. This note explains why naive per-message MACs fail against downgrade and framing attacks, how modern protocols enforce transcript binding, and what defensive rules implementations must uphold.

## Why Naive Per-Message Authentication Fails

Consider a key-establishment or cipher-negotiation handshake where a client sends `ClientHello(offered_suites)` and a server replies with `ServerHello(selected_suite)`. If the protocol only authenticates the final `Confirm` message (for example, `MAC(K, "Confirm" || selected_suite)`), an active man-in-the-middle (MITM) attacker can perform a **downgrade attack** without breaking the MAC:

1. The client sends `ClientHello(["TLS_AES_256_GCM_SHA384"])`.
2. The attacker intercepts `ClientHello` and rewrites `offered_suites` to `["WEAK_CIPHER"]`.
3. The server receives `["WEAK_CIPHER"]`, selects `"WEAK_CIPHER"`, and returns `ServerHello("WEAK_CIPHER")`.
4. Neither party compares its view of `ClientHello` against the other's. Both compute and verify `MAC(K, "Confirm" || "WEAK_CIPHER")`, which succeeds.

The same flaw enables **message stripping / prefix truncation** (e.g., dropping optional security-extension messages before authentication begins, as in the SSH Terrapin attack) and **reordering or reflection** when message sequence and role are omitted from the authenticated state.

### Historical Examples
- **TLS 1.2 & earlier (FREAK, Logjam, POODLE):** Missing or partial handshake binding allowed MITM attackers to force export-grade RSA/DH parameters or SSLv3 fallback before downgrade sentinels and full-transcript checks were standardized.
- **SSH Terrapin (CVE-2023-48795):** Unauthenticated sequence-number manipulation and extension-negotiation stripping prior to `NEWKEYS` allowed an attacker to silently drop security extensions without invalidating later authentication.

## How Modern Protocols Bind Transcripts

Modern protocols eliminate ambiguity by feeding **every handshake message** in exact order into a collision-resistant running hash with domain separation and unambiguous framing:

| Protocol | Mechanism | What Is Bound |
|---|---|---|
| **TLS 1.3 (RFC 8446)** | `Transcript-Hash(M1 \|\| M2 \|\| ...)` | Every handshake message from `ClientHello` through `Finished` (and `HelloRetryRequest` replacement hash), fed into HKDF key schedule and `Finished` HMAC. |
| **Noise Protocol Framework** | Chaining hash `h = HASH(h \|\| msg)` | Prologue, protocol name (domain separator), ephemeral/static public keys, and payloads in exact message order; `h` serves as AEAD AAD for subsequent messages. |
| **FROST (RFC 9591)** | Binding factor & challenge hash `H_2(R \|\| PK \|\| m)` | Group commitment list `B`, signer identifiers, group public key `PK`, and message `m` with domain separation tags (`"FROST-..."`). |

### Why Domain Separation and Length Prefixing Are Mandatory

1. **Domain separation** (e.g., prepending `"GC-TRANSCRIPT-V1"` before any message) ensures a transcript digest from one protocol version or purpose cannot be replayed into another context (cross-protocol / cross-phase confusion).
2. **Length prefixing** (e.g., encoding every message type, list length, and field as `uint32_be(len(x)) || x`) ensures injectivity: two distinct tuples of fields—such as `("ab", "c")` vs. `("a", "bc")`, or `["A,B"]` vs. `["A", "B"]`—can never hash to the same byte stream.

## Defensive Checklist

1. **Hash every negotiation message from byte zero** — include `ClientHello`, extensions, `ServerHello`, key shares, and identities in a single running hash (`SHA-256` or stronger).
2. **Domain-separate the transcript root and MAC labels** — initialize the running hash with a versioned protocol label and use distinct labels for client vs. server `Finished` tags.
3. **Use canonical, length-prefixed encoding** — never concatenate variable-length strings with ad-hoc delimiters like `|` or `,`.
4. **Authenticate the full transcript hash, not just the outcome** — verify `Finished` with constant-time comparison (`hmac.compare_digest`) over the running transcript digest, and abort the session on any mismatch.
5. **Prohibit unauthenticated fallback** — enforce strict minimum cipher/version policies independently of transcript verification so even a compromised server config cannot accept banned legacy suites.
6. **Bind session keys to the transcript** — derive traffic keys via HKDF using the transcript hash as `info`/salt so key material differs automatically whenever any handshake byte changes.

## PoC Reference

See `transcript_binding_poc.py` and `test_transcript_binding.py` in this directory for a self-contained demonstration comparing `NaiveHandshake` (vulnerable to suite-swap downgrade) against `TranscriptBoundHandshake` (resistant to downgrade, reordering, truncation, and delimiter collisions).
