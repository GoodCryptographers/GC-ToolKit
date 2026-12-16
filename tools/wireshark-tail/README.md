# Live Wireshark Tail & LLM Analyzer (`tools/wireshark-tail`)

Continuously tails an active Wireshark desktop capture (or a saved `.pcap`/`.pcapng`), extracts incremental packet metadata via Wireshark's bundled `tshark` and `capinfos`, raises deterministic security/health alerts, and optionally streams compact rolling-window summaries to an LLM.

Zero external Python dependencies (Python 3.9+ stdlib only).

## Privacy & Safety Model

- **Metadata only:** Only summarized window statistics (protocol counts, top conversations, DNS query names, TLS/QUIC SNI hostnames, TLS versions, HTTP method+host, TCP retransmissions/resets, and sanitized `STARTTLS` events) are sent to an LLM — **never raw packet bytes or payload contents**.
- **IP redaction (`--redact-ips`):** Deterministically aliases IPv4/IPv6 addresses (e.g. `lan-v4-a1b2c3`, `ext-v6-9f0e1d`) before printing or calling any LLM backend.
- **Credential scrubbing:** Auth-like tokens in protocol info lines are replaced with `[REDACTED_AUTH]`.

## Quickstart (macOS Wireshark Desktop App)

While Wireshark is open and capturing, `wireshark_tail.py` automatically discovers the newest `$TMPDIR/wireshark_*.pcapng` file and locates `tshark` / `capinfos` inside `/Applications/Wireshark.app/Contents/MacOS/`.

### 1. Local Deterministic Mode (No LLM / Offline)
```bash
python3 GC-ToolKit/tools/wireshark-tail/wireshark_tail.py --backend none --interval 10
```

### 2. Single Snapshot of the Last 1,000 Packets
```bash
python3 GC-ToolKit/tools/wireshark-tail/wireshark_tail.py --backend none --tail 1000 --once
```

### 3. Live Tutoring Mode with Gemini
```bash
export GEMINI_API_KEY="your-key"
python3 GC-ToolKit/tools/wireshark-tail/wireshark_tail.py \
  --backend gemini \
  --model gemini-4-hydrogen \
  --mode tutor \
  --redact-ips
```

### 4. Local Private LLM via Ollama or OpenAI-Compatible Server
```bash
# Ollama (default http://127.0.0.1:11434)
python3 GC-ToolKit/tools/wireshark-tail/wireshark_tail.py --backend ollama --model llama3.2

# Local OpenAI-compatible server (e.g. LM Studio / vLLM)
python3 GC-ToolKit/tools/wireshark-tail/wireshark_tail.py \
  --backend openai \
  --llm-url http://127.0.0.1:1234/v1/chat/completions \
  --model local-model
```

### 5. Filter + JSONL Audit Log
```bash
python3 GC-ToolKit/tools/wireshark-tail/wireshark_tail.py \
  --display-filter "dns || tls.handshake.type == 1 || tcp.port == 143" \
  --jsonl-out /tmp/wireshark-windows.jsonl \
  --backend auto
```

## Deterministic Alerts

| Code | Severity | Trigger |
| :--- | :--- | :--- |
| `PLAINTEXT_HTTP` | HIGH | Unencrypted HTTP requests detected |
| `STARTTLS_CLEARTEXT` | MEDIUM | Cleartext mail protocol / `STARTTLS` upgrade (`25`, `110`, `143`, `587`) |
| `LEGACY_TLS_OFFERED` | MEDIUM | TLS `1.0`, `1.1`, or SSL `3.0` offered in `Client Hello` |
| `HANDSHAKE_BURST` | MEDIUM | `>= 20` TLS handshakes to one SNI in a single window |
| `HIGH_RETRANSMISSION_RATE` | LOW / MEDIUM | `>= 10` TCP retransmissions and `>= 5%` of TCP frames |
| `MDNS_DEVICE_LEAK` | INFO | LAN mDNS device/service broadcasts visible in cleartext |

## Verification

```bash
python3 -m unittest discover -s GC-ToolKit/tools/wireshark-tail -p "test_*.py" -v
```
