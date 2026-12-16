#!/usr/bin/env python3
"""Continuous live Wireshark capture tailer and LLM analyzer.

Tails the active Wireshark desktop capture file (or a specified .pcap/.pcapng),
incrementally extracts packet metadata via Wireshark's bundled ``tshark``,
aggregates rolling window summaries with deterministic security alerts, and
optionally forwards compact metadata JSON (never raw packet payloads) to an
LLM backend (Gemini, Ollama, OpenAI-compatible, CLI, or offline ``none``).
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import urllib.error
import urllib.request


TSHARK_FIELDS: Tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "_ws.col.Protocol",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
    "dns.qry.name",
    "dns.flags.response",
    "tls.handshake.extensions_server_name",
    "tls.handshake.extensions.supported_version",
    "http.request.method",
    "http.host",
    "tcp.analysis.retransmission",
    "tcp.flags.reset",
    "_ws.col.Info",
)

TLS_VERSION_NAMES: Dict[str, str] = {
    "0x0304": "TLS 1.3",
    "0x0303": "TLS 1.2",
    "0x0302": "TLS 1.1",
    "0x0301": "TLS 1.0",
    "0x0300": "SSL 3.0",
}

LEGACY_TLS_VERSIONS = frozenset({"TLS 1.1", "TLS 1.0", "SSL 3.0"})
STARTTLS_PORTS = frozenset({25, 110, 143, 587})

SYSTEM_PROMPTS: Dict[str, str] = {
    "security": (
        "You are a senior network security analyst reviewing a live Wireshark rolling window summary. "
        "Highlight cryptographic posture, plaintext/downgrade risks, anomalous connection bursts, "
        "retransmissions, and metadata leaks. Respond in concise bullet points and include exact "
        "Wireshark display filters the user can paste into the GUI to inspect each finding."
    ),
    "tutor": (
        "You are an interactive networking and cryptography tutor explaining live packet-sniffing "
        "observations from Wireshark. Explain what the observed protocols, DNS/TLS SNI metadata, "
        "and transport patterns reveal in plain, practical language. Give 3-5 short bullets and "
        "suggest exact Wireshark display filters to explore in the desktop app."
    ),
    "forensics": (
        "You are a digital forensics investigator triaging a live network capture window. "
        "Summarize timeline boundaries, top talkers, domain lookups, TLS endpoints, connection health, "
        "and indicators requiring follow-up. Output concise structured bullets with exact Wireshark "
        "display filters."
    ),
}

_GREASE_RE = re.compile(r"^0x([0-9a-f])a([0-9a-f])a$", re.IGNORECASE)
_PACKET_COUNT_RE = re.compile(r"Number of packets:\s*(\d+)")
_CREDENTIAL_INFO_RE = re.compile(
    r"(AUTH\s+\S+\s+\S+|PASS\s+\S+|LOGIN\s+\S+\s+\S+|Authorization:\s*\S+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PacketRecord:
    """Normalized metadata for a single dissected frame."""

    frame_number: int
    time_epoch: float
    length: int
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    transport: str
    dns_query: str
    dns_is_response: Optional[bool]
    tls_sni: str
    tls_versions: Tuple[str, ...]
    grease_seen: bool
    http_method: str
    http_host: str
    tcp_retransmission: bool
    tcp_reset: bool
    info: str


@dataclass(frozen=True)
class Alert:
    """Deterministic security or network-health alert detected in a window."""

    severity: str
    code: str
    title: str
    detail: str
    wireshark_filter: str


@dataclass
class WindowSummary:
    """Aggregated rolling-window telemetry and deterministic alerts."""

    capture_file: str
    captured_at_utc: str
    first_frame: int
    last_frame: int
    packet_count: int
    total_bytes: int
    duration_sec: float
    packets_per_sec: float
    kbps: float
    ipv4_frames: int
    ipv6_frames: int
    tcp_frames: int
    udp_frames: int
    protocols: Dict[str, int]
    top_conversations: List[Dict[str, Any]]
    dns_queries: List[Dict[str, Any]]
    mdns_announcements: List[Dict[str, Any]]
    tls_snis: List[Dict[str, Any]]
    grease_observed: bool
    legacy_tls_snis: List[Dict[str, Any]]
    http_requests: List[Dict[str, Any]]
    starttls_events: List[Dict[str, Any]]
    tcp_retransmissions: int
    tcp_resets: int
    top_retrans_pairs: List[Dict[str, Any]]
    alerts: List[Alert] = field(default_factory=list)
    redacted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Serialize summary to a JSON-friendly dictionary."""
        data = asdict(self)
        return data


def discover_binary(name: str, extra_paths: Optional[Sequence[str]] = None) -> str:
    """Locate a CLI binary on PATH or standard macOS Wireshark locations."""
    found = shutil.which(name)
    if found:
        return found

    candidates = list(extra_paths or ()) + [
        f"/Applications/Wireshark.app/Contents/MacOS/{name}",
        f"/opt/homebrew/bin/{name}",
        f"/usr/local/bin/{name}",
    ]
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(
        f"Could not find '{name}'. Install Wireshark or pass --{name} explicitly."
    )


def find_active_capture(search_dirs: Optional[Sequence[Path]] = None) -> Optional[Path]:
    """Return the most recently modified non-empty Wireshark capture file."""
    if search_dirs is None:
        raw_dirs: List[Path] = []
        for candidate in (os.environ.get("TMPDIR"), tempfile.gettempdir(), "/tmp"):
            if candidate:
                raw_dirs.append(Path(candidate))
        dirs: List[Path] = []
        seen = set()
        for d in raw_dirs:
            try:
                resolved = str(d.resolve())
            except OSError:
                resolved = str(d)
            if resolved not in seen and d.is_dir():
                seen.add(resolved)
                dirs.append(d)
    else:
        dirs = [Path(d) for d in search_dirs if Path(d).is_dir()]

    candidates: List[Tuple[float, int, Path]] = []
    for directory in dirs:
        for pattern in ("wireshark*.pcapng", "wireshark*.pcap"):
            try:
                matches = directory.glob(pattern)
            except OSError:
                continue
            for path in matches:
                try:
                    stat = path.stat()
                except OSError:
                    continue
                if path.is_file() and stat.st_size > 0:
                    candidates.append((stat.st_mtime, stat.st_size, path))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return candidates[0][2]


def count_packets(pcap_path: Path, capinfos_bin: str) -> int:
    """Count packets in a capture file using ``capinfos -c -M``."""
    try:
        proc = subprocess.run(
            [capinfos_bin, "-c", "-M", str(pcap_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    match = _PACKET_COUNT_RE.search(output)
    if not match:
        return 0
    try:
        return int(match.group(1))
    except ValueError:
        return 0


def parse_bool(val: str) -> Optional[bool]:
    """Parse tshark boolean outputs across Wireshark 4.x (1/0) and 5.x (True/False)."""
    cleaned = val.strip().lower()
    if not cleaned:
        return None
    if cleaned in {"1", "true", "yes"}:
        return True
    if cleaned in {"0", "false", "no"}:
        return False
    return None


def _parse_int(val: str) -> Optional[int]:
    cleaned = val.strip()
    if not cleaned:
        return None
    try:
        return int(cleaned)
    except ValueError:
        return None


def is_grease_version(hex_code: str) -> bool:
    """Return True if hex_code matches an RFC 8701 GREASE TLS version value."""
    match = _GREASE_RE.match(hex_code.strip())
    if not match:
        return False
    return match.group(1).lower() == match.group(2).lower()


def decode_tls_versions(raw: str) -> Tuple[List[str], bool]:
    """Decode comma-separated TLS supported_version hex codes and flag GREASE."""
    if not raw.strip():
        return [], False

    versions: List[str] = []
    seen = set()
    grease_seen = False

    for token in raw.split(","):
        code = token.strip().lower()
        if not code:
            continue
        if is_grease_version(code):
            grease_seen = True
            continue
        label = TLS_VERSION_NAMES.get(code, code)
        if label not in seen:
            seen.add(label)
            versions.append(label)

    return versions, grease_seen


def parse_tshark_tsv(tsv_text: str) -> List[PacketRecord]:
    """Parse tshark tab-separated field output into normalized PacketRecord items."""
    records: List[PacketRecord] = []
    expected = len(TSHARK_FIELDS)

    for raw_line in tsv_text.splitlines():
        if not raw_line.strip():
            continue
        parts = raw_line.split("\t")
        if len(parts) < expected - 1:
            # Skip malformed/incomplete line (e.g., mid-write trailing line).
            continue
        if len(parts) < expected:
            parts.extend([""] * (expected - len(parts)))
        elif len(parts) > expected:
            # Preserve any extra tabs inside _ws.col.Info.
            parts = parts[: expected - 1] + ["\t".join(parts[expected - 1 :])]

        frame_num = _parse_int(parts[0])
        if frame_num is None:
            continue
        try:
            time_epoch = float(parts[1]) if parts[1].strip() else 0.0
        except ValueError:
            continue
        length = _parse_int(parts[2]) or 0
        protocol = parts[3].strip() or "UNKNOWN"

        src_ip = parts[4].strip() or parts[5].strip()
        dst_ip = parts[6].strip() or parts[7].strip()

        tcp_sport = _parse_int(parts[8])
        udp_sport = _parse_int(parts[9])
        tcp_dport = _parse_int(parts[10])
        udp_dport = _parse_int(parts[11])

        if tcp_sport is not None or tcp_dport is not None:
            src_port = tcp_sport
            dst_port = tcp_dport
            transport = "TCP"
        elif udp_sport is not None or udp_dport is not None:
            src_port = udp_sport
            dst_port = udp_dport
            transport = "UDP"
        else:
            src_port = None
            dst_port = None
            transport = ""

        dns_query = parts[12].strip()
        dns_is_response = parse_bool(parts[13])
        tls_sni = parts[14].strip()
        tls_versions, grease_seen = decode_tls_versions(parts[15])
        http_method = parts[16].strip()
        http_host = parts[17].strip()
        tcp_retransmission = bool(parse_bool(parts[18]))
        tcp_reset = bool(parse_bool(parts[19]))
        info = parts[20].strip()

        records.append(
            PacketRecord(
                frame_number=frame_num,
                time_epoch=time_epoch,
                length=length,
                protocol=protocol,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                transport=transport,
                dns_query=dns_query,
                dns_is_response=dns_is_response,
                tls_sni=tls_sni,
                tls_versions=tuple(tls_versions),
                grease_seen=grease_seen,
                http_method=http_method,
                http_host=http_host,
                tcp_retransmission=tcp_retransmission,
                tcp_reset=tcp_reset,
                info=info,
            )
        )

    return records


def build_tshark_filter(last_frame: int, user_filter: Optional[str] = None) -> Optional[str]:
    """Combine incremental frame filter with optional user display filter."""
    clauses: List[str] = []
    if last_frame > 0:
        clauses.append(f"frame.number > {last_frame}")
    if user_filter and user_filter.strip():
        clauses.append(f"({user_filter.strip()})")
    if not clauses:
        return None
    return " && ".join(clauses)


def read_packet_slice(
    pcap_path: Path,
    tshark_bin: str,
    last_frame: int = 0,
    user_filter: Optional[str] = None,
    timeout: float = 20.0,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> List[PacketRecord]:
    """Read packets after ``last_frame`` from a live or static capture file."""
    cmd: List[str] = [tshark_bin, "-n", "-r", str(pcap_path)]
    display_filter = build_tshark_filter(last_frame, user_filter)
    if display_filter:
        cmd.extend(["-Y", display_filter])
    cmd.extend(["-T", "fields", "-E", "separator=\t"])
    for field_name in TSHARK_FIELDS:
        cmd.extend(["-e", field_name])

    exec_fn = runner or subprocess.run
    proc = exec_fn(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )

    records = parse_tshark_tsv(proc.stdout or "")
    if proc.returncode == 0:
        return records

    stderr_lower = (proc.stderr or "").lower()
    if proc.returncode == 2 and ("cut short" in stderr_lower or records):
        return records

    raise RuntimeError(
        f"tshark failed (exit {proc.returncode}): {(proc.stderr or '').strip()}"
    )


def _redact_ip(ip_str: str, salt: str) -> str:
    """Deterministically alias an IP address while preserving global/local hint."""
    if not ip_str:
        return ""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ip_str
    digest = hashlib.sha256(f"{salt}:{ip_str}".encode("utf-8")).hexdigest()[:6]
    scope = "lan" if (addr.is_private or addr.is_link_local or addr.is_loopback) else "ext"
    ver = f"v{addr.version}"
    return f"{scope}-{ver}-{digest}"


def _sanitize_info(info: str) -> str:
    """Strip potential auth blobs from protocol info lines."""
    sanitized = _CREDENTIAL_INFO_RE.sub("[REDACTED_AUTH]", info)
    if len(sanitized) > 140:
        return sanitized[:137] + "..."
    return sanitized


def detect_alerts(summary: WindowSummary) -> List[Alert]:
    """Run deterministic security and network-health checks on a WindowSummary."""
    alerts: List[Alert] = []

    if summary.http_requests:
        sample = summary.http_requests[0]
        alerts.append(
            Alert(
                severity="HIGH",
                code="PLAINTEXT_HTTP",
                title="Plaintext HTTP traffic observed",
                detail=(
                    f"{sum(r['count'] for r in summary.http_requests)} plaintext HTTP request(s), "
                    f"e.g. {sample['method']} {sample['host']}."
                ),
                wireshark_filter="http.request",
            )
        )

    if summary.starttls_events:
        first_ev = summary.starttls_events[0]
        alerts.append(
            Alert(
                severity="MEDIUM",
                code="STARTTLS_CLEARTEXT",
                title="Cleartext mail / STARTTLS negotiation observed",
                detail=(
                    f"Observed {first_ev['protocol']} traffic on port {first_ev['dst_port']} "
                    f"({first_ev['dst_ip']}). Prefer implicit TLS (e.g. IMAPS 993 / SMTPS 465) "
                    "to prevent STARTTLS-stripping MITM attacks."
                ),
                wireshark_filter=f"tcp.port == {first_ev['dst_port']}",
            )
        )

    if summary.legacy_tls_snis:
        hosts = ", ".join(item["sni"] for item in summary.legacy_tls_snis[:4])
        alerts.append(
            Alert(
                severity="MEDIUM",
                code="LEGACY_TLS_OFFERED",
                title="Legacy TLS 1.0/1.1 or SSL 3.0 offered in ClientHello",
                detail=f"Deprecated protocol versions advertised for: {hosts}.",
                wireshark_filter="tls.handshake.extensions.supported_version",
            )
        )

    bursts = [item for item in summary.tls_snis if item["count"] >= 20]
    if bursts:
        top_burst = bursts[0]
        alerts.append(
            Alert(
                severity="MEDIUM",
                code="HANDSHAKE_BURST",
                title="High TLS handshake burst to a single destination",
                detail=f"{top_burst['count']} TLS handshakes to {top_burst['sni']} in one window.",
                wireshark_filter=f'tls.handshake.extensions_server_name == "{top_burst["sni"]}"',
            )
        )

    if (
        summary.tcp_frames > 0
        and summary.tcp_retransmissions >= 10
        and (summary.tcp_retransmissions / summary.tcp_frames) >= 0.05
    ):
        pct = 100.0 * summary.tcp_retransmissions / summary.tcp_frames
        alerts.append(
            Alert(
                severity="MEDIUM" if pct >= 10.0 else "LOW",
                code="HIGH_RETRANSMISSION_RATE",
                title="Elevated TCP retransmission rate",
                detail=(
                    f"{summary.tcp_retransmissions} retransmissions across "
                    f"{summary.tcp_frames} TCP frames ({pct:.1f}%)."
                ),
                wireshark_filter="tcp.analysis.retransmission",
            )
        )

    if summary.mdns_announcements:
        names = ", ".join(item["name"] for item in summary.mdns_announcements[:3])
        alerts.append(
            Alert(
                severity="INFO",
                code="MDNS_DEVICE_LEAK",
                title="Local mDNS service/device broadcasts visible",
                detail=f"LAN devices advertising cleartext names/services: {names}.",
                wireshark_filter="mdns",
            )
        )

    return alerts


def summarize_window(
    records: Sequence[PacketRecord],
    capture_file: str,
    redact_ips: bool = False,
    redaction_salt: str = "gc-wireshark-tail",
) -> WindowSummary:
    """Aggregate a sequence of PacketRecord objects into a WindowSummary."""
    if not records:
        return WindowSummary(
            capture_file=capture_file,
            captured_at_utc=datetime.now(timezone.utc).isoformat(),
            first_frame=0,
            last_frame=0,
            packet_count=0,
            total_bytes=0,
            duration_sec=0.0,
            packets_per_sec=0.0,
            kbps=0.0,
            ipv4_frames=0,
            ipv6_frames=0,
            tcp_frames=0,
            udp_frames=0,
            protocols={},
            top_conversations=[],
            dns_queries=[],
            mdns_announcements=[],
            tls_snis=[],
            grease_observed=False,
            legacy_tls_snis=[],
            http_requests=[],
            starttls_events=[],
            tcp_retransmissions=0,
            tcp_resets=0,
            top_retrans_pairs=[],
            alerts=[],
            redacted=redact_ips,
        )

    def maybe_ip(ip_val: str) -> str:
        return _redact_ip(ip_val, redaction_salt) if redact_ips else ip_val

    first_frame = min(r.frame_number for r in records)
    last_frame = max(r.frame_number for r in records)
    times = [r.time_epoch for r in records if r.time_epoch > 0]
    duration = max(0.0, max(times) - min(times)) if len(times) >= 2 else 0.0
    total_bytes = sum(r.length for r in records)
    packet_count = len(records)
    pps = packet_count / duration if duration > 0 else float(packet_count)
    kbps = (total_bytes * 8.0 / 1000.0) / duration if duration > 0 else 0.0

    ipv4_frames = 0
    ipv6_frames = 0
    tcp_frames = 0
    udp_frames = 0
    proto_counts: Counter = Counter()
    conv_stats: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0])
    dns_counts: Counter = Counter()
    mdns_counts: Counter = Counter()
    sni_counts: Counter = Counter()
    sni_versions: Dict[str, set] = defaultdict(set)
    grease_observed = False
    http_counts: Counter = Counter()
    starttls_seen: Dict[Tuple[str, int, str], str] = {}
    tcp_retrans = 0
    tcp_resets = 0
    retrans_pairs: Counter = Counter()

    for rec in records:
        proto_counts[rec.protocol] += 1
        if rec.transport == "TCP":
            tcp_frames += 1
        elif rec.transport == "UDP":
            udp_frames += 1

        src = maybe_ip(rec.src_ip)
        dst = maybe_ip(rec.dst_ip)
        if rec.src_ip:
            if ":" in rec.src_ip:
                ipv6_frames += 1
            else:
                ipv4_frames += 1

        if src and dst:
            pair = (src, dst) if src <= dst else (dst, src)
            conv_stats[pair][0] += 1
            conv_stats[pair][1] += rec.length

        proto_upper = rec.protocol.upper()
        if rec.dns_query:
            if proto_upper == "MDNS":
                mdns_counts[rec.dns_query] += 1
            elif rec.dns_is_response is False:
                dns_counts[rec.dns_query] += 1
        elif proto_upper == "MDNS" and rec.info:
            mdns_counts[_sanitize_info(rec.info)] += 1

        if rec.tls_sni:
            sni_counts[rec.tls_sni] += 1
            for ver in rec.tls_versions:
                sni_versions[rec.tls_sni].add(ver)
        if rec.grease_seen:
            grease_observed = True

        if rec.http_method or rec.http_host:
            http_counts[(rec.http_method or "HTTP", rec.http_host or dst or "unknown")] += 1

        info_upper = rec.info.upper()
        if (
            (rec.transport == "TCP" and rec.dst_port in STARTTLS_PORTS)
            or (rec.transport == "TCP" and rec.src_port in STARTTLS_PORTS)
            or "STARTTLS" in info_upper
        ):
            service_port = (
                rec.dst_port
                if rec.dst_port in STARTTLS_PORTS
                else (rec.src_port if rec.src_port in STARTTLS_PORTS else (rec.dst_port or 0))
            )
            remote_ip = dst if rec.dst_port == service_port else src
            key = (remote_ip or "unknown", service_port, rec.protocol)
            if key not in starttls_seen or "STARTTLS" in info_upper:
                starttls_seen[key] = _sanitize_info(rec.info)

        if rec.tcp_retransmission:
            tcp_retrans += 1
            if src and dst:
                retrans_pairs[(src, dst)] += 1
        if rec.tcp_reset:
            tcp_resets += 1

    top_convs = [
        {"endpoint_a": a, "endpoint_b": b, "frames": stats[0], "bytes": stats[1]}
        for (a, b), stats in sorted(
            conv_stats.items(), key=lambda item: item[1][1], reverse=True
        )[:8]
    ]
    dns_queries = [
        {"name": name, "count": count} for name, count in dns_counts.most_common(15)
    ]
    mdns_announcements = [
        {"name": name, "count": count} for name, count in mdns_counts.most_common(10)
    ]
    tls_snis = []
    legacy_tls_snis = []
    for sni, count in sni_counts.most_common(15):
        vers = sorted(sni_versions[sni], reverse=True)
        tls_snis.append({"sni": sni, "count": count, "versions": vers})
        legacy = [v for v in vers if v in LEGACY_TLS_VERSIONS]
        if legacy:
            legacy_tls_snis.append({"sni": sni, "versions": legacy})

    # Catch any legacy TLS SNI outside the top 15 by count.
    top_sni_set = {item["sni"] for item in legacy_tls_snis}
    for sni, vers_set in sni_versions.items():
        if sni in top_sni_set:
            continue
        legacy = sorted((v for v in vers_set if v in LEGACY_TLS_VERSIONS), reverse=True)
        if legacy:
            legacy_tls_snis.append({"sni": sni, "versions": legacy})

    http_requests = [
        {"method": method, "host": host, "count": count}
        for (method, host), count in http_counts.most_common(10)
    ]
    starttls_events = [
        {
            "dst_ip": ip_val,
            "dst_port": port,
            "protocol": proto,
            "sample_info": info_text,
        }
        for (ip_val, port, proto), info_text in list(starttls_seen.items())[:10]
    ]
    top_retrans = [
        {"src": s, "dst": d, "count": c}
        for (s, d), c in retrans_pairs.most_common(8)
    ]

    summary = WindowSummary(
        capture_file=capture_file,
        captured_at_utc=datetime.now(timezone.utc).isoformat(),
        first_frame=first_frame,
        last_frame=last_frame,
        packet_count=packet_count,
        total_bytes=total_bytes,
        duration_sec=round(duration, 3),
        packets_per_sec=round(pps, 2),
        kbps=round(kbps, 2),
        ipv4_frames=ipv4_frames,
        ipv6_frames=ipv6_frames,
        tcp_frames=tcp_frames,
        udp_frames=udp_frames,
        protocols=dict(proto_counts.most_common(12)),
        top_conversations=top_convs,
        dns_queries=dns_queries,
        mdns_announcements=mdns_announcements,
        tls_snis=tls_snis,
        grease_observed=grease_observed,
        legacy_tls_snis=legacy_tls_snis,
        http_requests=http_requests,
        starttls_events=starttls_events,
        tcp_retransmissions=tcp_retrans,
        tcp_resets=tcp_resets,
        top_retrans_pairs=top_retrans,
        redacted=redact_ips,
    )
    summary.alerts = detect_alerts(summary)
    return summary


def _ollama_is_reachable(base_url: str) -> bool:
    """Quick 0.5s TCP check to see if a local Ollama server is listening."""
    cleaned = base_url.replace("http://", "").replace("https://", "").split("/")[0]
    host, _, port_str = cleaned.partition(":")
    host = host or "127.0.0.1"
    try:
        port = int(port_str) if port_str else 11434
    except ValueError:
        return False
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def resolve_backend(requested: str, llm_url: Optional[str] = None) -> str:
    """Resolve 'auto' into a concrete LLM backend."""
    if requested != "auto":
        return requested
    if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        return "gemini"
    ollama_base = llm_url or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434"
    if _ollama_is_reachable(ollama_base):
        return "ollama"
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"
    return "none"


def _extract_gemini_interaction_text(payload: Dict[str, Any]) -> str:
    """Extract text from a Gemini Interactions API v1 JSON response."""
    if isinstance(payload.get("output_text"), str) and payload["output_text"].strip():
        return payload["output_text"].strip()

    texts: List[str] = []
    for step in payload.get("steps") or ():
        if step.get("type") != "model_output":
            continue
        for item in step.get("content") or ():
            if item.get("type") == "text" and item.get("text"):
                texts.append(item["text"])
    if texts:
        return "\n".join(texts).strip()

    # Fallback if an alternate response shape returns top-level outputs.
    for out in payload.get("outputs") or ():
        if isinstance(out, dict) and out.get("text"):
            texts.append(out["text"])
    return "\n".join(texts).strip()


def _http_post_json(
    url: str,
    body: Dict[str, Any],
    headers: Dict[str, str],
    timeout: float,
    opener: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw)


def analyze_with_llm(
    summary: WindowSummary,
    backend: str,
    mode: str = "security",
    model: Optional[str] = None,
    llm_url: Optional[str] = None,
    cli_cmd: Optional[str] = None,
    timeout: float = 30.0,
    opener: Optional[Callable[..., Any]] = None,
) -> Tuple[str, Optional[str]]:
    """Analyze a WindowSummary using the configured LLM backend.

    Returns ``(analysis_text, error_message)``. Never sends raw packet payloads.
    """
    if backend == "none":
        return "", None

    sys_prompt = SYSTEM_PROMPTS.get(mode, SYSTEM_PROMPTS["security"])
    compact_json = json.dumps(summary.to_dict(), indent=2)
    user_prompt = (
        f"Analyze this rolling Wireshark capture window ({summary.packet_count} packets, "
        f"frames {summary.first_frame}..{summary.last_frame}).\n"
        f"Metadata JSON:\n{compact_json}"
    )

    try:
        if backend == "gemini":
            api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
            if not api_key:
                return "", "GEMINI_API_KEY or GOOGLE_API_KEY is not set."
            chosen_model = model or "gemini-4-hydrogen"
            if opener is None:
                try:
                    genai = importlib.import_module("google.genai")

                    client = genai.Client(api_key=api_key)
                    interaction = client.interactions.create(
                        model=chosen_model,
                        input=user_prompt,
                        system_instruction=sys_prompt,
                        store=False,
                    )
                    return (interaction.output_text or "").strip(), None
                except ImportError:
                    pass
            resp_json = _http_post_json(
                url=llm_url or "https://generativelanguage.googleapis.com/v1/interactions",
                body={
                    "model": chosen_model,
                    "input": user_prompt,
                    "system_instruction": sys_prompt,
                    "store": False,
                },
                headers={"x-goog-api-key": api_key},
                timeout=timeout,
                opener=opener,
            )
            return _extract_gemini_interaction_text(resp_json), None

        if backend == "ollama":
            base = (llm_url or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
            chosen_model = model or "llama3.2"
            resp_json = _http_post_json(
                url=f"{base}/api/generate",
                body={
                    "model": chosen_model,
                    "system": sys_prompt,
                    "prompt": user_prompt,
                    "stream": False,
                },
                headers={},
                timeout=timeout,
                opener=opener,
            )
            return str(resp_json.get("response") or "").strip(), None

        if backend == "openai":
            api_key = os.environ.get("OPENAI_API_KEY", "")
            endpoint = llm_url or "https://api.openai.com/v1/chat/completions"
            if not api_key and "api.openai.com" in endpoint:
                return "", "OPENAI_API_KEY is not set."
            chosen_model = model or "gpt-4o-mini"
            headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
            resp_json = _http_post_json(
                url=endpoint,
                body={
                    "model": chosen_model,
                    "messages": [
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.2,
                },
                headers=headers,
                timeout=timeout,
                opener=opener,
            )
            choices = resp_json.get("choices") or []
            if choices:
                msg = choices[0].get("message") or {}
                return str(msg.get("content") or "").strip(), None
            return "", "OpenAI-compatible endpoint returned no choices."

        if backend == "cli":
            if not cli_cmd or not cli_cmd.strip():
                return "", "--cli-cmd is required when using --backend cli."
            cmd_parts = shlex.split(cli_cmd)
            combined = f"{sys_prompt}\n\n{user_prompt}\n"
            proc = subprocess.run(
                cmd_parts,
                input=combined,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode != 0:
                return "", f"CLI command exited {proc.returncode}: {(proc.stderr or '').strip()}"
            return (proc.stdout or "").strip(), None

        return "", f"Unsupported backend: {backend}"

    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:240]
        except OSError:
            pass
        return "", f"HTTP {exc.code} from {backend}: {err_body or exc.reason}"
    except (urllib.error.URLError, OSError, ValueError, subprocess.SubprocessError) as exc:
        return "", f"{backend} request failed: {exc}"


def format_window_report(
    summary: WindowSummary,
    llm_text: str = "",
    llm_error: Optional[str] = None,
    backend: str = "none",
) -> str:
    """Render a human-readable terminal report for one capture window."""
    lines: List[str] = []
    header = (
        f"=== Window frames {summary.first_frame}..{summary.last_frame} | "
        f"{summary.packet_count} pkts | {summary.total_bytes:,} B | "
        f"{summary.duration_sec:.1f}s ({summary.packets_per_sec:.1f} pkt/s, {summary.kbps:.1f} kbps) ==="
    )
    lines.append(header)
    lines.append(
        f"IP mix: IPv4={summary.ipv4_frames}, IPv6={summary.ipv6_frames} | "
        f"TCP={summary.tcp_frames} (retrans={summary.tcp_retransmissions}, rst={summary.tcp_resets}), "
        f"UDP={summary.udp_frames}"
    )

    if summary.protocols:
        proto_str = ", ".join(f"{k}:{v}" for k, v in list(summary.protocols.items())[:8])
        lines.append(f"Protocols: {proto_str}")

    if summary.top_conversations:
        lines.append("Top conversations:")
        for conv in summary.top_conversations[:5]:
            lines.append(
                f"  - {conv['endpoint_a']} <-> {conv['endpoint_b']}: "
                f"{conv['frames']} frames, {conv['bytes']:,} B"
            )

    if summary.dns_queries:
        dns_str = ", ".join(f"{d['name']} ({d['count']})" for d in summary.dns_queries[:8])
        lines.append(f"DNS queries: {dns_str}")

    if summary.tls_snis:
        sni_parts = []
        for item in summary.tls_snis[:8]:
            ver_tag = f" [{'/'.join(item['versions'])}]" if item["versions"] else ""
            sni_parts.append(f"{item['sni']} ({item['count']}){ver_tag}")
        lines.append(f"TLS/QUIC SNI: {', '.join(sni_parts)}")

    if summary.alerts:
        lines.append("Alerts:")
        for alert in summary.alerts:
            lines.append(
                f"  [{alert.severity}] {alert.code}: {alert.title} — {alert.detail} "
                f"(filter: `{alert.wireshark_filter}`)"
            )
    else:
        lines.append("Alerts: none")

    if llm_text:
        lines.append(f"LLM Analysis ({backend}):")
        lines.append(llm_text)
    elif llm_error:
        lines.append(f"LLM Warning ({backend}): {llm_error}")

    return "\n".join(lines)


def _append_jsonl(path: Path, summary: WindowSummary, llm_text: str, llm_error: Optional[str]) -> None:
    record = {
        "summary": summary.to_dict(),
        "llm_analysis": llm_text or None,
        "llm_error": llm_error,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def run_tail_loop(
    args: argparse.Namespace,
    tshark_bin: str,
    capinfos_bin: str,
    out_stream: Any = None,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    opener: Optional[Callable[..., Any]] = None,
) -> int:
    """Continuously tail a live or static Wireshark capture and analyze windows."""
    out = out_stream or sys.stdout
    pinned_file = Path(args.file).expanduser() if args.file else None
    backend = resolve_backend(args.backend, args.llm_url)

    stop_requested = False

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)
    except ValueError:
        # Running inside a non-main thread (e.g., unit tests).
        pass

    current_file: Optional[Path] = pinned_file
    last_frame = 0
    last_size = -1
    initialized = False
    windows_processed = 0

    try:
        while not stop_requested:
            if pinned_file is None:
                detected = find_active_capture()
                if detected is not None and detected != current_file:
                    current_file = detected
                    last_frame = 0
                    last_size = -1
                    initialized = False
                    print(f"[wireshark-tail] Watching active capture: {current_file}", file=out, flush=True)

            if current_file is None or not current_file.exists():
                print("[wireshark-tail] Waiting for an active Wireshark capture...", file=out, flush=True)
                if args.once:
                    return 1
                time.sleep(args.interval)
                continue

            try:
                cur_size = current_file.stat().st_size
            except OSError:
                cur_size = 0

            # Detect restarted or truncated capture file.
            if last_size > 0 and cur_size < last_size:
                last_frame = 0
                initialized = False
            last_size = cur_size

            if not initialized:
                if args.from_start:
                    last_frame = 0
                else:
                    total_pkts = count_packets(current_file, capinfos_bin)
                    if total_pkts > 0:
                        last_frame = max(0, total_pkts - max(0, args.tail))
                    else:
                        last_frame = 0
                initialized = True
                print(
                    f"[wireshark-tail] Attached to {current_file} | backend={backend} | "
                    f"starting after frame {last_frame}",
                    file=out,
                    flush=True,
                )

            try:
                records = read_packet_slice(
                    pcap_path=current_file,
                    tshark_bin=tshark_bin,
                    last_frame=last_frame,
                    user_filter=args.display_filter,
                    timeout=args.timeout,
                    runner=runner,
                )
            except RuntimeError as exc:
                print(f"[wireshark-tail] Read error: {exc}", file=sys.stderr, flush=True)
                records = []

            if records:
                last_frame = max(last_frame, max(r.frame_number for r in records))
                summary = summarize_window(
                    records=records,
                    capture_file=str(current_file),
                    redact_ips=args.redact_ips,
                )
                llm_text, llm_error = analyze_with_llm(
                    summary=summary,
                    backend=backend,
                    mode=args.mode,
                    model=args.model,
                    llm_url=args.llm_url,
                    cli_cmd=args.cli_cmd,
                    timeout=args.timeout,
                    opener=opener,
                )
                print(
                    format_window_report(
                        summary=summary,
                        llm_text=llm_text,
                        llm_error=llm_error,
                        backend=backend,
                    ),
                    file=out,
                    flush=True,
                )
                if args.jsonl_out:
                    _append_jsonl(Path(args.jsonl_out), summary, llm_text, llm_error)

                windows_processed += 1
                if args.max_windows and windows_processed >= args.max_windows:
                    break
            elif args.once:
                print("[wireshark-tail] No matching packets in selected window.", file=out, flush=True)
                break

            if args.once or stop_requested:
                break
            time.sleep(args.interval)
    finally:
        try:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
        except (ValueError, TypeError):
            pass

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Continuously tail a live Wireshark capture and analyze rolling windows with an LLM."
    )
    parser.add_argument(
        "--file",
        help="Path to a .pcap/.pcapng file (default: auto-discover active Wireshark temp capture).",
    )
    parser.add_argument("--tshark", help="Explicit path to the tshark binary.")
    parser.add_argument("--capinfos", help="Explicit path to the capinfos binary.")
    parser.add_argument(
        "--interval",
        type=float,
        default=10.0,
        help="Polling interval in seconds between capture slices (default: 10.0).",
    )
    parser.add_argument(
        "--tail",
        type=int,
        default=500,
        help="On startup, inspect the last N packets before tailing new ones (default: 500; 0 for strictly new).",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Start from frame 1 instead of tailing the end of the capture.",
    )
    parser.add_argument(
        "--display-filter",
        help="Optional Wireshark display filter applied to every window (e.g. 'dns || tls.handshake.type == 1').",
    )
    parser.add_argument(
        "--backend",
        choices=("auto", "none", "ollama", "gemini", "openai", "cli"),
        default="auto",
        help="LLM backend for window analysis (default: auto).",
    )
    parser.add_argument("--model", help="Model name for the selected LLM backend.")
    parser.add_argument("--llm-url", help="Custom HTTP endpoint URL for ollama/openai/gemini.")
    parser.add_argument(
        "--cli-cmd",
        help="Shell command for --backend cli (receives prompt on stdin, e.g. 'claude -p').",
    )
    parser.add_argument(
        "--mode",
        choices=("security", "tutor", "forensics"),
        default="security",
        help="Analysis persona prompt (default: security).",
    )
    parser.add_argument(
        "--redact-ips",
        action="store_true",
        help="Deterministically hash IP addresses before printing or sending metadata to an LLM.",
    )
    parser.add_argument(
        "--jsonl-out",
        help="Append each window summary and LLM analysis as JSON lines to this file.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Process one window and exit immediately.",
    )
    parser.add_argument(
        "--max-windows",
        type=int,
        default=0,
        help="Stop after N non-empty windows (0 = unlimited).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Timeout in seconds for tshark and LLM calls (default: 30.0).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        tshark_bin = args.tshark or discover_binary("tshark")
        capinfos_bin = args.capinfos or discover_binary("capinfos")
    except FileNotFoundError as exc:
        print(f"[wireshark-tail] Error: {exc}", file=sys.stderr)
        return 2

    return run_tail_loop(args=args, tshark_bin=tshark_bin, capinfos_bin=capinfos_bin)


if __name__ == "__main__":
    sys.exit(main())
