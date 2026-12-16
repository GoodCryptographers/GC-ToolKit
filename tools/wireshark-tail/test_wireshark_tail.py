"""Unit tests for wireshark_tail.py (zero network, zero real pcap required)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import wireshark_tail as wt  # noqa: E402


def _tsv_row(
    frame_number: int,
    time_epoch: float = 1797437400.0,
    length: int = 128,
    protocol: str = "TCP",
    ip_src: str = "",
    ipv6_src: str = "",
    ip_dst: str = "",
    ipv6_dst: str = "",
    tcp_sport: str = "",
    udp_sport: str = "",
    tcp_dport: str = "",
    udp_dport: str = "",
    dns_qry: str = "",
    dns_resp: str = "",
    tls_sni: str = "",
    tls_ver: str = "",
    http_method: str = "",
    http_host: str = "",
    retrans: str = "",
    rst: str = "",
    info: str = "",
) -> str:
    return "\t".join(
        [
            str(frame_number),
            f"{time_epoch:.6f}",
            str(length),
            protocol,
            ip_src,
            ipv6_src,
            ip_dst,
            ipv6_dst,
            tcp_sport,
            udp_sport,
            tcp_dport,
            udp_dport,
            dns_qry,
            dns_resp,
            tls_sni,
            tls_ver,
            http_method,
            http_host,
            retrans,
            rst,
            info,
        ]
    )


class FakeHTTPResponse:
    """Minimal context-manager mock for urllib.request.urlopen."""

    def __init__(self, payload: dict) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        return False


class TestWiresharkTail(unittest.TestCase):
    def test_parse_bool_versions(self) -> None:
        self.assertIs(wt.parse_bool("True"), True)
        self.assertIs(wt.parse_bool("true"), True)
        self.assertIs(wt.parse_bool("1"), True)
        self.assertIs(wt.parse_bool("False"), False)
        self.assertIs(wt.parse_bool("false"), False)
        self.assertIs(wt.parse_bool("0"), False)
        self.assertIsNone(wt.parse_bool(""))
        self.assertIsNone(wt.parse_bool("   "))

    def test_decode_tls_versions_and_grease(self) -> None:
        self.assertTrue(wt.is_grease_version("0x0a0a"))
        self.assertTrue(wt.is_grease_version("0xFAFA"))
        self.assertFalse(wt.is_grease_version("0x0304"))
        self.assertFalse(wt.is_grease_version("0x1a2a"))

        versions, grease = wt.decode_tls_versions("0x8a8a,0x0304,0x0303,0x0302,0x0301")
        self.assertTrue(grease)
        self.assertEqual(versions, ["TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"])

        versions2, grease2 = wt.decode_tls_versions("0x0304")
        self.assertFalse(grease2)
        self.assertEqual(versions2, ["TLS 1.3"])

    def test_parse_tshark_tsv_mixed_and_truncated_line(self) -> None:
        rows = "\n".join(
            [
                _tsv_row(
                    1,
                    1000.0,
                    74,
                    "DNS",
                    ip_src="192.168.1.5",
                    ip_dst="192.168.1.1",
                    udp_sport="54321",
                    udp_dport="53",
                    dns_qry="example.com",
                    dns_resp="False",
                    info="Standard query 0x1234 A example.com",
                ),
                _tsv_row(
                    2,
                    1000.5,
                    120,
                    "DNS",
                    ip_src="192.168.1.1",
                    ip_dst="192.168.1.5",
                    udp_sport="53",
                    udp_dport="54321",
                    dns_qry="example.com",
                    dns_resp="True",
                    info="Standard query response",
                ),
                _tsv_row(
                    3,
                    1001.0,
                    517,
                    "TLSv1.3",
                    ipv6_src="2401:4900::1",
                    ipv6_dst="2404:6800::2005",
                    tcp_sport="53000",
                    tcp_dport="443",
                    tls_sni="mail.google.com",
                    tls_ver="0x0a0a,0x0304,0x0303",
                    rst="False",
                    info="Client Hello",
                ),
                "4\t1002.0\t60\tTCP",  # Malformed truncated trailing line
            ]
        )
        records = wt.parse_tshark_tsv(rows)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0].dns_query, "example.com")
        self.assertIs(records[0].dns_is_response, False)
        self.assertIs(records[1].dns_is_response, True)
        self.assertEqual(records[2].src_ip, "2401:4900::1")
        self.assertEqual(records[2].tls_sni, "mail.google.com")
        self.assertTrue(records[2].grease_seen)
        self.assertEqual(records[2].tls_versions, ("TLS 1.3", "TLS 1.2"))

    def test_summarize_window_alerts_and_redaction(self) -> None:
        rows = [
            _tsv_row(
                10,
                2000.0,
                300,
                "HTTP",
                ip_src="192.168.1.5",
                ip_dst="93.184.216.34",
                tcp_sport="51000",
                tcp_dport="80",
                http_method="GET",
                http_host="example.com",
                info="GET / HTTP/1.1",
            ),
            _tsv_row(
                11,
                2000.5,
                140,
                "IMAP",
                ip_src="192.168.1.5",
                ip_dst="103.92.235.109",
                tcp_sport="53081",
                tcp_dport="143",
                info="Request: 1.5 STARTTLS AUTH PLAIN secretpass",
            ),
            _tsv_row(
                12,
                2001.0,
                220,
                "MDNS",
                ip_src="192.168.1.9",
                ip_dst="224.0.0.251",
                udp_sport="5353",
                udp_dport="5353",
                dns_qry="_googlecast._tcp.local",
                dns_resp="False",
                info="Standard query PTR _googlecast._tcp.local",
            ),
            _tsv_row(
                13,
                2001.5,
                400,
                "TLSv1.2",
                ip_src="192.168.1.5",
                ip_dst="185.199.108.153",
                tcp_sport="51002",
                tcp_dport="443",
                tls_sni="legacy.example.org",
                tls_ver="0x0304,0x0301",
                info="Client Hello",
            ),
        ]
        # Add 20 TLS handshakes + 10 TCP retransmissions to trigger burst & retrans alerts.
        for idx in range(20):
            rows.append(
                _tsv_row(
                    20 + idx,
                    2002.0 + idx * 0.1,
                    200,
                    "TLSv1.3",
                    ip_src="192.168.1.5",
                    ip_dst="108.157.238.55",
                    tcp_sport=str(52000 + idx),
                    tcp_dport="443",
                    tls_sni="desktop.docker.com",
                    tls_ver="0x0304",
                    retrans="1" if idx < 10 else "",
                    info="Client Hello",
                )
            )

        records = wt.parse_tshark_tsv("\n".join(rows))
        summary = wt.summarize_window(records, capture_file="live.pcapng", redact_ips=True)
        codes = {a.code for a in summary.alerts}
        self.assertEqual(
            codes,
            {
                "PLAINTEXT_HTTP",
                "STARTTLS_CLEARTEXT",
                "LEGACY_TLS_OFFERED",
                "HANDSHAKE_BURST",
                "HIGH_RETRANSMISSION_RATE",
                "MDNS_DEVICE_LEAK",
            },
        )
        serialized = json.dumps(summary.to_dict())
        self.assertNotIn("192.168.1.5", serialized)
        self.assertNotIn("103.92.235.109", serialized)
        self.assertNotIn("secretpass", serialized)
        self.assertIn("[REDACTED_AUTH]", serialized)

    def test_find_active_capture_selects_newest_nonempty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            older = tmp_dir / "wireshark_en0_old.pcapng"
            newer = tmp_dir / "wireshark_en0_new.pcapng"
            empty = tmp_dir / "wireshark_en0_empty.pcapng"
            other = tmp_dir / "notes.txt"

            older.write_bytes(b"old-data")
            newer.write_bytes(b"new-data")
            empty.write_bytes(b"")
            other.write_bytes(b"ignored")

            os.utime(older, (1000, 1000))
            os.utime(newer, (2000, 2000))
            os.utime(empty, (3000, 3000))

            chosen = wt.find_active_capture([tmp_dir])
            self.assertEqual(chosen, newer)

    def test_read_packet_slice_handles_tshark_cut_short(self) -> None:
        tsv = _tsv_row(
            42,
            1000.0,
            64,
            "DNS",
            ip_src="192.168.1.5",
            ip_dst="192.168.1.1",
            udp_sport="50000",
            udp_dport="53",
            dns_qry="github.com",
            dns_resp="False",
        )

        def fake_runner(cmd, **kwargs):
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=2,
                stdout=tsv + "\n",
                stderr='tshark: The file "live.pcapng" appears to have been cut short in the middle of a packet.',
            )

        records = wt.read_packet_slice(
            pcap_path=Path("live.pcapng"),
            tshark_bin="/usr/bin/tshark",
            last_frame=40,
            user_filter="dns",
            runner=fake_runner,
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].frame_number, 42)
        self.assertEqual(records[0].dns_query, "github.com")

    def test_llm_backends_gemini_ollama_openai_and_auto(self) -> None:
        records = wt.parse_tshark_tsv(
            _tsv_row(
                1,
                1000.0,
                90,
                "DNS",
                ip_src="192.168.1.5",
                ip_dst="192.168.1.1",
                udp_sport="51111",
                udp_dport="53",
                dns_qry="example.com",
                dns_resp="False",
            )
        )
        summary = wt.summarize_window(records, capture_file="test.pcapng")

        # Gemini Interactions v1 response shape
        gemini_resp = {
            "id": "int_123",
            "status": "completed",
            "steps": [
                {
                    "type": "model_output",
                    "content": [{"type": "text", "text": "- DNS lookup for example.com (`dns`)"}],
                }
            ],
        }
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}, clear=False):
            text, err = wt.analyze_with_llm(
                summary,
                backend="gemini",
                opener=lambda req, timeout=30: FakeHTTPResponse(gemini_resp),
            )
        self.assertIsNone(err)
        self.assertIn("example.com", text)

        # Ollama response shape
        text, err = wt.analyze_with_llm(
            summary,
            backend="ollama",
            opener=lambda req, timeout=30: FakeHTTPResponse({"response": "- Local LLM bullet"}),
        )
        self.assertIsNone(err)
        self.assertEqual(text, "- Local LLM bullet")

        # OpenAI response shape
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False):
            text, err = wt.analyze_with_llm(
                summary,
                backend="openai",
                opener=lambda req, timeout=30: FakeHTTPResponse(
                    {"choices": [{"message": {"content": "- OpenAI bullet"}}]}
                ),
            )
        self.assertIsNone(err)
        self.assertEqual(text, "- OpenAI bullet")

        # Auto fallback to 'none' when no keys and no local Ollama
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY"}
        }
        with mock.patch.dict(os.environ, clean_env, clear=True):
            with mock.patch.object(wt, "_ollama_is_reachable", return_value=False):
                self.assertEqual(wt.resolve_backend("auto"), "none")

    def test_run_tail_loop_once_writes_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pcap = tmp_dir / "sample.pcapng"
            pcap.write_bytes(b"dummy-pcapng")
            jsonl = tmp_dir / "out.jsonl"

            tsv = _tsv_row(
                101,
                1797437500.0,
                150,
                "TLSv1.3",
                ip_src="192.168.1.5",
                ip_dst="1.1.1.1",
                tcp_sport="55555",
                tcp_dport="443",
                tls_sni="one.one.one.one",
                tls_ver="0x0304",
            )

            def fake_runner(cmd, **kwargs):
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=tsv + "\n", stderr="")

            args = wt.build_parser().parse_args(
                [
                    "--file",
                    str(pcap),
                    "--from-start",
                    "--backend",
                    "none",
                    "--jsonl-out",
                    str(jsonl),
                    "--once",
                ]
            )
            out_buf = io.StringIO()
            rc = wt.run_tail_loop(
                args=args,
                tshark_bin="/usr/bin/tshark",
                capinfos_bin="/usr/bin/capinfos",
                out_stream=out_buf,
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            self.assertIn("one.one.one.one", out_buf.getvalue())
            lines = jsonl.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            obj = json.loads(lines[0])
            self.assertEqual(obj["summary"]["last_frame"], 101)


if __name__ == "__main__":
    unittest.main()
