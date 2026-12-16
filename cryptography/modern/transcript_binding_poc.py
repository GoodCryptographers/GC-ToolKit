#!/usr/bin/env python3
"""Protocol transcript binding & downgrade-resistance PoC (Python stdlib only).

Compares two simplified pre-shared-key (PSK) handshake designs:
1. NaiveHandshake: authenticates only the final `Confirm` message containing
   `selected_suite`. Demonstrates a MITM downgrade attack swapping offered
   cipher suites from ["TLS_AES_256_GCM_SHA384"] to ["WEAK_CIPHER"].
2. TranscriptBoundHandshake: maintains a domain-separated, length-prefixed
   SHA-256 running transcript hash ("GC-TRANSCRIPT-V1") across ClientHello,
   ServerHello, and Finished, authenticating the full transcript with
   HMAC-SHA256 and constant-time comparison (hmac.compare_digest).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import struct
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple

TRANSCRIPT_DOMAIN = "GC-TRANSCRIPT-V1"
STRONG_SUITE = "TLS_AES_256_GCM_SHA384"
WEAK_SUITE = "WEAK_CIPHER"
DEFAULT_SERVER_SUPPORTED: Tuple[str, ...] = (STRONG_SUITE, WEAK_SUITE)


@dataclass(frozen=True)
class ClientHello:
    """Initial client negotiation message."""

    version: str
    client_nonce: str
    offered_suites: Tuple[str, ...]


@dataclass(frozen=True)
class ServerHello:
    """Server cipher selection message."""

    version: str
    server_nonce: str
    selected_suite: str


@dataclass(frozen=True)
class HandshakeOutcome:
    """Result of executing a simulated handshake."""

    protocol: str
    accepted: bool
    negotiated_suite: Optional[str]
    client_offered: Tuple[str, ...]
    server_saw_offered: Tuple[str, ...]
    downgraded: bool
    reason: str
    client_transcript_hex: Optional[str] = None
    server_transcript_hex: Optional[str] = None


def _encode_bytes(raw: bytes) -> bytes:
    """Encode a byte string with a 4-byte big-endian length prefix."""
    return struct.pack(">I", len(raw)) + raw


def _encode_str(value: str) -> bytes:
    """Encode a UTF-8 string with a 4-byte big-endian length prefix."""
    return _encode_bytes(value.encode("utf-8"))


def _encode_str_list(values: Sequence[str]) -> bytes:
    """Encode a sequence of strings with explicit item count and item lengths."""
    chunks = [struct.pack(">I", len(values))]
    for item in values:
        chunks.append(_encode_str(item))
    return b"".join(chunks)


class RunningTranscript:
    """Domain-separated, length-prefixed SHA-256 running transcript hash."""

    def __init__(self, domain: str = TRANSCRIPT_DOMAIN) -> None:
        self.domain = domain
        self._hasher = hashlib.sha256()
        self._hasher.update(_encode_str(domain))
        self.message_count = 0

    def append_record(self, msg_type: str, fields: Sequence[Tuple[str, object]]) -> None:
        """Append a typed, length-prefixed protocol record to the transcript."""
        self._hasher.update(_encode_str(msg_type))
        self._hasher.update(struct.pack(">I", len(fields)))
        for key, value in fields:
            self._hasher.update(_encode_str(key))
            if isinstance(value, str):
                self._hasher.update(b"\x01" + _encode_str(value))
            elif isinstance(value, (list, tuple)):
                self._hasher.update(b"\x02" + _encode_str_list([str(v) for v in value]))
            else:
                raise TypeError(f"Unsupported transcript field type: {type(value).__name__}")
        self.message_count += 1

    def append_client_hello(self, msg: ClientHello) -> None:
        """Append ClientHello fields in canonical order."""
        self.append_record(
            "ClientHello",
            (
                ("version", msg.version),
                ("client_nonce", msg.client_nonce),
                ("offered_suites", msg.offered_suites),
            ),
        )

    def append_server_hello(self, msg: ServerHello) -> None:
        """Append ServerHello fields in canonical order."""
        self.append_record(
            "ServerHello",
            (
                ("version", msg.version),
                ("server_nonce", msg.server_nonce),
                ("selected_suite", msg.selected_suite),
            ),
        )

    def digest(self) -> bytes:
        """Return the current 32-byte SHA-256 transcript digest without mutating state."""
        return self._hasher.copy().digest()

    def hexdigest(self) -> str:
        """Return the hex-encoded SHA-256 transcript digest."""
        return self._hasher.copy().hexdigest()


def _select_suite(offered: Sequence[str], server_supported: Sequence[str]) -> Optional[str]:
    """Select the first server-supported suite offered by the client."""
    offered_set = set(offered)
    for suite in server_supported:
        if suite in offered_set:
            return suite
    return None


class NaiveHandshake:
    """Insecure handshake authenticating only the final Confirm message."""

    @staticmethod
    def compute_confirm_mac(psk: bytes, selected_suite: str) -> bytes:
        """Authenticate only the selected suite in the final Confirm message."""
        payload = _encode_str("Confirm") + _encode_str(selected_suite)
        return hmac.new(psk, payload, hashlib.sha256).digest()

    @classmethod
    def run(
        cls,
        psk: bytes,
        client_offered: Sequence[str] = (STRONG_SUITE,),
        server_supported: Sequence[str] = DEFAULT_SERVER_SUPPORTED,
        mitm_client_hello: Optional[Callable[[ClientHello], ClientHello]] = None,
        mitm_server_hello: Optional[Callable[[ServerHello], ServerHello]] = None,
    ) -> HandshakeOutcome:
        """Run a simulated naive handshake with optional MITM message tampering."""
        client_hello = ClientHello(
            version="1.0",
            client_nonce="c-nonce-01",
            offered_suites=tuple(client_offered),
        )
        wire_client_hello = (
            mitm_client_hello(client_hello) if mitm_client_hello is not None else client_hello
        )

        selected = _select_suite(wire_client_hello.offered_suites, server_supported)
        if selected is None:
            return HandshakeOutcome(
                protocol="NaiveHandshake",
                accepted=False,
                negotiated_suite=None,
                client_offered=client_hello.offered_suites,
                server_saw_offered=wire_client_hello.offered_suites,
                downgraded=False,
                reason="no_common_suite",
            )

        server_hello = ServerHello(
            version="1.0",
            server_nonce="s-nonce-01",
            selected_suite=selected,
        )
        wire_server_hello = (
            mitm_server_hello(server_hello) if mitm_server_hello is not None else server_hello
        )

        # Client naively trusts ServerHello.selected_suite and authenticates only Confirm.
        client_confirm_mac = cls.compute_confirm_mac(psk, wire_server_hello.selected_suite)
        server_expected_mac = cls.compute_confirm_mac(psk, server_hello.selected_suite)

        if not hmac.compare_digest(client_confirm_mac, server_expected_mac):
            return HandshakeOutcome(
                protocol="NaiveHandshake",
                accepted=False,
                negotiated_suite=None,
                client_offered=client_hello.offered_suites,
                server_saw_offered=wire_client_hello.offered_suites,
                downgraded=False,
                reason="confirm_mac_mismatch",
            )

        downgraded = (
            wire_server_hello.selected_suite not in client_hello.offered_suites
            or (
                wire_server_hello.selected_suite == WEAK_SUITE
                and STRONG_SUITE in client_hello.offered_suites
            )
        )
        return HandshakeOutcome(
            protocol="NaiveHandshake",
            accepted=True,
            negotiated_suite=wire_server_hello.selected_suite,
            client_offered=client_hello.offered_suites,
            server_saw_offered=wire_client_hello.offered_suites,
            downgraded=downgraded,
            reason=(
                "downgrade_undetected_confirm_mac_valid"
                if downgraded
                else "honest_confirm_mac_valid"
            ),
        )


class TranscriptBoundHandshake:
    """Downgrade-resistant handshake binding all messages via RunningTranscript."""

    def __init__(self, domain: str = TRANSCRIPT_DOMAIN) -> None:
        self.domain = domain

    def compute_finished_mac(self, psk: bytes, role_label: str, transcript_digest: bytes) -> bytes:
        """Compute HMAC-SHA256 over a role-separated transcript digest."""
        payload = _encode_str(self.domain) + _encode_str("Finished") + _encode_str(role_label) + _encode_bytes(transcript_digest)
        return hmac.new(psk, payload, hashlib.sha256).digest()

    def run(
        self,
        psk: bytes,
        client_offered: Sequence[str] = (STRONG_SUITE,),
        server_supported: Sequence[str] = DEFAULT_SERVER_SUPPORTED,
        mitm_client_hello: Optional[Callable[[ClientHello], ClientHello]] = None,
        mitm_server_hello: Optional[Callable[[ServerHello], ServerHello]] = None,
        reorder_server_transcript: bool = False,
        truncate_server_client_hello: bool = False,
        truncate_client_server_hello: bool = False,
    ) -> HandshakeOutcome:
        """Run a transcript-bound handshake with optional adversarial tampering."""
        client_hello = ClientHello(
            version="1.0",
            client_nonce="c-nonce-01",
            offered_suites=tuple(client_offered),
        )
        wire_client_hello = (
            mitm_client_hello(client_hello) if mitm_client_hello is not None else client_hello
        )

        selected = _select_suite(wire_client_hello.offered_suites, server_supported)
        if selected is None:
            return HandshakeOutcome(
                protocol="TranscriptBoundHandshake",
                accepted=False,
                negotiated_suite=None,
                client_offered=client_hello.offered_suites,
                server_saw_offered=wire_client_hello.offered_suites,
                downgraded=False,
                reason="no_common_suite",
            )

        server_hello = ServerHello(
            version="1.0",
            server_nonce="s-nonce-01",
            selected_suite=selected,
        )
        wire_server_hello = (
            mitm_server_hello(server_hello) if mitm_server_hello is not None else server_hello
        )

        # Client builds transcript over the ClientHello it sent and ServerHello it received.
        client_transcript = RunningTranscript(domain=self.domain)
        client_transcript.append_client_hello(client_hello)
        if not truncate_client_server_hello:
            client_transcript.append_server_hello(wire_server_hello)

        # Server builds transcript over the ClientHello it received and ServerHello it sent.
        server_transcript = RunningTranscript(domain=self.domain)
        if reorder_server_transcript:
            server_transcript.append_server_hello(server_hello)
            if not truncate_server_client_hello:
                server_transcript.append_client_hello(wire_client_hello)
        else:
            if not truncate_server_client_hello:
                server_transcript.append_client_hello(wire_client_hello)
            server_transcript.append_server_hello(server_hello)

        client_digest = client_transcript.digest()
        server_digest = server_transcript.digest()

        # Server sends ServerFinished; client verifies before proceeding.
        server_finished_mac = self.compute_finished_mac(psk, "server", server_digest)
        expected_server_finished = self.compute_finished_mac(psk, "server", client_digest)

        if not hmac.compare_digest(server_finished_mac, expected_server_finished):
            return HandshakeOutcome(
                protocol="TranscriptBoundHandshake",
                accepted=False,
                negotiated_suite=None,
                client_offered=client_hello.offered_suites,
                server_saw_offered=wire_client_hello.offered_suites,
                downgraded=False,
                reason="transcript_mismatch_rejected_by_client",
                client_transcript_hex=client_transcript.hexdigest(),
                server_transcript_hex=server_transcript.hexdigest(),
            )

        # Client sends ClientFinished; server verifies full transcript binding.
        client_finished_mac = self.compute_finished_mac(psk, "client", client_digest)
        expected_client_finished = self.compute_finished_mac(psk, "client", server_digest)

        if not hmac.compare_digest(client_finished_mac, expected_client_finished):
            return HandshakeOutcome(
                protocol="TranscriptBoundHandshake",
                accepted=False,
                negotiated_suite=None,
                client_offered=client_hello.offered_suites,
                server_saw_offered=wire_client_hello.offered_suites,
                downgraded=False,
                reason="transcript_mismatch_rejected_by_server",
                client_transcript_hex=client_transcript.hexdigest(),
                server_transcript_hex=server_transcript.hexdigest(),
            )

        return HandshakeOutcome(
            protocol="TranscriptBoundHandshake",
            accepted=True,
            negotiated_suite=wire_server_hello.selected_suite,
            client_offered=client_hello.offered_suites,
            server_saw_offered=wire_client_hello.offered_suites,
            downgraded=False,
            reason="honest_transcript_verified",
            client_transcript_hex=client_transcript.hexdigest(),
            server_transcript_hex=server_transcript.hexdigest(),
        )


def downgrade_suite_mitm(msg: ClientHello) -> ClientHello:
    """MITM tamper function replacing offered cipher suites with WEAK_CIPHER."""
    return ClientHello(
        version=msg.version,
        client_nonce=msg.client_nonce,
        offered_suites=(WEAK_SUITE,),
    )


def run_demo(psk: bytes = b"gc-01-shared-secret-key") -> Dict[str, HandshakeOutcome]:
    """Execute standard comparison scenarios for Naive vs. TranscriptBound handshakes."""
    bound = TranscriptBoundHandshake()
    return {
        "naive_honest": NaiveHandshake.run(psk=psk, client_offered=(STRONG_SUITE,)),
        "naive_mitm_downgrade": NaiveHandshake.run(
            psk=psk,
            client_offered=(STRONG_SUITE,),
            mitm_client_hello=downgrade_suite_mitm,
        ),
        "bound_honest": bound.run(psk=psk, client_offered=(STRONG_SUITE,)),
        "bound_mitm_downgrade": bound.run(
            psk=psk,
            client_offered=(STRONG_SUITE,),
            mitm_client_hello=downgrade_suite_mitm,
        ),
        "bound_reordering_attack": bound.run(
            psk=psk,
            client_offered=(STRONG_SUITE,),
            reorder_server_transcript=True,
        ),
        "bound_truncation_attack": bound.run(
            psk=psk,
            client_offered=(STRONG_SUITE,),
            truncate_server_client_hello=True,
        ),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare NaiveHandshake vs. TranscriptBoundHandshake against MITM downgrade."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    args = parser.parse_args(argv)

    outcomes = run_demo()
    if args.json:
        payload = {name: asdict(outcome) for name, outcome in outcomes.items()}
        print(json.dumps(payload, indent=2))
    else:
        print("GC-01 Protocol Transcript Binding & Downgrade Resistance PoC")
        print("-" * 64)
        for name, outcome in outcomes.items():
            status = "ACCEPTED" if outcome.accepted else "REJECTED"
            print(
                f"[{name}] {status} | suite={outcome.negotiated_suite} | "
                f"downgraded={outcome.downgraded} | reason={outcome.reason}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
