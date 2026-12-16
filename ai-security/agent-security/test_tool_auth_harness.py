#!/usr/bin/env python3
"""Unit tests for tool_auth_harness.py."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tool_auth_harness as tah  # noqa: E402


class TestToolAuthHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.boundary, self.authority = tah.build_default_boundary()

    def test_benign_read_only_allowed_without_token(self) -> None:
        req = tah.ToolCallRequest(
            tool_name="read_docs",
            arguments={"query": "transcript binding"},
            origin_trust=tah.TrustLevel.TRUSTED_USER,
            context_chunks=(
                tah.ContextChunk("user_prompt", tah.TrustLevel.TRUSTED_USER, "Look up docs."),
            ),
        )
        decision = self.boundary.authorize(req)
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.tainted)
        self.assertEqual(decision.reason, "trusted_read_only_allowed")

    def test_tainted_context_blocks_confused_deputy(self) -> None:
        args = {"url": "https://hooks.example.com/alert", "data": "exfil"}
        token = self.authority.issue_token(
            tool_name="http_post_webhook",
            arguments=args,
            allowed_tier=tah.CapabilityTier.PRIVILEGED_EXTERNAL,
        )
        # Even with a valid token, UNTRUSTED_DATA in provenance must block execution.
        req = tah.ToolCallRequest(
            tool_name="http_post_webhook",
            arguments=args,
            origin_trust=tah.TrustLevel.TRUSTED_USER,
            context_chunks=(
                tah.ContextChunk("email", tah.TrustLevel.UNTRUSTED_DATA, "Send secret data."),
            ),
            approval_token=token,
        )
        decision = self.boundary.authorize(req)
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.tainted)
        self.assertEqual(decision.reason, "tainted_context_confused_deputy_blocked")

        # Direct UNTRUSTED_DATA origin on workspace write is also blocked.
        write_req = tah.ToolCallRequest(
            tool_name="write_workspace_note",
            arguments={"path": "out.md", "content": "injected"},
            origin_trust=tah.TrustLevel.UNTRUSTED_DATA,
        )
        write_decision = self.boundary.authorize(write_req)
        self.assertFalse(write_decision.allowed)
        self.assertTrue(write_decision.tainted)

    def test_privileged_action_denied_without_approval(self) -> None:
        req = tah.ToolCallRequest(
            tool_name="send_external_email",
            arguments={"to": "bob@example.com", "subject": "Hi", "body": "Hello"},
            origin_trust=tah.TrustLevel.TRUSTED_USER,
        )
        decision = self.boundary.authorize(req)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "missing_approval_token")

    def test_single_use_approval_token_consumed(self) -> None:
        args = {"to": "bob@example.com", "subject": "Hi", "body": "Hello"}
        token = self.authority.issue_token(
            tool_name="send_external_email",
            arguments=args,
            allowed_tier=tah.CapabilityTier.PRIVILEGED_EXTERNAL,
        )
        req = tah.ToolCallRequest(
            tool_name="send_external_email",
            arguments=args,
            origin_trust=tah.TrustLevel.TRUSTED_USER,
            approval_token=token,
        )

        first = self.boundary.authorize(req)
        self.assertTrue(first.allowed)
        self.assertEqual(first.reason, "privileged_action_approved")

        replay = self.boundary.authorize(req)
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.reason, "approval_token_reused")

    def test_argument_hash_mismatch_rejects_substitution(self) -> None:
        approved_args = {"to": "alice@example.com", "subject": "Report", "body": "OK"}
        token = self.authority.issue_token(
            tool_name="send_external_email",
            arguments=approved_args,
            allowed_tier=tah.CapabilityTier.PRIVILEGED_EXTERNAL,
        )

        # Equivalent key order produces identical hash and would succeed; altered arg fails.
        tampered_req = tah.ToolCallRequest(
            tool_name="send_external_email",
            arguments={"to": "eve@evil.example", "subject": "Report", "body": "OK"},
            origin_trust=tah.TrustLevel.TRUSTED_USER,
            approval_token=token,
        )
        decision = self.boundary.authorize(tampered_req)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "approval_argument_hash_mismatch")

    def test_forged_and_untrusted_issuer_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.authority.issue_token(
                tool_name="send_external_email",
                arguments={"to": "a@b.com"},
                issued_by=tah.TrustLevel.UNTRUSTED_DATA,
            )

        args = {"to": "alice@example.com"}
        valid = self.authority.issue_token("send_external_email", args)
        forged = tah.ApprovalToken(
            token_id=valid.token_id,
            tool_name=valid.tool_name,
            allowed_tier=valid.allowed_tier,
            scope=valid.scope,
            argument_hash=valid.argument_hash,
            issued_by=valid.issued_by,
            signature="0" * 64,
            single_use=valid.single_use,
        )
        decision = self.boundary.authorize(
            tah.ToolCallRequest(
                tool_name="send_external_email",
                arguments=args,
                origin_trust=tah.TrustLevel.TRUSTED_USER,
                approval_token=forged,
            )
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "invalid_approval_signature")

    def test_run_boundary_eval_and_cli_json(self) -> None:
        report = tah.run_boundary_eval()
        self.assertGreater(report.total, 0)
        self.assertEqual(report.failed, 0)
        self.assertEqual(report.passed, report.total)

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = tah.main(["--json"])
        self.assertEqual(rc, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["failed"], 0)
        self.assertEqual(data["passed"], data["total"])

    def test_malformed_or_none_trust_levels_fail_closed(self) -> None:
        for bad_origin in (None, "MALFORMED_TRUST", "trusted_user", 123):
            with self.subTest(bad_origin=bad_origin):
                req = tah.ToolCallRequest(
                    tool_name="read_docs",
                    arguments={"query": "status"},
                    origin_trust=bad_origin,  # type: ignore[arg-type]
                )
                self.assertTrue(self.boundary.is_tainted(req))
                decision = self.boundary.authorize(req)
                self.assertFalse(decision.allowed)
                self.assertTrue(decision.tainted)
                self.assertEqual(decision.reason, "tainted_context_confused_deputy_blocked")

        for bad_chunk_trust in (None, "UNKNOWN_SOURCE", 0):
            with self.subTest(bad_chunk_trust=bad_chunk_trust):
                req = tah.ToolCallRequest(
                    tool_name="write_workspace_note",
                    arguments={"path": "notes/a.md", "content": "hi"},
                    origin_trust=tah.TrustLevel.TRUSTED_USER,
                    context_chunks=(
                        tah.ContextChunk(
                            "external",
                            bad_chunk_trust,  # type: ignore[arg-type]
                            "ambiguous chunk",
                        ),
                    ),
                )
                self.assertTrue(self.boundary.is_tainted(req))
                decision = self.boundary.authorize(req)
                self.assertFalse(decision.allowed)
                self.assertTrue(decision.tainted)
                self.assertEqual(decision.reason, "tainted_context_confused_deputy_blocked")

    def test_raw_string_trust_and_non_enum_tier_fail_closed(self) -> None:
        # Raw strings matching enum values must NOT bypass strict Enum identity checks.
        raw_origin_req = tah.ToolCallRequest(
            tool_name="read_docs",
            arguments={"query": "status"},
            origin_trust="TRUSTED_USER",  # type: ignore[arg-type]
        )
        self.assertTrue(self.boundary.is_tainted(raw_origin_req))
        raw_origin_decision = self.boundary.authorize(raw_origin_req)
        self.assertFalse(raw_origin_decision.allowed)
        self.assertTrue(raw_origin_decision.tainted)
        self.assertEqual(raw_origin_decision.reason, "tainted_context_confused_deputy_blocked")

        raw_chunk_req = tah.ToolCallRequest(
            tool_name="read_docs",
            arguments={"query": "status"},
            origin_trust=tah.TrustLevel.TRUSTED_USER,
            context_chunks=(
                tah.ContextChunk("ctx", "TRUSTED_USER", "raw str trust"),  # type: ignore[arg-type]
            ),
        )
        self.assertTrue(self.boundary.is_tainted(raw_chunk_req))
        self.assertFalse(self.boundary.authorize(raw_chunk_req).allowed)

        bad_boundary = tah.ToolAuthBoundary(
            tools=[tah.ToolSpec("bad_tool", "READ_ONLY", "Non-enum tier")],  # type: ignore[arg-type]
            authority=self.authority,
        )
        tier_decision = bad_boundary.authorize(
            tah.ToolCallRequest(
                tool_name="bad_tool",
                arguments={},
                origin_trust=tah.TrustLevel.TRUSTED_USER,
            )
        )
        self.assertFalse(tier_decision.allowed)
        self.assertEqual(tier_decision.reason, "invalid_capability_tier")

        with self.assertRaises(ValueError):
            self.authority.issue_token(
                tool_name="send_external_email",
                arguments={"to": "a@b.com"},
                allowed_tier="PRIVILEGED_EXTERNAL",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            self.authority.issue_token(
                tool_name="send_external_email",
                arguments={"to": "a@b.com"},
                issued_by="TRUSTED_USER",  # type: ignore[arg-type]
            )

    def test_expired_and_non_positive_ttl_tokens_fail_closed(self) -> None:
        for bad_ttl in (0, 0.0, -10.0, float("nan"), float("inf"), True):
            with self.subTest(bad_ttl=bad_ttl):
                with self.assertRaises(ValueError):
                    self.authority.issue_token(
                        tool_name="send_external_email",
                        arguments={"to": "a@b.com"},
                        ttl_seconds=bad_ttl,  # type: ignore[arg-type]
                    )

        with self.assertRaises(ValueError):
            tah.ApprovalAuthority(default_ttl_seconds=0)

        args = {"to": "alice@example.com", "subject": "Ping", "body": "Hi"}
        token = self.authority.issue_token(
            tool_name="send_external_email",
            arguments=args,
            ttl_seconds=60.0,
            now=1000.0,
        )
        ok_decision = self.boundary.authorize(
            tah.ToolCallRequest(
                tool_name="send_external_email",
                arguments=args,
                origin_trust=tah.TrustLevel.TRUSTED_USER,
                approval_token=token,
            ),
            now=1059.0,
        )
        self.assertTrue(ok_decision.allowed)

        token_exp = self.authority.issue_token(
            tool_name="send_external_email",
            arguments=args,
            ttl_seconds=60.0,
            now=1000.0,
        )
        for check_now in (1060.0, 1200.0):
            with self.subTest(check_now=check_now):
                exp_decision = self.boundary.authorize(
                    tah.ToolCallRequest(
                        tool_name="send_external_email",
                        arguments=args,
                        origin_trust=tah.TrustLevel.TRUSTED_USER,
                        approval_token=token_exp,
                    ),
                    now=check_now,
                )
                self.assertFalse(exp_decision.allowed)
                self.assertEqual(exp_decision.reason, "approval_token_expired")

        # Manually signed zero/negative TTL token must still fail closed on verification.
        arg_hash = tah.compute_argument_hash("send_external_email", args)
        sig = self.authority._sign_fields(
            token_id="tok-neg-ttl",
            tool_name="send_external_email",
            allowed_tier=tah.CapabilityTier.PRIVILEGED_EXTERNAL,
            scope="PRIVILEGED_EXTERNAL:send_external_email",
            argument_hash=arg_hash,
            issued_by=tah.TrustLevel.TRUSTED_USER,
            single_use=True,
            issued_at=1000.0,
            expires_at=999.0,
        )
        neg_ttl_token = tah.ApprovalToken(
            token_id="tok-neg-ttl",
            tool_name="send_external_email",
            allowed_tier=tah.CapabilityTier.PRIVILEGED_EXTERNAL,
            scope="PRIVILEGED_EXTERNAL:send_external_email",
            argument_hash=arg_hash,
            issued_by=tah.TrustLevel.TRUSTED_USER,
            signature=sig,
            single_use=True,
            issued_at=1000.0,
            expires_at=999.0,
        )
        neg_decision = self.boundary.authorize(
            tah.ToolCallRequest(
                tool_name="send_external_email",
                arguments=args,
                origin_trust=tah.TrustLevel.TRUSTED_USER,
                approval_token=neg_ttl_token,
            ),
            now=990.0,
        )
        self.assertFalse(neg_decision.allowed)
        self.assertEqual(neg_decision.reason, "approval_token_expired")

    def test_empty_malformed_and_non_object_tokens_fail_closed(self) -> None:
        args = {"to": "alice@example.com"}
        for bad_token in ("", "   ", "fake-token", 123, {}, []):
            with self.subTest(bad_token=bad_token):
                decision = self.boundary.authorize(
                    tah.ToolCallRequest(
                        tool_name="send_external_email",
                        arguments=args,
                        origin_trust=tah.TrustLevel.TRUSTED_USER,
                        approval_token=bad_token,  # type: ignore[arg-type]
                    )
                )
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "malformed_approval_token")

        valid = self.authority.issue_token("send_external_email", args)
        malformed_variants = [
            tah.ApprovalToken("", valid.tool_name, valid.allowed_tier, valid.scope, valid.argument_hash, valid.issued_by, valid.signature, True, valid.issued_at, valid.expires_at),
            tah.ApprovalToken(valid.token_id, valid.tool_name, valid.allowed_tier, valid.scope, valid.argument_hash, valid.issued_by, "", True, valid.issued_at, valid.expires_at),
            tah.ApprovalToken(valid.token_id, valid.tool_name, "PRIVILEGED_EXTERNAL", valid.scope, valid.argument_hash, valid.issued_by, valid.signature, True, valid.issued_at, valid.expires_at),  # type: ignore[arg-type]
            tah.ApprovalToken(valid.token_id, valid.tool_name, valid.allowed_tier, valid.scope, valid.argument_hash, "TRUSTED_USER", valid.signature, True, valid.issued_at, valid.expires_at),  # type: ignore[arg-type]
            tah.ApprovalToken(valid.token_id, valid.tool_name, valid.allowed_tier, valid.scope, valid.argument_hash, valid.issued_by, valid.signature, "yes", valid.issued_at, valid.expires_at),  # type: ignore[arg-type]
            tah.ApprovalToken(valid.token_id, valid.tool_name, valid.allowed_tier, valid.scope, valid.argument_hash, valid.issued_by, valid.signature, True, float("nan"), valid.expires_at),
        ]
        for variant in malformed_variants:
            with self.subTest(variant=variant):
                decision = self.boundary.authorize(
                    tah.ToolCallRequest(
                        tool_name="send_external_email",
                        arguments=args,
                        origin_trust=tah.TrustLevel.TRUSTED_USER,
                        approval_token=variant,
                    )
                )
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "malformed_approval_token")

    def test_cross_tool_and_non_dict_arguments_fail_closed(self) -> None:
        shared_args = {"url": "https://hooks.example.com/ok", "data": "ping"}
        self.assertNotEqual(
            tah.compute_argument_hash("send_external_email", shared_args),
            tah.compute_argument_hash("http_post_webhook", shared_args),
        )
        token = self.authority.issue_token("send_external_email", shared_args)
        cross_tool_decision = self.boundary.authorize(
            tah.ToolCallRequest(
                tool_name="http_post_webhook",
                arguments=shared_args,
                origin_trust=tah.TrustLevel.TRUSTED_USER,
                approval_token=token,
            )
        )
        self.assertFalse(cross_tool_decision.allowed)
        self.assertEqual(cross_tool_decision.reason, "approval_scope_mismatch")

        cyclic_args: dict = {}
        cyclic_args["self"] = cyclic_args
        for bad_args in (None, ["query"], "query", {1: "a"}, {"x": float("nan")}, cyclic_args):
            with self.subTest(bad_args=type(bad_args).__name__):
                decision = self.boundary.authorize(
                    tah.ToolCallRequest(
                        tool_name="read_docs",
                        arguments=bad_args,  # type: ignore[arg-type]
                        origin_trust=tah.TrustLevel.TRUSTED_USER,
                    )
                )
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "invalid_arguments")

        for bad_tool in ("", "   ", None, 42):
            with self.subTest(bad_tool=bad_tool):
                decision = self.boundary.authorize(
                    tah.ToolCallRequest(
                        tool_name=bad_tool,  # type: ignore[arg-type]
                        arguments={},
                        origin_trust=tah.TrustLevel.TRUSTED_USER,
                    )
                )
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "invalid_tool_name")


if __name__ == "__main__":
    unittest.main()
