"""Unit tests for mcp_input_validator.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import mcp_input_validator as miv


class TestMCPInputValidator(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name).resolve()
        self.workspace = self.root / "workspace"
        self.outside = self.root / "outside"
        self.workspace.mkdir()
        self.outside.mkdir()

        (self.workspace / "notes.md").write_text("# Safe note\n", encoding="utf-8")
        (self.workspace / "subdir").mkdir()
        (self.workspace / "subdir" / "data.txt").write_text("hello\n", encoding="utf-8")
        (self.outside / "secret.txt").write_text("TOP_SECRET\n", encoding="utf-8")

        self.validator = miv.build_default_validator(self.workspace)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_benign_calls_allowed(self) -> None:
        res_read = self.validator.validate_call(
            "read_file", {"path": "notes.md", "start_line": 1, "end_line": 50}
        )
        self.assertTrue(res_read.allowed, msg=f"Unexpected denial: {res_read.violations}")
        assert res_read.sanitized_args is not None
        self.assertEqual(
            Path(res_read.sanitized_args["path"]),
            (self.workspace / "notes.md").resolve(),
        )

        res_search = self.validator.validate_call(
            "search_text",
            {"path": "subdir", "query": "hello", "extensions": [".txt", ".md"]},
        )
        self.assertTrue(res_search.allowed, msg=f"Unexpected denial: {res_search.violations}")

    def test_default_deny_unapproved_tool(self) -> None:
        res = self.validator.validate_call("shell_exec", {"cmd": "ls"})
        self.assertFalse(res.allowed)
        self.assertTrue(any("allowlist" in v for v in res.violations))

    def test_schema_type_and_unknown_argument_checks(self) -> None:
        # Missing required field
        res_missing = self.validator.validate_call("read_file", {"start_line": 1})
        self.assertFalse(res_missing.allowed)
        self.assertTrue(any("Missing required argument: path" in v for v in res_missing.violations))

        # Unexpected additional property
        res_extra = self.validator.validate_call(
            "read_file", {"path": "notes.md", "exec_hook": "true"}
        )
        self.assertFalse(res_extra.allowed)
        self.assertTrue(any("Unexpected argument" in v for v in res_extra.violations))

        # Python bool-as-int type confusion must be rejected
        res_bool = self.validator.validate_call(
            "read_file", {"path": "notes.md", "start_line": True}
        )
        self.assertFalse(res_bool.allowed)
        self.assertTrue(any("expected int, got bool" in v for v in res_bool.violations))

        # Out-of-bounds integer
        res_range = self.validator.validate_call(
            "list_dir", {"path": "subdir", "max_entries": 9999}
        )
        self.assertFalse(res_range.allowed)

        # Invalid extension pattern in list_str
        res_ext = self.validator.validate_call(
            "search_text", {"path": "subdir", "query": "hi", "extensions": ["txt"]}
        )
        self.assertFalse(res_ext.allowed)

    def test_path_traversal_and_absolute_escape_denied(self) -> None:
        for bad_path in (
            "../outside/secret.txt",
            "subdir/../../outside/secret.txt",
            str(self.outside / "secret.txt"),
            "/etc/passwd",
            "notes.md\x00.txt",
        ):
            with self.subTest(bad_path=bad_path):
                res = self.validator.validate_call("read_file", {"path": bad_path})
                self.assertFalse(res.allowed)

    def test_symlink_escape_denied(self) -> None:
        escape_link = self.workspace / "sneaky_link.txt"
        os.symlink(self.outside / "secret.txt", escape_link)

        res = self.validator.validate_call("read_file", {"path": "sneaky_link.txt"})
        self.assertFalse(res.allowed)
        self.assertTrue(any("escapes workspace root" in v for v in res.violations))

        # Broken symlink pointing outside workspace is also rejected
        dangling_escape = self.workspace / "dangling_link.txt"
        os.symlink(self.outside / "future_file.txt", dangling_escape)
        res_dangling = self.validator.validate_call("read_file", {"path": "dangling_link.txt"})
        self.assertFalse(res_dangling.allowed)

    def test_shell_metacharacters_denied(self) -> None:
        adversarial_queries = [
            "foo; rm -rf /",
            "$(whoami)",
            "`id`",
            "hello | cat /etc/passwd",
            "line1\nline2",
            "a && b",
        ]
        for query in adversarial_queries:
            with self.subTest(query=query):
                res = self.validator.validate_call(
                    "search_text", {"path": "subdir", "query": query}
                )
                self.assertFalse(res.allowed)
                self.assertTrue(any("shell metacharacters" in v for v in res.violations))

    def test_payload_size_cap_enforced(self) -> None:
        tight_validator = miv.MCPInputValidator(
            workspace_root=self.workspace,
            policies=[
                miv.ToolPolicy(
                    name="echo",
                    arguments={"text": miv.ArgSchema(arg_type="str", required=True, max_length=1000)},
                    max_payload_bytes=128,
                )
            ],
            max_payload_bytes=128,
        )
        res_small = tight_validator.validate_call("echo", {"text": "hello"})
        self.assertTrue(res_small.allowed)

        res_large = tight_validator.validate_call("echo", {"text": "A" * 200})
        self.assertFalse(res_large.allowed)
        self.assertTrue(any("exceeds cap" in v for v in res_large.violations))

    def test_cli_allow_and_deny(self) -> None:
        buf_ok = io.StringIO()
        with contextlib.redirect_stdout(buf_ok):
            rc_ok = miv.main([
                "--workspace",
                str(self.workspace),
                "--payload",
                json.dumps({"tool": "read_file", "arguments": {"path": "notes.md"}}),
            ])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(json.loads(buf_ok.getvalue())["allowed"])

        buf_deny = io.StringIO()
        with contextlib.redirect_stdout(buf_deny):
            rc_deny = miv.main([
                "--workspace",
                str(self.workspace),
                "--payload",
                json.dumps({"tool": "read_file", "arguments": {"path": "../outside/secret.txt"}}),
            ])
        self.assertEqual(rc_deny, 1)
        self.assertFalse(json.loads(buf_deny.getvalue())["allowed"])

    def test_non_finite_floats_rejected(self) -> None:
        score_schema = miv.ArgSchema(
            arg_type="float", required=True, min_value=0.0, max_value=1.0
        )
        float_validator = miv.MCPInputValidator(
            workspace_root=self.workspace,
            policies=[
                miv.ToolPolicy(
                    name="score_item",
                    arguments={"score": score_schema},
                )
            ],
        )

        ok_res = float_validator.validate_call("score_item", {"score": 0.5})
        self.assertTrue(ok_res.allowed)

        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad_float=bad_float):
                res = float_validator.validate_call("score_item", {"score": bad_float})
                self.assertFalse(res.allowed)
                self.assertTrue(any("JSON-serializable" in v for v in res.violations))

                clean_val, errs = float_validator._validate_arg("score", bad_float, score_schema)
                self.assertIsNone(clean_val)
                self.assertTrue(any("must be finite" in e for e in errs))

    def test_non_string_or_control_char_tool_names_rejected(self) -> None:
        for bad_tool in (None, 123, ["read_file"], "", "   ", "read_file\x00", "read_file\n", "read_file\x1b", "read_file\x7f"):
            with self.subTest(bad_tool=bad_tool):
                res = self.validator.validate_call(bad_tool, {"path": "notes.md"})  # type: ignore[arg-type]
                self.assertFalse(res.allowed)
                self.assertIsNone(res.sanitized_args)

    def test_non_dict_arguments_and_non_str_dict_keys_rejected(self) -> None:
        for bad_args in (None, ["notes.md"], "notes.md", 42):
            with self.subTest(bad_args=bad_args):
                res = self.validator.validate_call("read_file", bad_args)
                self.assertFalse(res.allowed)
                self.assertTrue(any("JSON object/dict" in v for v in res.violations))

        for bad_key_args in (
            {1: "notes.md"},
            {"path": "notes.md", 2: "extra"},
            {True: "notes.md"},
            {"path": {1: "nested"}},
            {"path\x00": "notes.md"},
        ):
            with self.subTest(bad_key_args=bad_key_args):
                res = self.validator.validate_call("read_file", bad_key_args)
                self.assertFalse(res.allowed)
                self.assertTrue(
                    any("dictionary key" in v for v in res.violations),
                    msg=f"Unexpected violations: {res.violations}",
                )

    def test_control_characters_and_multiline_text_policy(self) -> None:
        for bad_path in ("notes\t.md", "notes\x1b.md", "notes\x07.md", "notes\x7f.md"):
            with self.subTest(bad_path=bad_path):
                res = self.validator.validate_call("read_file", {"path": bad_path})
                self.assertFalse(res.allowed)
                self.assertTrue(any("control characters" in v for v in res.violations))

        for bad_query in ("hi\tthere", "hi\x08there", "hi\x1b[31m", "hi\x7f"):
            with self.subTest(bad_query=bad_query):
                res = self.validator.validate_call("search_text", {"path": "subdir", "query": bad_query})
                self.assertFalse(res.allowed)
                self.assertTrue(any("control characters" in v for v in res.violations))

        multiline_validator = miv.MCPInputValidator(
            workspace_root=self.workspace,
            policies=[
                miv.ToolPolicy(
                    name="write_note",
                    arguments={
                        "body": miv.ArgSchema(
                            arg_type="str",
                            required=True,
                            forbid_shell_meta=False,
                            forbid_control_chars=False,
                        )
                    },
                )
            ],
        )
        ok_res = multiline_validator.validate_call("write_note", {"body": "line1\n\tline2\r\n"})
        self.assertTrue(ok_res.allowed, msg=f"Unexpected denial: {ok_res.violations}")

        for unsafe_text in ("line1\x00line2", "line1\x1b[2J", "line1\x07", "line1\x7f"):
            with self.subTest(unsafe_text=unsafe_text):
                bad_res = multiline_validator.validate_call("write_note", {"body": unsafe_text})
                self.assertFalse(bad_res.allowed)

    def test_deeply_nested_and_cyclic_payloads_rejected(self) -> None:
        nested: dict = {"leaf": "x"}
        for _ in range(25):
            nested = {"child": nested}

        res_deep = self.validator.validate_call("read_file", {"path": nested})
        self.assertFalse(res_deep.allowed)
        self.assertTrue(any("nesting depth" in v for v in res_deep.violations))

        cyclic: dict = {}
        cyclic["self"] = cyclic
        res_cyclic = self.validator.validate_call("read_file", {"path": cyclic})
        self.assertFalse(res_cyclic.allowed)
        self.assertTrue(any("nesting depth" in v for v in res_cyclic.violations))

        buf_nan = io.StringIO()
        with contextlib.redirect_stdout(buf_nan):
            rc_nan = miv.main([
                "--workspace",
                str(self.workspace),
                "--payload",
                '{"tool": "read_file", "arguments": {"path": "notes.md", "start_line": NaN}}',
            ])
        self.assertEqual(rc_nan, 1)
        self.assertFalse(json.loads(buf_nan.getvalue())["allowed"])


if __name__ == "__main__":
    unittest.main()
