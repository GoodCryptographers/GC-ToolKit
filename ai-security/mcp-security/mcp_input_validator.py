#!/usr/bin/env python3
"""Least-privilege MCP tool-call policy & input validator (Python stdlib only).

Security controls enforced:
- Default-deny tool allowlist
- Strict per-argument schema and type validation (rejects unknown keys and bool-as-int)
- Workspace-rooted canonical path confinement (blocks '..', absolute escapes, and symlinks)
- Shell-metacharacter rejection
- Payload size caps (total serialized bytes, argument count, string/list length bounds)
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFAULT_MAX_PAYLOAD_BYTES = 16 * 1024  # 16 KiB
DEFAULT_MAX_STRING_LENGTH = 2048
DEFAULT_MAX_LIST_ITEMS = 64
DEFAULT_MAX_NESTING_DEPTH = 16
DEFAULT_MAX_CONTAINER_ITEMS = 1024

SHELL_META_RE = re.compile(r"[;&|`$><\r\n\x00]|\$\(|\$\{")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
UNSAFE_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is not allowed")


@dataclass(frozen=True)
class ArgSchema:
    """Validation rules for a single MCP tool argument."""

    arg_type: str  # "str", "int", "float", "bool", "path", "list_str"
    required: bool = False
    max_length: int = DEFAULT_MAX_STRING_LENGTH
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    allowed_values: Optional[Tuple[Any, ...]] = None
    pattern: Optional[str] = None
    forbid_shell_meta: bool = True
    forbid_control_chars: bool = True
    max_items: int = DEFAULT_MAX_LIST_ITEMS


@dataclass(frozen=True)
class ToolPolicy:
    """Least-privilege policy for a single allowed MCP tool."""

    name: str
    arguments: Dict[str, ArgSchema] = field(default_factory=dict)
    allow_additional_properties: bool = False
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    description: str = ""


@dataclass(frozen=True)
class ValidationResult:
    """Structured allow/deny decision for an MCP tool call."""

    allowed: bool
    tool: str
    violations: List[str]
    sanitized_args: Optional[Dict[str, Any]] = None


class MCPInputValidator:
    """Validates MCP tool-call payloads against a least-privilege policy."""

    def __init__(
        self,
        workspace_root: Path,
        policies: Sequence[ToolPolicy],
        *,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        max_nesting_depth: int = DEFAULT_MAX_NESTING_DEPTH,
        max_container_items: int = DEFAULT_MAX_CONTAINER_ITEMS,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.policies: Dict[str, ToolPolicy] = {p.name: p for p in policies}
        self.max_payload_bytes = max_payload_bytes
        self.max_nesting_depth = max_nesting_depth
        self.max_container_items = max_container_items

    def _inspect_payload_structure(self, arguments: Dict[str, Any]) -> List[str]:
        """Verify bounded nesting depth, bounded container size, and str-only dict keys."""
        if self.max_nesting_depth < 1:
            return ["Payload nesting depth limit must be at least 1"]

        stack: List[Tuple[Any, int, str]] = [(arguments, 1, "arguments")]
        item_count = 0

        while stack:
            current, depth, path = stack.pop()
            if depth > self.max_nesting_depth:
                return [f"{path}: nesting depth {depth} exceeds maximum {self.max_nesting_depth}"]

            if isinstance(current, dict):
                item_count += len(current)
                if item_count > self.max_container_items:
                    return [
                        f"Payload container item count {item_count} exceeds maximum {self.max_container_items}"
                    ]
                for key, val in current.items():
                    if not isinstance(key, str):
                        return [f"{path}: dictionary key must be str, got {type(key).__name__}"]
                    if CONTROL_CHAR_RE.search(key):
                        return [f"{path}: dictionary key {key!r} contains forbidden control characters"]
                    if isinstance(val, (dict, list, tuple)):
                        stack.append((val, depth + 1, f"{path}.{key}"))
            elif isinstance(current, (list, tuple)):
                item_count += len(current)
                if item_count > self.max_container_items:
                    return [
                        f"Payload container item count {item_count} exceeds maximum {self.max_container_items}"
                    ]
                for idx, item in enumerate(current):
                    if isinstance(item, (dict, list, tuple)):
                        stack.append((item, depth + 1, f"{path}[{idx}]"))

        return []

    def _validate_path(self, raw_value: str, arg_name: str, schema: ArgSchema) -> Tuple[Optional[str], List[str]]:
        violations: List[str] = []
        if not raw_value:
            return None, [f"{arg_name}: path must not be empty"]
        if len(raw_value) > schema.max_length:
            violations.append(f"{arg_name}: path exceeds max_length {schema.max_length}")
        if "\x00" in raw_value:
            return None, [f"{arg_name}: path contains null byte"]
        if schema.forbid_shell_meta and SHELL_META_RE.search(raw_value):
            violations.append(f"{arg_name}: path contains forbidden shell metacharacters")
        if CONTROL_CHAR_RE.search(raw_value):
            violations.append(f"{arg_name}: path contains forbidden control characters")

        # Explicitly reject '..' segments before and after canonicalization
        parts = re.split(r"[/\\]", raw_value)
        if ".." in parts:
            violations.append(f"{arg_name}: path contains parent traversal segment '..'")

        raw_path = Path(raw_value)
        candidate = raw_path if raw_path.is_absolute() else (self.workspace_root / raw_path)

        # os.path.realpath resolves symlink chains even when the final target does not exist
        resolved = Path(os.path.realpath(str(candidate)))
        try:
            resolved.relative_to(self.workspace_root)
        except ValueError:
            violations.append(
                f"{arg_name}: resolved path escapes workspace root {self.workspace_root}"
            )

        if not violations:
            return str(resolved), []
        return None, violations

    def _validate_string(self, value: Any, arg_name: str, schema: ArgSchema) -> Tuple[Optional[str], List[str]]:
        if not isinstance(value, str):
            return None, [f"{arg_name}: expected str, got {type(value).__name__}"]
        violations: List[str] = []
        if len(value) > schema.max_length:
            violations.append(f"{arg_name}: length {len(value)} exceeds max_length {schema.max_length}")
        if "\x00" in value:
            violations.append(f"{arg_name}: contains null byte")
        if schema.forbid_shell_meta and SHELL_META_RE.search(value):
            violations.append(f"{arg_name}: contains forbidden shell metacharacters")
        if UNSAFE_CONTROL_CHAR_RE.search(value):
            violations.append(f"{arg_name}: contains forbidden control characters")
        elif schema.forbid_control_chars and CONTROL_CHAR_RE.search(value):
            violations.append(f"{arg_name}: contains forbidden control characters")
        if schema.pattern is not None and not re.fullmatch(schema.pattern, value):
            violations.append(f"{arg_name}: does not match required pattern {schema.pattern!r}")
        if schema.allowed_values is not None and value not in schema.allowed_values:
            violations.append(f"{arg_name}: value {value!r} not in allowed enum")
        return (None if violations else value), violations

    def _validate_arg(self, arg_name: str, value: Any, schema: ArgSchema) -> Tuple[Any, List[str]]:
        arg_type = schema.arg_type
        if arg_type == "str":
            return self._validate_string(value, arg_name, schema)

        if arg_type == "path":
            if not isinstance(value, str):
                return None, [f"{arg_name}: expected path str, got {type(value).__name__}"]
            return self._validate_path(value, arg_name, schema)

        if arg_type == "bool":
            if not isinstance(value, bool):
                return None, [f"{arg_name}: expected bool, got {type(value).__name__}"]
            return value, []

        if arg_type == "int":
            # Reject bool because isinstance(True, int) is True in Python
            if isinstance(value, bool) or not isinstance(value, int):
                return None, [f"{arg_name}: expected int, got {type(value).__name__}"]
            violations: List[str] = []
            if schema.min_value is not None and value < schema.min_value:
                violations.append(f"{arg_name}: value {value} below minimum {schema.min_value}")
            if schema.max_value is not None and value > schema.max_value:
                violations.append(f"{arg_name}: value {value} above maximum {schema.max_value}")
            if schema.allowed_values is not None and value not in schema.allowed_values:
                violations.append(f"{arg_name}: value {value!r} not in allowed enum")
            return (None if violations else value), violations

        if arg_type == "float":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return None, [f"{arg_name}: expected float, got {type(value).__name__}"]
            fval = float(value)
            if not math.isfinite(fval):
                return None, [f"{arg_name}: float value must be finite, got {fval!r}"]
            violations = []
            if schema.min_value is not None and fval < schema.min_value:
                violations.append(f"{arg_name}: value {fval} below minimum {schema.min_value}")
            if schema.max_value is not None and fval > schema.max_value:
                violations.append(f"{arg_name}: value {fval} above maximum {schema.max_value}")
            return (None if violations else fval), violations

        if arg_type == "list_str":
            if not isinstance(value, list):
                return None, [f"{arg_name}: expected list of str, got {type(value).__name__}"]
            violations = []
            if len(value) > schema.max_items:
                violations.append(f"{arg_name}: list length {len(value)} exceeds max_items {schema.max_items}")
            sanitized_items: List[str] = []
            for idx, item in enumerate(value[: schema.max_items]):
                item_val, item_errs = self._validate_string(item, f"{arg_name}[{idx}]", schema)
                if item_errs:
                    violations.extend(item_errs)
                elif item_val is not None:
                    sanitized_items.append(item_val)
            return (None if violations else sanitized_items), violations

        return None, [f"{arg_name}: unsupported schema type {arg_type!r}"]

    def validate_call(self, tool_name: str, arguments: Any) -> ValidationResult:
        """Validate a single MCP tool invocation against registered policies."""
        if not isinstance(tool_name, str) or not tool_name or not tool_name.strip():
            safe_tool = tool_name if isinstance(tool_name, str) else f"<{type(tool_name).__name__}>"
            return ValidationResult(
                allowed=False,
                tool=safe_tool,
                violations=["Tool name must be a non-empty string"],
            )
        if CONTROL_CHAR_RE.search(tool_name):
            return ValidationResult(
                allowed=False,
                tool=tool_name,
                violations=["Tool name contains forbidden control characters"],
            )

        policy = self.policies.get(tool_name)
        if policy is None:
            return ValidationResult(
                allowed=False,
                tool=tool_name,
                violations=[f"Tool {tool_name!r} is denied by default-deny allowlist"],
            )

        if not isinstance(arguments, dict):
            return ValidationResult(
                allowed=False,
                tool=tool_name,
                violations=[f"Tool arguments must be a JSON object/dict, got {type(arguments).__name__}"],
            )

        structure_violations = self._inspect_payload_structure(arguments)
        if structure_violations:
            return ValidationResult(
                allowed=False,
                tool=tool_name,
                violations=structure_violations,
            )

        # Payload size cap check (enforce both global and per-tool limit)
        effective_cap = min(self.max_payload_bytes, policy.max_payload_bytes)
        try:
            payload_bytes = len(
                json.dumps({"tool": tool_name, "arguments": arguments}, allow_nan=False).encode("utf-8")
            )
        except (TypeError, ValueError, RecursionError) as exc:
            return ValidationResult(
                allowed=False,
                tool=tool_name,
                violations=[f"Arguments are not JSON-serializable: {exc}"],
            )

        violations: List[str] = []
        if payload_bytes > effective_cap:
            violations.append(
                f"Payload size {payload_bytes} bytes exceeds cap of {effective_cap} bytes"
            )

        # Unknown property check
        if not policy.allow_additional_properties:
            unknown_keys = sorted(set(arguments.keys()) - set(policy.arguments.keys()))
            if unknown_keys:
                violations.append(f"Unexpected argument(s): {', '.join(unknown_keys)}")

        # Missing required fields check
        for arg_name, schema in policy.arguments.items():
            if schema.required and arg_name not in arguments:
                violations.append(f"Missing required argument: {arg_name}")

        sanitized: Dict[str, Any] = {}
        for arg_name, value in arguments.items():
            schema = policy.arguments.get(arg_name)
            if schema is None:
                continue
            clean_val, arg_violations = self._validate_arg(arg_name, value, schema)
            if arg_violations:
                violations.extend(arg_violations)
            else:
                sanitized[arg_name] = clean_val

        if violations:
            return ValidationResult(
                allowed=False,
                tool=tool_name,
                violations=violations,
                sanitized_args=None,
            )

        return ValidationResult(
            allowed=True,
            tool=tool_name,
            violations=[],
            sanitized_args=sanitized,
        )


def build_default_validator(workspace_root: Path) -> MCPInputValidator:
    """Build a least-privilege read-only workspace MCP validator."""
    policies = [
        ToolPolicy(
            name="read_file",
            description="Read a workspace-confined file with bounded line range.",
            arguments={
                "path": ArgSchema(arg_type="path", required=True, max_length=512),
                "start_line": ArgSchema(arg_type="int", required=False, min_value=1, max_value=100_000),
                "end_line": ArgSchema(arg_type="int", required=False, min_value=1, max_value=100_000),
            },
        ),
        ToolPolicy(
            name="list_dir",
            description="List files in a workspace-confined directory.",
            arguments={
                "path": ArgSchema(arg_type="path", required=True, max_length=512),
                "max_entries": ArgSchema(arg_type="int", required=False, min_value=1, max_value=500),
            },
        ),
        ToolPolicy(
            name="search_text",
            description="Search plain text within a workspace-confined directory.",
            arguments={
                "path": ArgSchema(arg_type="path", required=True, max_length=512),
                "query": ArgSchema(arg_type="str", required=True, max_length=256),
                "extensions": ArgSchema(
                    arg_type="list_str",
                    required=False,
                    max_items=10,
                    max_length=16,
                    pattern=r"^\.[A-Za-z0-9]+$",
                ),
            },
        ),
    ]
    return MCPInputValidator(workspace_root=workspace_root, policies=policies)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate an MCP tool-call JSON payload against least-privilege policies."
    )
    parser.add_argument(
        "--workspace",
        default=".",
        help="Workspace root directory for canonical path confinement (default: cwd).",
    )
    parser.add_argument(
        "--payload",
        required=True,
        help='JSON payload string, e.g. \'{"tool": "read_file", "arguments": {"path": "README.md"}}\'.',
    )
    args = parser.parse_args(argv)

    raw_payload_bytes = len(args.payload.encode("utf-8"))
    if raw_payload_bytes > DEFAULT_MAX_PAYLOAD_BYTES * 4:
        print(
            json.dumps(
                {"allowed": False, "violations": [f"Raw payload {raw_payload_bytes} bytes exceeds CLI cap"]},
                indent=2,
            )
        )
        return 1

    try:
        parsed = json.loads(args.payload, parse_constant=_reject_non_finite_json)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        print(json.dumps({"allowed": False, "violations": [f"Invalid JSON: {exc}"]}, indent=2))
        return 1

    if not isinstance(parsed, dict):
        print(json.dumps({"allowed": False, "violations": ["Payload must be a JSON object"]}, indent=2))
        return 1

    validator = build_default_validator(Path(args.workspace))
    result = validator.validate_call(parsed.get("tool"), parsed.get("arguments"))
    print(json.dumps(asdict(result), indent=2))
    return 0 if result.allowed else 1


if __name__ == "__main__":
    sys.exit(main())
