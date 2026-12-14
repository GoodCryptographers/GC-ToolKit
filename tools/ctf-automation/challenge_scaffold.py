#!/usr/bin/env python3
"""Safe local CTF challenge workspace scaffolder (Python stdlib only).

Creates a reproducible workspace directory:
    <output-dir>/<event>/<challenge>/
        notes.md       (pre-populated with writeups/TEMPLATE.md fields)
        artifacts/
        scripts/

Strictly validates event and challenge slugs against path traversal and
verifies resolved target paths stay confined inside the base output directory.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import date
import json
from pathlib import Path
import re
import sys
from typing import Optional, Sequence

SLUG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

NOTES_TEMPLATE = """# {event} — {challenge}

- **Event:** {event}
- **Category:** {category}
- **Difficulty (if provided):** {difficulty}
- **Date:** {challenge_date}
- **Publication permitted from:** {publication_date}
- **Author(s):** {authors}

## Summary
One-paragraph overview without revealing restricted information.

## Problem statement
Summarize the challenge in your own words, consistent with event rules.

## Observations
Record relevant artifacts, assumptions, and constraints.

## Approach
Explain the reasoning and high-level steps.

## Solution
Include only material that the event permits publishing. Remove secrets, personal data, and out-of-scope details.

## Lessons learned
What worked, what failed, and what to improve.

## Reproducibility
- Environment:
- Dependencies:
- Commands or code:
- Expected result:

## References and acknowledgements
Credit sources and collaborators.
"""


class InvalidSlugError(ValueError):
    """Raised when an event or challenge slug fails path-safety validation."""


@dataclass(frozen=True)
class ScaffoldResult:
    """Paths created by challenge scaffolding."""

    workspace_dir: str
    notes_path: str
    artifacts_dir: str
    scripts_dir: str
    event_slug: str
    challenge_slug: str


def validate_slug(value: str, field_name: str = "slug") -> str:
    """Validate a workspace path component against traversal and unsafe characters."""
    if not isinstance(value, str):
        raise InvalidSlugError(f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise InvalidSlugError(f"{field_name} must not be empty")
    if "\x00" in cleaned or "/" in cleaned or "\\" in cleaned:
        raise InvalidSlugError(
            f"{field_name} contains forbidden path separator or null byte: {cleaned!r}"
        )
    if cleaned in (".", "..") or ".." in cleaned:
        raise InvalidSlugError(
            f"{field_name} contains path traversal sequence '..': {cleaned!r}"
        )
    if not SLUG_PATTERN.match(cleaned):
        raise InvalidSlugError(
            f"{field_name} must match {SLUG_PATTERN.pattern!r}: got {cleaned!r}"
        )
    return cleaned


def _ensure_within_base(base_dir: Path, target_dir: Path) -> Path:
    """Verify resolved target_dir is strictly contained within resolved base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = target_dir.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise InvalidSlugError(
            f"Resolved target path {resolved_target} escapes base directory {resolved_base}"
        ) from exc
    if resolved_target == resolved_base:
        raise InvalidSlugError("Target directory must be a subdirectory of base directory")
    return resolved_target


def render_notes(
    *,
    event: str,
    challenge: str,
    category: str = "",
    difficulty: str = "",
    challenge_date: Optional[str] = None,
    publication_date: str = "",
    authors: str = "",
) -> str:
    """Render notes.md content matching writeups/TEMPLATE.md structure."""
    effective_date = challenge_date if challenge_date is not None else date.today().isoformat()
    return NOTES_TEMPLATE.format(
        event=event,
        challenge=challenge,
        category=category,
        difficulty=difficulty,
        challenge_date=effective_date,
        publication_date=publication_date,
        authors=authors,
    )


def scaffold_challenge(
    base_dir: Path,
    event: str,
    challenge: str,
    *,
    category: str = "",
    difficulty: str = "",
    challenge_date: Optional[str] = None,
    publication_date: str = "",
    authors: str = "",
    force: bool = False,
) -> ScaffoldResult:
    """Create a validated local challenge workspace with notes.md, artifacts/, and scripts/."""
    event_slug = validate_slug(event, "event")
    challenge_slug = validate_slug(challenge, "challenge")

    base_path = Path(base_dir)
    base_path.mkdir(parents=True, exist_ok=True)
    resolved_base = base_path.resolve()

    event_dir = _ensure_within_base(resolved_base, resolved_base / event_slug)
    workspace_dir = _ensure_within_base(resolved_base, event_dir / challenge_slug)

    notes_path = workspace_dir / "notes.md"
    artifacts_dir = workspace_dir / "artifacts"
    scripts_dir = workspace_dir / "scripts"

    if notes_path.exists() and not force:
        raise FileExistsError(
            f"Workspace notes already exist at {notes_path}; pass force=True to overwrite"
        )

    workspace_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(exist_ok=True)
    scripts_dir.mkdir(exist_ok=True)

    notes_content = render_notes(
        event=event_slug,
        challenge=challenge_slug,
        category=category,
        difficulty=difficulty,
        challenge_date=challenge_date,
        publication_date=publication_date,
        authors=authors,
    )
    notes_path.write_text(notes_content, encoding="utf-8")

    return ScaffoldResult(
        workspace_dir=str(workspace_dir),
        notes_path=str(notes_path),
        artifacts_dir=str(artifacts_dir),
        scripts_dir=str(scripts_dir),
        event_slug=event_slug,
        challenge_slug=challenge_slug,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scaffold a local CTF challenge workspace with writeup notes template."
    )
    parser.add_argument("--event", required=True, help="Safe event slug (e.g., picoctf-2026).")
    parser.add_argument("--challenge", required=True, help="Safe challenge slug (e.g., rsa-oracle).")
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Base output directory for the challenge workspace (default: current directory).",
    )
    parser.add_argument("--category", default="", help="Challenge category (crypto, pwn, web, forensics, etc.).")
    parser.add_argument("--difficulty", default="", help="Optional difficulty label.")
    parser.add_argument("--date", default=None, dest="challenge_date", help="Date string (default: today ISO-8601).")
    parser.add_argument("--publication-date", default="", help="Date when public writeup is permitted.")
    parser.add_argument("--author", default="", dest="authors", help="Author name(s).")
    parser.add_argument("--force", action="store_true", help="Overwrite existing notes.md if present.")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON summary.")
    args = parser.parse_args(argv)

    try:
        result = scaffold_challenge(
            base_dir=Path(args.output_dir),
            event=args.event,
            challenge=args.challenge,
            category=args.category,
            difficulty=args.difficulty,
            challenge_date=args.challenge_date,
            publication_date=args.publication_date,
            authors=args.authors,
            force=args.force,
        )
    except (InvalidSlugError, FileExistsError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json_output:
        print(json.dumps(asdict(result), indent=2))
    else:
        print(f"Created challenge workspace: {result.workspace_dir}")
        print(f"  notes:     {result.notes_path}")
        print(f"  artifacts: {result.artifacts_dir}")
        print(f"  scripts:   {result.scripts_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
