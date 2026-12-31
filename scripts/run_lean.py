#!/usr/bin/env python3
"""Verify Lean 4 proofs under `specs/lean/` with zero `sorry`, `admit`, or custom `axiom`."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN_DIR = ROOT / "specs" / "lean"

FORBIDDEN_PATTERNS = (
    ("sorry", re.compile(r"\bsorry\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("axiom", re.compile(r"(?m)^\s*(?:private\s+|protected\s+)?axiom\b")),
    ("unsafe", re.compile(r"(?m)^\s*(?:private\s+|protected\s+)?unsafe\b")),
    ("implemented_by", re.compile(r"@\[implemented_by\b")),
    ("extern", re.compile(r"@\[extern\b")),
)


def strip_lean_comments(source: str) -> str:
    """Remove `-- ...` line comments and nested `/- ... -/` block comments."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        if block_depth == 0 and source.startswith("--", i):
            nl = source.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        elif source.startswith("/-", i):
            block_depth += 1
            i += 2
        elif block_depth > 0 and source.startswith("-/", i):
            block_depth -= 1
            i += 2
        elif block_depth == 0:
            out.append(source[i])
            i += 1
        else:
            if source[i] == "\n":
                out.append("\n")
            i += 1
    return "".join(out)


def find_lake() -> Path:
    elan_lake = Path.home() / ".elan" / "bin" / "lake"
    if elan_lake.is_file() and os.access(elan_lake, os.X_OK):
        return elan_lake
    if found := shutil.which("lake"):
        return Path(found)
    raise SystemExit("ERROR: `lake` not found (checked ~/.elan/bin/lake and PATH).")


def main() -> int:
    if not LEAN_DIR.is_dir():
        raise SystemExit(f"ERROR: missing directory {LEAN_DIR}")

    lean_files = sorted(LEAN_DIR.rglob("*.lean"))
    lean_files = [f for f in lean_files if ".lake" not in f.parts]
    if not lean_files:
        raise SystemExit("ERROR: no .lean proof files found under specs/lean/")

    for path in lean_files:
        stripped = strip_lean_comments(path.read_text(encoding="utf-8"))
        for label, pattern in FORBIDDEN_PATTERNS:
            if match := pattern.search(stripped):
                line_no = stripped.count("\n", 0, match.start()) + 1
                raise SystemExit(
                    f"ERROR: forbidden `{label}` found in {path.relative_to(ROOT)}:{line_no}"
                )

    lake = find_lake()
    print(f"Building Lean 4 proofs ({len(lean_files)} files) via {lake}")
    proc = subprocess.run(
        [str(lake), "build"],
        cwd=LEAN_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=300,
    )
    output = proc.stdout or ""
    if proc.returncode != 0:
        print(output, file=sys.stderr)
        raise SystemExit(f"ERROR: `lake build` failed (exit {proc.returncode})")
    if output.strip():
        print(output.rstrip())
    print(f"Lean 4 verification passed: {len(lean_files)} files, zero sorry/admit/axiom.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
