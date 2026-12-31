#!/usr/bin/env python3
"""Run TLC (`tlc2.TLC`) over every `specs/tla/*.tla` model with integrity verification.

Enforces:
- Working Java runtime (skipping the macOS `/usr/bin/java` stub).
- `tla2tools.jar` SHA-256 matches a pinned allowlist.
- Every `.tla` spec has a matching `.cfg`.
- Zero TLC errors, invariant violations, or temporal property violations.
- Non-degenerate state space (`distinct states found > 1`).
- Zero leftover `states/` or `*_TTrace_*` artifacts inside `specs/tla/`.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TLA_DIR = ROOT / "specs" / "tla"

# Pinned SHA-256 hashes for trusted tla2tools.jar releases.
PINNED_JAR_SHA256 = {
    # Official TLA+ v1.8.0 GitHub release asset (used in CI).
    "31fe0a81bb10c68f42b1a3fbfb9b3134122e866bfe6191869291b4d41a55191c",
    # Local TLA+ 2.0 2026-12-27 developer jar.
    "660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8",
}

DISTINCT_STATES_RE = re.compile(r"(\d[\d,]*)\s+distinct states found")
ERROR_PATTERNS = (
    "Error:",
    "is violated",
    "Temporal properties were violated",
    "Deadlock reached",
    "Parsing or semantic analysis failed",
)


def java_works(binary: Path) -> bool:
    if not binary.is_file() or not os.access(binary, os.X_OK):
        return False
    try:
        proc = subprocess.run(
            [str(binary), "-version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def find_java() -> Path:
    candidates: list[Path] = []
    if env_java := os.environ.get("ARMA_JAVA_BIN"):
        candidates.append(Path(env_java))
    if java_home := os.environ.get("JAVA_HOME"):
        candidates.append(Path(java_home) / "bin" / "java")
    candidates.append(
        Path.home() / ".local" / "tools" / "jre" / "Contents" / "Home" / "bin" / "java"
    )
    if path_java := shutil.which("java"):
        candidates.append(Path(path_java))

    for candidate in candidates:
        if java_works(candidate):
            return candidate
    raise SystemExit(
        "ERROR: no working Java runtime found (checked ARMA_JAVA_BIN, JAVA_HOME, "
        "~/.local/tools/jre, and PATH; skipped macOS stub)."
    )


def find_tla_jar() -> Path:
    candidates: list[Path] = []
    if env_jar := os.environ.get("ARMA_TLA2TOOLS_JAR"):
        candidates.append(Path(env_jar))
    candidates.append(Path.home() / ".local" / "tools" / "tla" / "tla2tools.jar")
    candidates.append(Path("/opt/tla/tla2tools.jar"))

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit(
        "ERROR: tla2tools.jar not found (checked ARMA_TLA2TOOLS_JAR, "
        "~/.local/tools/tla/tla2tools.jar, and /opt/tla/tla2tools.jar)."
    )


def verify_jar_sha256(jar: Path) -> str:
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    if digest not in PINNED_JAR_SHA256:
        raise SystemExit(
            f"ERROR: tla2tools.jar at {jar} has unpinned SHA-256 {digest}; "
            f"expected one of {sorted(PINNED_JAR_SHA256)}."
        )
    return digest


def check_no_leftover_artifacts() -> None:
    leftovers: list[Path] = []
    if (TLA_DIR / "states").exists():
        leftovers.append(TLA_DIR / "states")
    leftovers.extend(sorted(TLA_DIR.glob("*_TTrace_*")))
    leftovers.extend(sorted(TLA_DIR.rglob("states")))
    if leftovers:
        names = ", ".join(str(p.relative_to(ROOT)) for p in leftovers)
        raise SystemExit(f"ERROR: leftover TLC artifacts found in specs/tla/: {names}")


def run_spec(java: Path, jar: Path, spec: Path) -> int:
    cfg = spec.with_suffix(".cfg")
    if not cfg.is_file():
        raise SystemExit(f"ERROR: missing TLC config for {spec.name}: {cfg}")

    with tempfile.TemporaryDirectory(prefix=f"arma-tlc-{spec.stem}-") as metadir:
        cmd = [
            str(java),
            "-XX:+UseParallelGC",
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-workers",
            "auto",
            "-cleanup",
            "-metadir",
            metadir,
            "-config",
            str(cfg),
            str(spec),
        ]
        proc = subprocess.run(
            cmd,
            cwd=metadir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=120,
        )
        output = proc.stdout or ""
        if proc.returncode != 0:
            print(output, file=sys.stderr)
            raise SystemExit(f"ERROR: TLC failed on {spec.name} (exit {proc.returncode})")
        for pat in ERROR_PATTERNS:
            if pat in output:
                print(output, file=sys.stderr)
                raise SystemExit(f"ERROR: TLC reported '{pat}' on {spec.name}")

        matches = DISTINCT_STATES_RE.findall(output)
        if not matches:
            print(output, file=sys.stderr)
            raise SystemExit(f"ERROR: could not parse distinct state count for {spec.name}")
        distinct = int(matches[-1].replace(",", ""))
        if distinct <= 1:
            print(output, file=sys.stderr)
            raise SystemExit(
                f"ERROR: degenerate spec {spec.name} explored only {distinct} distinct state(s)"
            )
        print(f"  [OK] {spec.stem:<32} {distinct:>8} distinct states")
        return distinct


def main() -> int:
    if not TLA_DIR.is_dir():
        raise SystemExit(f"ERROR: missing directory {TLA_DIR}")
    specs = sorted(TLA_DIR.glob("*.tla"))
    if not specs:
        raise SystemExit("ERROR: no TLA+ specs found in specs/tla/")

    java = find_java()
    jar = find_tla_jar()
    jar_sha = verify_jar_sha256(jar)
    print(f"Running TLC ({jar.name}, sha256={jar_sha[:12]}...) via {java}")

    total_states = 0
    for spec in specs:
        total_states += run_spec(java, jar, spec)

    check_no_leftover_artifacts()
    print(f"TLA+ verification passed: {len(specs)} specs, {total_states} total distinct states.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
