"""Offline calibration for the P00.11 budget envelope."""

import hashlib
import json
import math
import platform
import resource
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "providers"
# Pin the original P00 workload so added protocol captures do not change it.
CAPTURES = (
    "antigravity/1.5.20/protocol.json",
    "codex/0.172.0/protocol.json",
    "opencode/2.4.2/protocol.json",
    "openrouter/v1/protocol.json",
)
RUNS = 20
EVENTS = 10_000


def measure():
    start = time.perf_counter()
    payloads = [(FIXTURES / capture).read_bytes() for capture in CAPTURES]
    for payload in payloads:
        json.loads(payload)
    decode_ms = (time.perf_counter() - start) * 1000

    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "journal.db"
        with sqlite3.connect(database) as journal:
            assert journal.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
            journal.execute("PRAGMA synchronous=FULL")
            journal.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT)")
            start = time.perf_counter()
            with journal:
                journal.executemany(
                    "INSERT INTO events VALUES (?, ?)",
                    ((i, '{"type":"observed"}') for i in range(EVENTS)),
                )
            journal_ms = (time.perf_counter() - start) * 1000
        journal.close()
        with sqlite3.connect(database) as recovered:
            assert recovered.execute("SELECT count(*) FROM events").fetchone()[0] == EVENTS
        recovered.close()

        start = time.perf_counter()
        for payload in payloads:
            digest = hashlib.sha256(payload).hexdigest()
            archive = Path(directory) / digest
            archive.write_bytes(payload)
            assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
        archive_ms = (time.perf_counter() - start) * 1000

    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_kib = peak_rss / 1024 if sys.platform == "darwin" else peak_rss
    return {
        "fixture_bytes": sum(map(len, payloads)),
        "decode_ms": decode_ms,
        "journal_ms": journal_ms,
        "archive_ms": archive_ms,
        "peak_rss_kib": rss_kib,
    }


def benchmark():
    samples = []
    for _ in range(RUNS):
        start = time.perf_counter()
        sample = json.loads(subprocess.check_output([sys.executable, __file__, "--sample"]))
        sample["fresh_process_ms"] = (time.perf_counter() - start) * 1000
        samples.append(sample)
    metrics = [name for name in samples[0] if name != "fixture_bytes"]
    p95 = {
        name: round(sorted(sample[name] for sample in samples)[math.ceil(RUNS * .95) - 1], 3)
        for name in metrics
    }
    return {
        "platform": platform.platform(),
        "cpu": platform.processor(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "runs": RUNS,
        "events_per_run": EVENTS,
        "fixture_bytes": samples[0]["fixture_bytes"],
        "p95": p95,
        "samples": [{name: round(sample[name], 3) for name in metrics} for sample in samples],
    }


if __name__ == "__main__":
    print(json.dumps(measure() if sys.argv[1:] == ["--sample"] else benchmark(), indent=2))
