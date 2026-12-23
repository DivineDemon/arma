"""Print one roadmap task without loading unrelated phase contracts."""

import argparse
import json
import re
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("task_id", metavar="Pxx.yy")
task_id = parser.parse_args().task_id
if not re.fullmatch(r"P[0-9]{2}\.[0-9]{2}", task_id):
    parser.error("expected a phase and task number, for example P09.08")
phase = task_id.split(".")[0]
path = Path(__file__).with_name(f"{phase}.json")
if not path.is_file():
    parser.error(f"unknown phase {phase}")
record = json.loads(path.read_text())
if task_id not in record["tasks"]:
    parser.error(f"unknown task {task_id}")
print(json.dumps({
    "id": task_id,
    "phase_title": record["title"],
    "requires": record["requires"],
    "exit": record["exit"],
    **record["tasks"][task_id],
}, indent=2, ensure_ascii=False))
