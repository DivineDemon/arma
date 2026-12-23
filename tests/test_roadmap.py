"""Validate the dependency graph and completion state of the implementation plan."""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHASES = {path.stem: json.loads(path.read_text())
          for path in sorted((ROOT / "roadmap").glob("P*.json"))}
EXPECTED_PHASES = [f"P{index:02}" for index in range(23)]


def markdown_anchors(path: Path) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    for line in path.read_text().splitlines():
        match = re.match(r"^#{1,6}\s+(.+?)\s*$", line)
        if not match:
            continue
        heading = match.group(1).lower()
        heading = re.sub(r"[`*_~]", "", heading)
        heading = re.sub(r"[^\w\s-]", "", heading)
        slug = re.sub(r"\s+", "-", heading.strip())
        seen = counts.get(slug, 0)
        counts[slug] = seen + 1
        anchors.add(slug if seen == 0 else f"{slug}-{seen}")
    return anchors


class RoadmapTest(unittest.TestCase):
    def test_phase_contracts(self):
        self.assertEqual(sorted(PHASES), EXPECTED_PHASES)
        closed = set()
        anchor_cache: dict[Path, set[str]] = {}
        for phase, record in PHASES.items():
            with self.subTest(phase=phase):
                self.assertTrue(record["title"] and record["exit"])
                tasks = record["tasks"]
                self.assertTrue(tasks)
                gate, = (task for task in tasks.values()
                         if task["deliverable"].startswith(f"GATE {phase}:"))
                self.assertIs(gate, list(tasks.values())[-1])
                for index, (key, task) in enumerate(tasks.items(), 1):
                    self.assertEqual(key, f"{phase}.{index:02}")
                    self.assertIs(type(task["done"]), bool)
                    self.assertIn(task["profile"], {"LL", "SL", "SM", "SH", "AH", "AX"})
                    self.assertTrue(task["proof"].strip() and task["deliverable"].strip())
                    if task["done"]:
                        has_evidence = bool(task.get("evidence"))
                        has_record = bool(str(task.get("record", "")).strip())
                        self.assertTrue(
                            has_evidence or has_record,
                            f"{key} is marked done without evidence or record",
                        )
                    if "integration_gap" in task:
                        self.assertIsInstance(task["integration_gap"], str)
                        self.assertTrue(task["integration_gap"].strip(), key)
                    for evidence in task.get("evidence", []):
                        rel_path, _, anchor = evidence.partition("#")
                        target = ROOT / rel_path
                        self.assertTrue(target.is_file(), evidence)
                        if anchor:
                            anchors = anchor_cache.setdefault(target, markdown_anchors(target))
                            self.assertIn(anchor, anchors, f"missing anchor in {evidence}")
                any_done = any(task["done"] for task in tasks.values())
                for required in record["requires"]:
                    self.assertIn(required, PHASES)
                    self.assertLess(required, phase)
                    if gate["done"] or any_done:
                        self.assertIn(required, closed)
                if gate["done"]:
                    self.assertTrue(all(task["done"] for task in tasks.values()))
                    closed.add(phase)

    def test_requirements_f01_to_f20_present(self):
        plan = (ROOT / "IMPLEMENTATION_PLAN.md").read_text()
        for num in range(1, 21):
            req_id = f"F{num:02}"
            with self.subTest(requirement=req_id):
                self.assertRegex(plan, rf"\b{req_id}\b")
