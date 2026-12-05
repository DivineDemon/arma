"""Validate the dependency graph and completion state of the implementation plan."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHASES = {path.stem: json.loads(path.read_text())
          for path in sorted((ROOT / "roadmap").glob("P*.json"))}


class RoadmapTest(unittest.TestCase):
    def test_phase_contracts(self):
        self.assertTrue(PHASES)
        closed = set()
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
                    for evidence in task.get("evidence", []):
                        self.assertTrue((ROOT / evidence.split("#")[0]).is_file(), evidence)
                for required in record["requires"]:
                    self.assertIn(required, PHASES)
                    self.assertLess(required, phase)
                    if gate["done"]:
                        self.assertIn(required, closed)
                if gate["done"]:
                    self.assertTrue(all(task["done"] for task in tasks.values()))
                    closed.add(phase)
