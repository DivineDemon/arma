"""Check the P00.09 design against the plan. Runtime proofs belong to later tasks."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "docs" / "threat-model.md"
PLAN = (ROOT / "IMPLEMENTATION_PLAN.md").read_text()
MODEL_TEXT = MODEL.read_text()


def rows(heading):
    table = MODEL_TEXT.split(f"| {heading} |", 1)[1].split("\n\n", 1)[0]
    return [[cell.strip() for cell in line.strip("|").split("|")]
            for line in table.splitlines()[2:]]


class ThreatModelTest(unittest.TestCase):
    def test_boundary_decisions_and_evidence_links(self):
        boundaries = rows("Boundary")
        expected = {"Local project", "OS and processes", "Network", "Credentials",
                    "Skills and MCP tools", "External provider data", "Git actions"}
        self.assertCountEqual([name for name, decision in boundaries if decision], expected)
        for link in re.findall(r'\]\(([^)]+)\)', MODEL_TEXT):
            self.assertTrue((MODEL.parent / link).is_file(), link)

    def test_every_required_threat_has_a_case_and_implementation_proof(self):
        criteria = re.search(r'Acceptance/proof:\*\* Threat model addresses ([^.]+)\.', PLAN)
        self.assertIsNotNone(criteria)
        expected = criteria[1].replace(" and ", ", ").split(", ")
        cases = rows("Threat")
        self.assertCountEqual([case[0].lower() for case in cases], expected)
        tasks = set(re.findall(r'^- \[[ x]\] \*\*(P\d{2}\.\d{2}) —', PLAN, re.M))
        for threat, scenario, response, proof in cases:
            with self.subTest(threat=threat):
                self.assertTrue(scenario and response)
                outcome, owners = proof.rsplit(". ", 1)
                self.assertTrue(outcome)
                self.assertTrue(set(owners.split(", ")) <= tasks, owners)
