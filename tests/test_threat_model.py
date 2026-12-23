"""Check the P00.09 design against the plan. Runtime proofs belong to later tasks."""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "docs" / "threat-model.md"
TASKS = {key: task for path in (ROOT / "roadmap").glob("P*.json")
         for key, task in json.loads(path.read_text())["tasks"].items()}
MODEL_TEXT = MODEL.read_text()


def split_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith(r"\|"):
        stripped = stripped[:-1]
    cells: list[str] = []
    current: list[str] = []
    in_code = False
    i = 0
    while i < len(stripped):
        ch = stripped[i]
        if ch == "\\" and i + 1 < len(stripped) and stripped[i + 1] == "|":
            current.append("|")
            i += 2
            continue
        if ch == "`":
            in_code = not in_code
            current.append(ch)
        elif ch == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    cells.append("".join(current).strip())
    return cells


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


def rows(heading):
    table = MODEL_TEXT.split(f"| {heading} |", 1)[1].split("\n\n", 1)[0]
    return [split_row(line) for line in table.splitlines()[2:]]


class ThreatModelTest(unittest.TestCase):
    def test_boundary_decisions_and_evidence_links(self):
        boundaries = rows("Boundary")
        expected = {"Local project", "OS and processes", "Network", "Credentials",
                    "Skills and MCP tools", "External provider data", "Git actions"}
        self.assertCountEqual([name for name, decision in boundaries if decision], expected)
        for link in re.findall(r'\]\(([^)]+)\)', MODEL_TEXT):
            if link.startswith(("https://", "http://")):
                continue
            rel, _, anchor = link.partition("#")
            target = (MODEL.parent / rel) if rel else MODEL
            self.assertTrue(target.is_file(), link)
            if anchor:
                self.assertIn(anchor, markdown_anchors(target), link)

    def test_every_required_threat_has_a_case_and_implementation_proof(self):
        criteria = re.search(r'Threat model addresses ([^.]+)\.', TASKS["P00.09"]["proof"])
        self.assertIsNotNone(criteria)
        expected = criteria[1].replace(" and ", ", ").split(", ")
        cases = rows("Threat")
        self.assertCountEqual([case[0].lower() for case in cases], expected)
        for threat, scenario, response, proof in cases:
            with self.subTest(threat=threat):
                self.assertTrue(scenario and response)
                outcome, owners = proof.rsplit(". ", 1)
                self.assertTrue(outcome)
                owner_ids = [item.strip() for item in owners.split(",")]
                for owner_id in owner_ids:
                    self.assertRegex(owner_id, r"^P\d{2}\.\d{2}$")
                self.assertTrue(set(owner_ids) <= TASKS.keys(), owners)
