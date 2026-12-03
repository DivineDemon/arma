"""Offline checks for the P00.08 decision and its versioned evidence."""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/provider-capabilities.md"


def fixture(version_dir):
    path = ROOT / "tests/fixtures/providers" / version_dir / "protocol.json"
    return json.loads(path.read_text())


def table(header):
    lines = DOC.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(header))
    rows = {}
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        label, *values = [cell.strip() for cell in line.strip("|").split("|")]
        if label in rows:
            raise ValueError(f"duplicate matrix row: {label}")
        rows[label] = values
    return rows


class CapabilityMatrixTest(unittest.TestCase):
    def test_flags_fallbacks_and_sources(self):
        flags = table("| Capability |")
        for label, cells in flags.items():
            with self.subTest(capability=label):
                self.assertEqual(len(cells), 5)
                self.assertTrue(set(cells[:4]) <= {"O", "D", "U", "N"})
                self.assertTrue(cells[4])
        self.assertEqual(flags["Native execution of local tools"][:4], ["D", "D", "D", "N"])
        self.assertEqual(flags["Direct chat with model-requested tool calls"][:4], ["N", "N", "N", "D"])
        links = re.findall(r'\]\(([^)]+)\)', DOC.read_text())
        for target in links:
            if not target.startswith("https://"):
                self.assertTrue((DOC.parent / target.split("#", 1)[0]).is_file(), target)

    def test_account_evidence(self):
        scopes = table("| Scope |")
        self.assertEqual(len(scopes), 8)
        for label, cells in scopes.items():
            with self.subTest(scope=label):
                self.assertEqual(len(cells), 5)
                self.assertTrue(set(cells) <= {"true", "false"})
                self.assertEqual(cells[-2:], ["false", "false"])

        codex = fixture("codex/0.172.0")["observed"]
        replies = {f["message"]["id"]: f["message"] for f in codex
                   if "result" in f["message"] or "error" in f["message"]}
        self.assertIsNone(replies[2]["result"]["account"])
        self.assertTrue(replies[3]["result"]["data"])
        self.assertIn("authentication required", replies[4]["error"]["message"])
        self.assertEqual(scopes["Codex isolated empty home"][:3], ["false", "true", "false"])

        agy = fixture("antigravity/1.5.20")["observed"]
        self.assertEqual(agy["streamWithoutAuth"]["exitCode"], 1)
        self.assertTrue(agy["models"]["rows"])
        self.assertTrue(agy["quota"]["stdout"]["command"]["data"]["groups"][0]["buckets"])
        self.assertEqual(scopes["Antigravity signed-in CLI profile"][:3], ["true"] * 3)
        self.assertEqual(scopes["Antigravity isolated empty home"][:3], ["false"] * 3)

    def test_antigravity_quota_text_is_sanitized(self):
        quota = fixture("antigravity/1.5.20")["observed"]["quota"]["stdout"]
        self.assertEqual(quota["response"], "[redacted quota text]")
        for group in quota["command"]["data"]["groups"]:
            for bucket in group["buckets"]:
                if "description" in bucket:
                    self.assertEqual(bucket["description"], "[redacted account quota status]")

    def test_openrouter_unsent_smoke_matches_the_pinned_endpoint(self):
        router = fixture("openrouter/v1")
        request = router["unsentChatRequest"]
        observed = router["observed"]["endpoints"]["body"]["data"]
        self.assertEqual(request["model"], observed["id"])
        self.assertEqual(set(request), {"model", "messages", "max_tokens", "stream", "provider"})
        self.assertEqual(request["max_tokens"], 8)
        self.assertIs(request["stream"], True)
        policy = request["provider"]
        self.assertIs(policy["allow_fallbacks"], False)
        self.assertIs(policy["require_parameters"], True)
        self.assertEqual(len(policy["only"]), 1)
        endpoint, = (e for e in observed["endpoints"] if e["tag"] == policy["only"][0])
        for dimension in ("prompt", "completion"):
            self.assertEqual(endpoint["pricing"][dimension], "0")
        self.assertEqual(policy["max_price"], dict.fromkeys(("prompt", "completion", "request", "image"), "0"))

    def test_catalog_evidence_and_billing_limits(self):
        opencode = fixture("opencode/2.4.2")["observed"]
        self.assertTrue(opencode["catalog"]["models"])
        self.assertEqual(opencode["catalog"]["withDisableFreeModels"], [])
        self.assertIsNone(opencode["catalog"]["numericPrices"])
        self.assertEqual(opencode["freshUsage"]["steps"], 0)
        router = fixture("openrouter/v1")
        self.assertEqual(router["observed"]["missingKey"]["status"], 401)
        self.assertEqual(router["observed"]["endpoints"]["status"], 200)
        self.assertIs(router["unsentChatRequest"]["provider"]["allow_fallbacks"], False)
        flags = table("| Capability |")
        self.assertEqual(flags["Numeric model or endpoint prices"][:4], ["U", "U", "U", "O"])
        self.assertEqual(flags["Verified no-overage execution through exhaustion"][:4], ["U"] * 4)
        scopes = table("| Scope |")
        for scope in ("OpenCode isolated empty home", "OpenRouter public access, no key"):
            self.assertEqual(scopes[scope][:3], ["false", "true", "false"])


if __name__ == "__main__":
    unittest.main()
