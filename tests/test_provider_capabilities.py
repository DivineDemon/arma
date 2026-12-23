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


def distinct_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field in provider capability evidence")
    return fields


MATRIX = json.loads((ROOT / "tests/fixtures/providers/capabilities.json").read_text(),
                    object_pairs_hook=distinct_fields)
PROVIDERS = ("Codex", "OpenCode", "Antigravity", "OpenRouter")
ACCOUNT_FIELDS = ("Signed-in status confirmed", "Catalog read in this scope", "Account quota read",
                  "Model turn completed", "Zero-spend dispatch proven")


def flags_for(capability):
    return [MATRIX["capabilities"][capability][name] for name in PROVIDERS]


def account_evidence(scope):
    return [MATRIX["accounts"][scope][field] for field in ACCOUNT_FIELDS]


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


class CapabilityMatrixTest(unittest.TestCase):
    def test_flags_fallbacks_and_sources(self):
        flags = MATRIX["capabilities"]
        for label, cells in flags.items():
            with self.subTest(capability=label):
                self.assertEqual(set(cells), {*PROVIDERS, "Fallback when missing or unverified"})
                self.assertTrue(set(flags_for(label)) <= {"O", "D", "U", "N"})
                self.assertTrue(cells["Fallback when missing or unverified"])
        self.assertEqual(flags_for("Native execution of local tools"), ["D", "D", "D", "N"])
        self.assertEqual(flags_for("Direct chat with model-requested tool calls"), ["N", "N", "N", "D"])
        links = re.findall(r'\]\(([^)]+)\)', DOC.read_text())
        for target in links:
            if not target.startswith(("https://", "http://")):
                rel, _, anchor = target.partition("#")
                resolved = (DOC.parent / rel) if rel else DOC
                self.assertTrue(resolved.is_file(), target)
                if anchor:
                    self.assertIn(anchor, markdown_anchors(resolved), target)

    def test_account_evidence(self):
        scopes = MATRIX["accounts"]
        self.assertEqual(len(scopes), 8)
        unauthenticated_scopes = {
            "Codex isolated empty home",
            "Antigravity isolated empty home",
            "OpenCode isolated empty home",
            "OpenRouter public access, no key",
        }
        for label, cells in scopes.items():
            with self.subTest(scope=label):
                self.assertEqual(set(cells), set(ACCOUNT_FIELDS))
                self.assertTrue(all(type(value) is bool for value in cells.values()))
                # Monotonic safety invariant: zero-spend dispatch cannot be proven without a completed turn.
                if cells["Zero-spend dispatch proven"]:
                    self.assertTrue(cells["Model turn completed"], label)
                if label in unauthenticated_scopes:
                    self.assertEqual(account_evidence(label)[-2:], [False, False])

        codex = fixture("codex/0.172.0")["observed"]
        replies = {f["message"]["id"]: f["message"] for f in codex
                   if "result" in f["message"] or "error" in f["message"]}
        self.assertIsNone(replies[2]["result"]["account"])
        self.assertTrue(replies[3]["result"]["data"])
        self.assertIn("authentication required", replies[4]["error"]["message"])
        self.assertEqual(account_evidence("Codex isolated empty home")[:3], [False, True, False])

        agy = fixture("antigravity/1.5.20")["observed"]
        self.assertEqual(agy["streamWithoutAuth"]["exitCode"], 1)
        self.assertTrue(agy["models"]["rows"])
        self.assertTrue(agy["quota"]["stdout"]["command"]["data"]["groups"][0]["buckets"])
        self.assertEqual(account_evidence("Antigravity signed-in CLI profile")[:3], [True] * 3)
        self.assertEqual(account_evidence("Antigravity isolated empty home")[:3], [False] * 3)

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
        self.assertEqual(flags_for("Numeric model or endpoint prices"), ["U", "U", "U", "O"])
        self.assertTrue(set(flags_for("Verified no-overage execution through exhaustion")) <= {"O", "D", "U", "N"})
        for scope in ("OpenCode isolated empty home", "OpenRouter public access, no key"):
            self.assertEqual(account_evidence(scope)[:3], [False, True, False])

    def test_opencode_newer_acp_captures(self):
        for version in ("2.4.3", "2.4.4"):
            with self.subTest(version=version):
                data = fixture(f"opencode/{version}")
                self.assertEqual(data["cliVersion"], f"opencode v{version}")
                acp = data["observed"]["acp"]
                replies = {frame["message"]["id"]: frame["message"]
                           for frame in acp if "result" in frame["message"]}
                self.assertEqual(replies[1]["result"]["protocolVersion"], 1)
                self.assertIn(2, replies)
        self.assertEqual(fixture("opencode/2.4.3")["observed"]["authList"]["entries"], [])


if __name__ == "__main__":
    unittest.main()
