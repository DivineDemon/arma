"""Workspace-wide lint inheritance and the domain crate's dependency boundary."""

import json
import re
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class WorkspacePolicyTest(unittest.TestCase):
    def test_workspace_contracts(self):
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--format-version=1", "--locked", "--no-deps"],
            cwd=ROOT))
        for package in metadata["packages"]:
            manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
            with self.subTest(package=package["name"]):
                self.assertIs(manifest["lints"]["workspace"], True)
                if package["name"] == "arma-domain":
                    for dependency in package["dependencies"]:
                        if dependency["kind"] != "dev":
                            self.assertNotIn("path", dependency)
                            self.assertNotIn(
                                dependency["name"],
                                {
                                    "reqwest",
                                    "rusqlite",
                                    "sqlx",
                                    "tokio",
                                    "rustix",
                                    "ignore",
                                    "keyring",
                                    "jsonschema",
                                },
                            )

    def test_msrv_edition_and_lint_floor(self):
        cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())
        package = cargo["workspace"]["package"]
        msrv = package["rust-version"]
        channel = re.search(r'(?m)^channel = "([^"]+)"$', (ROOT / "rust-toolchain.toml").read_text())
        self.assertIsNotNone(channel)
        self.assertEqual(msrv, channel.group(1))
        self.assertEqual(package["edition"], "2024")
        rust_lints = cargo["workspace"]["lints"]["rust"]
        self.assertEqual(rust_lints["unsafe_code"], "forbid")
        self.assertEqual(rust_lints["unused_must_use"], "deny")
        clippy = cargo["workspace"]["lints"]["clippy"]
        self.assertEqual(clippy["dbg_macro"], "deny")
        self.assertEqual(clippy["todo"], "deny")
        self.assertEqual(clippy["unimplemented"], "deny")

        justfile = (ROOT / "justfile").read_text()
        just_msrv = re.search(r'(?m)^msrv := "([^"]+)"$', justfile)
        self.assertIsNotNone(just_msrv)
        self.assertEqual(just_msrv.group(1), msrv)

        bootstrap = (ROOT / "bootstrap.sh").read_text()
        self.assertIn("rust-toolchain.toml", bootstrap)

        workflow = (ROOT / ".github/workflows/rust.yml").read_text()
        wf_msrv = re.search(r"dtolnay/rust-toolchain@[0-9a-f]+ # ([0-9.]+)", workflow)
        self.assertIsNotNone(wf_msrv)
        self.assertEqual(wf_msrv.group(1), msrv)

        env_cfg = json.loads((ROOT / ".agents/environment.json").read_text())
        self.assertIn(f"cargo +{msrv}", env_cfg["install"])

        spike = tomllib.loads((ROOT / "tests/spikes/dependencies/Cargo.toml").read_text())
        self.assertEqual(spike["package"]["rust-version"], msrv)
        self.assertEqual(spike["lints"]["rust"]["unsafe_code"], "forbid")
        self.assertEqual(spike["lints"]["rust"]["unused_must_use"], "deny")

    def test_encoded_limits_are_not_restated(self):
        budgets = (ROOT / "docs/benchmark-budgets.md").read_text()
        self.assertIn("StandardRootPolicy::INITIAL", budgets)
        self.assertNotIn("30 minutes of active execution", budgets)
        retrieval = (ROOT / "docs/semantic-retrieval.md").read_text()
        self.assertIn("crates/store/src/semantic.rs", retrieval)
        self.assertNotIn("4,096 excerpts", retrieval)
        plan = (ROOT / "IMPLEMENTATION_PLAN.md").read_text()
        self.assertIn("PromptBudgetThresholds::DEFAULT", plan)
        self.assertNotIn("hard safe threshold around 90%", plan)

    def test_workflow_actions_are_sha_pinned(self):
        workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
        self.assertTrue(workflows, "expected at least one workflow file")
        found_uses = 0
        for workflow in workflows:
            text = workflow.read_text()
            for lineno, line in enumerate(text.splitlines(), 1):
                match = re.match(r"^\s*(?:-\s*)?uses:\s*(\S+)", line)
                if not match:
                    continue
                target = match.group(1)
                if target.startswith("./"):
                    continue
                found_uses += 1
                self.assertRegex(
                    target,
                    r"^[^@\s]+@[0-9a-f]{40}$",
                    f"{workflow.name}:{lineno} uses unpinned action `{target}`",
                )
        self.assertGreater(found_uses, 0, "expected at least one external `uses:` action")
