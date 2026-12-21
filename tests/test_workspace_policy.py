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
                            self.assertNotIn(dependency["name"], {"reqwest", "rusqlite", "sqlx"})

    def test_msrv_edition_and_lint_floor(self):
        cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())
        package = cargo["workspace"]["package"]
        channel = re.search(r'(?m)^channel = "([^"]+)"$', (ROOT / "rust-toolchain.toml").read_text())
        self.assertIsNotNone(channel)
        self.assertEqual(package["rust-version"], channel.group(1))
        self.assertEqual(package["edition"], "2024")
        rust_lints = cargo["workspace"]["lints"]["rust"]
        self.assertEqual(rust_lints["unsafe_code"], "forbid")
        self.assertEqual(rust_lints["unused_must_use"], "deny")
        clippy = cargo["workspace"]["lints"]["clippy"]
        self.assertEqual(clippy["dbg_macro"], "deny")
        self.assertEqual(clippy["todo"], "deny")
        self.assertEqual(clippy["unimplemented"], "deny")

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
