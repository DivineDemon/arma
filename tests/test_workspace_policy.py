"""Workspace-wide lint inheritance and the domain crate's dependency boundary."""

import json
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
