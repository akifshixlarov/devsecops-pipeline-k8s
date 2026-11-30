#!/usr/bin/env python3
"""
test_dependabot_sync.py — Unit Tests for Multi-Language Dependabot Synchronization
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNC_SCRIPT = REPO_ROOT / "ci" / "sync-dependabot.py"

_spec = importlib.util.spec_from_file_location("sync_dependabot_mod", SYNC_SCRIPT)
sync_dependabot_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
sys.modules["sync_dependabot_mod"] = sync_dependabot_mod
_spec.loader.exec_module(sync_dependabot_mod)

generate_dependabot_data = sync_dependabot_mod.generate_dependabot_data
map_language_to_ecosystem = sync_dependabot_mod.map_language_to_ecosystem
render_dependabot_yaml = sync_dependabot_mod.render_dependabot_yaml
sync_dependabot = sync_dependabot_mod.sync_dependabot


class TestDependabotSync(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.repo_root = Path(self.tmp_dir.name)

        # Setup minimal dummy repository structure
        (self.repo_root / "ci").mkdir(parents=True)
        (self.repo_root / "ci" / "requirements.txt").write_text("PyYAML==6.0.2\n")

        self.app_dir = self.repo_root / "application"
        self.app_dir.mkdir(parents=True)
        (self.app_dir / "Dockerfile").write_text("FROM alpine:3.20\n")

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_map_language_to_ecosystem(self) -> None:
        """Verifies mapping of supported languages to Dependabot package ecosystems."""
        self.assertEqual(map_language_to_ecosystem("node"), "npm")
        self.assertEqual(map_language_to_ecosystem("nodejs"), "npm")
        self.assertEqual(map_language_to_ecosystem("javascript"), "npm")
        self.assertEqual(map_language_to_ecosystem("typescript"), "npm")
        self.assertEqual(map_language_to_ecosystem("python"), "pip")
        self.assertEqual(map_language_to_ecosystem("py"), "pip")
        self.assertEqual(map_language_to_ecosystem("go"), "gomod")
        self.assertEqual(map_language_to_ecosystem("golang"), "gomod")
        self.assertEqual(map_language_to_ecosystem("java"), "maven")
        self.assertEqual(map_language_to_ecosystem("rust"), "cargo")
        self.assertEqual(map_language_to_ecosystem("csharp"), "nuget")
        self.assertEqual(map_language_to_ecosystem("dotnet"), "nuget")

        with self.assertRaises(ValueError):
            map_language_to_ecosystem("unsupported_lang_xyz")

    def test_node_generation(self) -> None:
        """Verifies Node.js configuration generates valid YAML with /application -> npm + docker."""
        (self.app_dir / "package.json").write_text('{"name": "app"}\n')

        config = {
            "services": [
                {
                    "name": "app",
                    "path": "application",
                    "language": "node",
                    "dockerfile": "application/Dockerfile",
                }
            ]
        }

        data = generate_dependabot_data(repo_root=self.repo_root, config=config)
        rendered_yaml = render_dependabot_yaml(data)

        # 1. Valid YAML parsing
        parsed = yaml.safe_load(rendered_yaml)
        self.assertEqual(parsed["version"], 2)
        updates = parsed["updates"]

        # 2. GitHub Actions in root
        gha = [u for u in updates if u["package-ecosystem"] == "github-actions"]
        self.assertEqual(len(gha), 1)
        self.assertEqual(gha[0]["directory"], "/")
        self.assertIn("actions", gha[0]["groups"])

        # 3. Pip in /ci
        ci_pip = [u for u in updates if u["package-ecosystem"] == "pip" and u["directory"] == "/ci"]
        self.assertEqual(len(ci_pip), 1)
        self.assertIn("ci-dependencies", ci_pip[0]["groups"])

        # 4. NPM in /application
        app_npm = [u for u in updates if u["package-ecosystem"] == "npm" and u["directory"] == "/application"]
        self.assertEqual(len(app_npm), 1)
        self.assertEqual(app_npm[0]["commit-message"]["prefix"], "fix(deps)")
        self.assertIn("dev-dependencies", app_npm[0]["groups"])
        self.assertIn("production-dependencies", app_npm[0]["groups"])

        # 5. Docker in /application
        app_docker = [u for u in updates if u["package-ecosystem"] == "docker" and u["directory"] == "/application"]
        self.assertEqual(len(app_docker), 1)
        self.assertIn("docker-images", app_docker[0]["groups"])

        # 6. Ensure no irrelevant ecosystems for /application
        other_app = [
            u for u in updates
            if u["directory"] == "/application" and u["package-ecosystem"] not in ("npm", "docker")
        ]
        self.assertEqual(len(other_app), 0, f"Found unexpected ecosystems for /application: {other_app}")

    def test_python_generation(self) -> None:
        """Verifies Python configuration generates valid YAML with /application -> pip + docker."""
        (self.app_dir / "requirements.txt").write_text("requests==2.32.3\n")

        config = {
            "services": [
                {
                    "name": "app",
                    "path": "application",
                    "language": "python",
                    "dockerfile": "application/Dockerfile",
                }
            ]
        }

        data = generate_dependabot_data(repo_root=self.repo_root, config=config)
        rendered_yaml = render_dependabot_yaml(data)

        # 1. Valid YAML parsing
        parsed = yaml.safe_load(rendered_yaml)
        self.assertEqual(parsed["version"], 2)
        updates = parsed["updates"]

        # 2. Pip in /application
        app_pip = [u for u in updates if u["package-ecosystem"] == "pip" and u["directory"] == "/application"]
        self.assertEqual(len(app_pip), 1)
        self.assertEqual(app_pip[0]["commit-message"]["prefix"], "fix(deps)")
        self.assertIn("dependencies", app_pip[0]["groups"])

        # 3. Docker in /application
        app_docker = [u for u in updates if u["package-ecosystem"] == "docker" and u["directory"] == "/application"]
        self.assertEqual(len(app_docker), 1)

        # 4. Ensure no npm for /application
        app_npm = [u for u in updates if u["package-ecosystem"] == "npm" and u["directory"] == "/application"]
        self.assertEqual(len(app_npm), 0, "npm must not be configured when language is python")

    def test_go_java_rust_ecosystems(self) -> None:
        """Verifies Go, Java, and Rust ecosystems map to gomod, maven, and cargo."""
        ecosystem_cases = [
            ("go", "gomod"),
            ("java", "maven"),
            ("rust", "cargo"),
        ]
        for lang, expected_eco in ecosystem_cases:
            with self.subTest(lang=lang):
                config = {
                    "services": [
                        {
                            "name": "service",
                            "path": "application",
                            "language": lang,
                            "dockerfile": "application/Dockerfile",
                        }
                    ]
                }
                data = generate_dependabot_data(repo_root=self.repo_root, config=config)
                updates = data["updates"]
                matching = [
                    u for u in updates
                    if u["directory"] == "/application" and u["package-ecosystem"] == expected_eco
                ]
                self.assertEqual(len(matching), 1, f"Expected {expected_eco} for language {lang}")

    def test_sync_dependabot_idempotent(self) -> None:
        """Verifies sync_dependabot is idempotent (second run reports changed=False)."""
        (self.app_dir / "package.json").write_text('{"name": "app"}\n')
        config_file = self.repo_root / "pipeline.config.yaml"
        config_file.write_text("version: 1\nservices:\n  - name: app\n    path: application\n")
        dependabot_file = self.repo_root / ".github" / "dependabot.yml"

        # First run: writes file, changed=True
        changed1, _ = sync_dependabot(
            config_path=config_file,
            dependabot_path=dependabot_file,
            repo_root=self.repo_root,
        )
        self.assertTrue(changed1)
        self.assertTrue(dependabot_file.is_file())

        # Second run: file already up-to-date, changed=False
        changed2, _ = sync_dependabot(
            config_path=config_file,
            dependabot_path=dependabot_file,
            repo_root=self.repo_root,
        )
        self.assertFalse(changed2)


if __name__ == "__main__":
    unittest.main()
