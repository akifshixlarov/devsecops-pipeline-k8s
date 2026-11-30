#!/usr/bin/env python3
"""
Unit and negative tests for Stage 5 Enterprise Preflight & Provider Boundary.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_DIR = REPO_ROOT / "ci"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


resolver = _load("resolve_config", CI_DIR / "resolve-config.py")


def _python_bin_for_bash() -> str:
    exe = sys.executable
    if os.name == "nt" and len(exe) >= 2 and exe[1] == ":":
        return f"/mnt/{exe[0].lower()}{exe[2:].replace(chr(92), '/')}"
    return exe


class TestStage5Preflight(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="stage5-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. Local mode preflight runs end-to-end and prints structured table
    def test_preflight_local_mode_prints_table_and_remediation(self) -> None:
        env = dict(os.environ)
        env["PYTHON_BIN"] = _python_bin_for_bash()
        proc = subprocess.run(
            ["bash", "ci/preflight.sh", "--mode", "local"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        out = proc.stdout + "\n" + proc.stderr
        self.assertIn("=== Enterprise Preflight Doctor (mode: local) ===", out)
        self.assertIn("STATUS | CHECK", out)
        self.assertIn("Config & Resolution", out)
        self.assertIn("Policy Floor & Exceptions", out)
        self.assertIn("Trust Policy Identity", out)
        self.assertIn("CODEOWNERS Anti-Bypass", out)

    # 2. CI mode fails closed when required secrets / provider / DefectDojo are missing
    def test_preflight_ci_mode_fails_closed_on_missing_secrets(self) -> None:
        env = dict(os.environ)
        for k in (
            "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID",
            "DD_API_KEY", "DEFECTDOJO_API_KEY", "DD_URL", "DEFECTDOJO_URL",
        ):
            env.pop(k, None)
        env["PYTHON_BIN"] = _python_bin_for_bash()
        env["WSLENV"] = "PYTHON_BIN"
        proc = subprocess.run(
            ["bash", "ci/preflight.sh", "--mode", "ci"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FAIL", proc.stdout)
        self.assertIn("gh secret set AZURE_CLIENT_ID", proc.stdout)
        self.assertIn("gh secret set DD_API_KEY", proc.stdout)

    # 3. Secret redaction test (MOCK secrets never leaked to stdout/stderr)
    def test_preflight_never_leaks_secret_values(self) -> None:
        mock_dd = "-".join(["mock", "dd", "token", "987654321"])
        mock_az = "-".join(["mock", "az", "client", "123456789"])
        mock_tenant = "-".join(["tenant", "mock", "xyz"])
        mock_sub = "-".join(["sub", "mock", "xyz"])
        env = dict(os.environ)
        env["PYTHON_BIN"] = _python_bin_for_bash()
        env["DEFECTDOJO_API_KEY"] = mock_dd
        env["DD_API_KEY"] = mock_dd
        env["DEFECTDOJO_URL"] = "http://127.0.0.1:1"
        env["DD_URL"] = "http://127.0.0.1:1"
        env["AZURE_CLIENT_ID"] = mock_az
        env["AZURE_TENANT_ID"] = mock_tenant  # gitleaks:allow
        env["AZURE_SUBSCRIPTION_ID"] = mock_sub  # gitleaks:allow
        env["WSLENV"] = ":".join([
            "PYTHON_BIN", "DEFECTDOJO_API_KEY", "DD_API_KEY", "DEFECTDOJO_URL", "DD_URL",
            "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID",
        ])

        proc = subprocess.run(
            ["bash", "ci/preflight.sh", "--mode", "ci"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        combined = proc.stdout + "\n" + proc.stderr
        self.assertNotIn(mock_dd, combined)
        self.assertNotIn(mock_az, combined)
        self.assertNotIn(mock_tenant, combined)
        self.assertNotIn(mock_sub, combined)
        self.assertIn("SET (length", combined)

    # 4. Provider boundary routing test (azure exists; unsupported provider fails closed)
    def test_provider_boundary_routing_and_unsupported_provider_fails(self) -> None:
        self.assertTrue((CI_DIR / "providers" / "azure" / "login.sh").is_file())
        self.assertTrue((CI_DIR / "providers" / "azure" / "registry-push-quarantine.sh").is_file())
        self.assertTrue((CI_DIR / "providers" / "azure" / "registry-promote-lock.sh").is_file())
        self.assertTrue((CI_DIR / "providers" / "azure" / "cluster-login.sh").is_file())
        self.assertTrue((CI_DIR / "providers" / "azure" / "preflight-checks.sh").is_file())

        bad_cfg = yaml.safe_load((REPO_ROOT / "pipeline.config.yaml").read_text(encoding="utf-8"))
        bad_cfg["provider"] = "aws"
        bad_path = self.tmp / "bad-provider.yaml"
        bad_path.write_text(yaml.safe_dump(bad_cfg), encoding="utf-8")

        with self.assertRaises(ValueError):
            resolver.resolve_configuration(bad_path, REPO_ROOT / "pipeline.config.schema.json")


if __name__ == "__main__":
    unittest.main()
