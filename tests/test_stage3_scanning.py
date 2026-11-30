#!/usr/bin/env python3
"""
Unit and negative tests for Stage 3 Language-Agnostic Scanning (`ci/run-sast.py` & `ci/run-sca.py`).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_DIR = REPO_ROOT / "ci"
PACKS_PATH = REPO_ROOT / "security" / "semgrep" / "language-packs.yaml"
POLICY_PATH = CI_DIR / "policy.yaml"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


run_sast = _load("run_sast", CI_DIR / "run-sast.py")
run_sca = _load("run_sca", CI_DIR / "run-sca.py")


class TestStage3Scanning(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="stage3-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. Rule pack selection per detected language from resolved-config.json
    def test_semgrep_pack_selection_per_language(self) -> None:
        packs_cfg = yaml.safe_load(PACKS_PATH.read_text(encoding="utf-8"))
        cfgs_py = run_sast.build_semgrep_configs(["python"], packs_cfg, REPO_ROOT, offline=False)
        self.assertIn("p/default", cfgs_py)
        self.assertIn("p/security-audit", cfgs_py)
        self.assertIn("p/python", cfgs_py)
        self.assertIn("security/semgrep/rules/python", cfgs_py)
        self.assertNotIn("p/javascript", cfgs_py)
        self.assertNotIn("auto", cfgs_py)

        cfgs_go_offline = run_sast.build_semgrep_configs(["go"], packs_cfg, REPO_ROOT, offline=True)
        self.assertEqual(cfgs_go_offline, ["security/semgrep/rules/go"])

    # 2. Fail-closed: zero languages detected
    def test_sast_fails_on_zero_languages(self) -> None:
        packs_cfg = yaml.safe_load(PACKS_PATH.read_text(encoding="utf-8"))
        with self.assertRaises(ValueError):
            run_sast.build_semgrep_configs([], packs_cfg, REPO_ROOT, offline=True)

    # 3. Fail-closed: zero rules loaded
    def test_sast_fails_on_zero_rules_loaded(self) -> None:
        svc_dir = self.tmp / "py-app"
        svc_dir.mkdir()
        (svc_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")
        doc = {"results": [], "errors": [], "paths": {"scanned": ["py-app/main.py"]}}
        with self.assertRaises(ValueError) as ctx:
            run_sast.validate_semgrep_output(doc, 0, "Ran 0 rules on 1 files: 0 findings.", svc_dir)
        self.assertIn("0 qayda", str(ctx.exception))

    # 4. Fail-closed: zero files scanned while source files exist
    def test_sast_fails_on_zero_files_scanned_with_source(self) -> None:
        svc_dir = self.tmp / "go-app"
        svc_dir.mkdir()
        (svc_dir / "main.go").write_text("package main\n", encoding="utf-8")
        doc = {"results": [], "errors": [], "paths": {"scanned": []}}
        with self.assertRaises(ValueError) as ctx:
            run_sast.validate_semgrep_output(doc, 0, "Ran 5 rules on 0 files: 0 findings.", svc_dir)
        self.assertIn("0 fayl skan etdi", str(ctx.exception))

    # 5. Fail-closed: Semgrep crash / non-zero exit / internal errors / missing report
    def test_sast_fails_on_semgrep_crash_and_missing_report(self) -> None:
        svc_dir = self.tmp / "js-app"
        svc_dir.mkdir()
        (svc_dir / "index.js").write_text("console.log(1);\n", encoding="utf-8")

        with self.assertRaises(ValueError):
            run_sast.validate_semgrep_output({"results": [], "errors": []}, 2, "fatal crash", svc_dir)

        with self.assertRaises(ValueError):
            run_sast.validate_semgrep_output(
                {"results": [], "errors": [{"message": "bad yaml"}], "paths": {"scanned": ["index.js"]}},
                0,
                "Ran 1 rule on 1 file",
                svc_dir,
            )

        # Missing report on disk after mocked Semgrep call
        resolved_path = self.tmp / "resolved-config.json"
        resolved_path.write_text(json.dumps({
            "services": [{
                "name": {"value": "js-app"},
                "path": {"value": "js-app"},
                "languages": {"value": ["javascript"]},
            }]
        }), encoding="utf-8")

        with mock.patch.object(run_sast, "_find_semgrep_cmd", return_value=("semgrep", False)):
            with mock.patch.object(run_sast, "_run_tool") as m_run:
                m_run.return_value = mock.Mock(returncode=1, stderr="crash", stdout="")
                rc = run_sast.run_sast(
                    resolved_path=resolved_path,
                    packs_path=PACKS_PATH,
                    policy_path=POLICY_PATH,
                    config_path=self.tmp / "missing.yaml",
                    output_json=self.tmp / "out.json",
                    offline=True,
                )
        self.assertNotEqual(rc, 0)
        self.assertFalse((self.tmp / "out.json").exists())

    # 6. Fail-closed: Trivy crash / missing output / missing lockfile policy violation
    def test_sca_fails_on_missing_lockfile_and_trivy_crash(self) -> None:
        policy_cfg = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))

        # Missing lockfile without exception -> FAIL
        with self.assertRaises(ValueError):
            run_sca.check_lockfile_policy("py-app", {"status": "missing", "files": []}, policy_cfg, [])

        # Missing lockfile WITH valid exception -> PASS
        run_sca.check_lockfile_policy(
            "py-app",
            {"status": "missing", "files": []},
            policy_cfg,
            [{"scanner": "trivy-sca", "rule_or_finding": "missing-lockfile"}],
        )

        # Trivy crash / missing output file
        resolved_path = self.tmp / "resolved-config.json"
        resolved_path.write_text(json.dumps({
            "services": [{
                "name": {"value": "app"},
                "path": {"value": "app"},
                "lockfile": {"value": {"status": "present", "files": ["app/package-lock.json"]}},
            }]
        }), encoding="utf-8")

        with mock.patch.object(run_sca, "_find_trivy_cmd", return_value=("trivy", False)):
            with mock.patch.object(run_sca, "_run_tool") as m_run:
                m_run.return_value = mock.Mock(returncode=1, stderr="trivy db error", stdout="")
                rc = run_sca.run_sca(
                    resolved_path=resolved_path,
                    policy_path=POLICY_PATH,
                    config_path=self.tmp / "missing.yaml",
                    output_json=self.tmp / "sca.json",
                    output_sbom=self.tmp / "sbom.json",
                )
        self.assertNotEqual(rc, 0)
        self.assertFalse((self.tmp / "sca.json").exists())

    # 7. Exception filtering: only valid non-expired exceptions filter; unexempted still block
    def test_exception_filtering_sast_and_sca(self) -> None:
        sast_doc = {
            "results": [
                {"check_id": "security.semgrep.rules.python.python-no-eval", "path": "a.py", "start": {"line": 1}, "extra": {"severity": "ERROR"}},
                {"check_id": "security.semgrep.rules.python.python-subprocess-shell-true", "path": "a.py", "start": {"line": 2}, "extra": {"severity": "ERROR"}},
            ]
        }
        filtered_sast, cnt_sast = run_sast.filter_semgrep_exceptions(
            sast_doc,
            [{"scanner": "semgrep", "rule_or_finding": "python-no-eval"}],
        )
        self.assertEqual(cnt_sast, 1)
        self.assertEqual(len(filtered_sast["results"]), 1)
        self.assertIn("python-subprocess-shell-true", filtered_sast["results"][0]["check_id"])

        sca_doc = {
            "Results": [{
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2026-9999", "Severity": "CRITICAL"},
                ],
            }]
        }
        filtered_sca, cnt_sca = run_sca.filter_trivy_exceptions(
            sca_doc,
            [{"scanner": "trivy-sca", "rule_or_finding": "CVE-2026-0001"}],
        )
        self.assertEqual(cnt_sca, 1)
        remaining = filtered_sca["Results"][0]["Vulnerabilities"]
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["VulnerabilityID"], "CVE-2026-9999")


if __name__ == "__main__":
    unittest.main()
