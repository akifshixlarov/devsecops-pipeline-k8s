#!/usr/bin/env python3
"""
Unit and regression tests for Stage 6 Multi-Language Proof Suite (`tests/test_stage6_multilang.py`).

Verifies:
  1. Language and lockfile detection across Node.js, Python, Go, Java, and .NET.
  2. Port and non-root UID/GID extraction from Dockerfiles across all 5 languages.
  3. Full config resolution and manifest rendering for all 5 languages simultaneously.
  4. Deterministic SAST RED/GREEN verification (RED fails closed exit 1; GREEN passes exit 0).
  5. SCA lockfile policy enforcement across all 5 languages.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_DIR = REPO_ROOT / "ci"
EXAMPLES_DIR = REPO_ROOT / "examples"
PACKS_PATH = REPO_ROOT / "security" / "semgrep" / "language-packs.yaml"
POLICY_PATH = CI_DIR / "policy.yaml"
CONFIG_SCHEMA_PATH = REPO_ROOT / "pipeline.config.schema.json"
TEMPLATES_DIR = REPO_ROOT / "k8s" / "templates"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


resolve_config = _load("resolve_config", CI_DIR / "resolve-config.py")
run_sast = _load("run_sast", CI_DIR / "run-sast.py")
run_sca = _load("run_sca", CI_DIR / "run-sca.py")
render_manifests = _load("render_manifests", CI_DIR / "render-manifests.py")
detect_port = _load("detect_port", CI_DIR / "detect_dast_port.py")
inspect_user = _load("inspect_user", CI_DIR / "inspect-image-user.py")


class TestStage6MultiLanguage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="stage6-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)
        (REPO_ROOT / ".test_stage6_config.yaml").unlink(missing_ok=True)

    def test_01_language_and_lockfile_detection(self) -> None:
        expected = {
            "nodejs": ("javascript", "present", "examples/nodejs/package-lock.json"),
            "python": ("python", "present", "examples/python/requirements.txt"),
            "go": ("go", "present", "examples/go/go.sum"),
            "java": ("java", "present", "examples/java/pom.xml"),
            "dotnet": ("csharp", "present", "examples/dotnet/packages.lock.json"),
        }
        for name, (exp_lang, exp_status, exp_file) in expected.items():
            svc_dir = EXAMPLES_DIR / name
            self.assertTrue(svc_dir.is_dir(), f"Service dir missing: {svc_dir}")
            langs, lock_info, evidence = resolve_config.detect_languages_and_lockfile(svc_dir, REPO_ROOT)
            self.assertIn(exp_lang, langs, f"{name}: expected {exp_lang} in {langs}")
            self.assertEqual(lock_info["status"], exp_status, f"{name}: expected status {exp_status}")
            self.assertIn(exp_file, lock_info["files"], f"{name}: expected {exp_file} in {lock_info['files']}")

    def test_02_dockerfile_port_and_user_detection(self) -> None:
        expected_meta = {
            "nodejs": (3000, 65532, 65532),
            "python": (8000, 10001, 10001),
            "go": (8080, 10002, 10002),
            "java": (8081, 10003, 10003),
            "dotnet": (5000, 10004, 10004),
        }
        for name, (exp_port, exp_uid, exp_gid) in expected_meta.items():
            df = EXAMPLES_DIR / name / "Dockerfile"
            self.assertTrue(df.is_file(), f"Dockerfile missing: {df}")
            port = detect_port.detect_port_from_dockerfile(df)
            self.assertEqual(port, exp_port, f"{name}: expected port {exp_port}, got {port}")
            uid, gid = inspect_user.inspect_dockerfile_user(df)
            self.assertEqual((uid, gid), (exp_uid, exp_gid), f"{name}: expected user {exp_uid}:{exp_gid}")

    def test_03_full_multiservice_config_resolution(self) -> None:
        cfg_data = {
            "version": 1,
            "provider": "azure",
            "cloud": {
                "acr_name": "crmultilangtest",
                "aks_cluster_name": "aks-multilang-test",
                "aks_resource_group": "rg-multilang-test",
                "namespace": "multilang-test",
            },
            "services": [
                {
                    "name": "svc-node",
                    "path": "examples/nodejs",
                    "dockerfile": "examples/nodejs/Dockerfile",
                    "health_path": "/health",
                },
                {
                    "name": "svc-python",
                    "path": "examples/python",
                    "dockerfile": "examples/python/Dockerfile",
                    "health_path": "/health",
                },
                {
                    "name": "svc-go",
                    "path": "examples/go",
                    "dockerfile": "examples/go/Dockerfile",
                    "health_path": "/health",
                },
                {
                    "name": "svc-java",
                    "path": "examples/java",
                    "dockerfile": "examples/java/Dockerfile",
                    "health_path": "/health",
                },
                {
                    "name": "svc-dotnet",
                    "path": "examples/dotnet",
                    "dockerfile": "examples/dotnet/Dockerfile",
                    "health_path": "/health",
                },
            ],
            "security": {
                "fail_on_severities": ["critical", "high"],
                "trust_policy_file": "security/cosign/trust-policy.env",
            },
            "defectdojo": {
                "url": "http://127.0.0.1:8080",
                "product_name": "multilang-test",
            },
        }

        test_cfg = REPO_ROOT / ".test_stage6_config.yaml"
        test_cfg.write_text(yaml.dump(cfg_data), encoding="utf-8")

        resolved = resolve_config.resolve_configuration(
            config_path=test_cfg,
            schema_path=CONFIG_SCHEMA_PATH,
        )

        resolved_svcs = {s["name"]["value"]: s for s in resolved["services"]}
        self.assertEqual(len(resolved_svcs), 5)

        self.assertEqual(resolved_svcs["svc-node"]["port"]["value"], 3000)
        self.assertEqual(resolved_svcs["svc-node"]["user"]["value"]["uid"], 65532)
        self.assertEqual(resolved_svcs["svc-node"]["languages"]["value"], ["javascript"])

        self.assertEqual(resolved_svcs["svc-python"]["port"]["value"], 8000)
        self.assertEqual(resolved_svcs["svc-python"]["user"]["value"]["uid"], 10001)
        self.assertEqual(resolved_svcs["svc-python"]["languages"]["value"], ["python"])

        self.assertEqual(resolved_svcs["svc-go"]["port"]["value"], 8080)
        self.assertEqual(resolved_svcs["svc-go"]["user"]["value"]["uid"], 10002)
        self.assertEqual(resolved_svcs["svc-go"]["languages"]["value"], ["go"])

        self.assertEqual(resolved_svcs["svc-java"]["port"]["value"], 8081)
        self.assertEqual(resolved_svcs["svc-java"]["user"]["value"]["uid"], 10003)
        self.assertEqual(resolved_svcs["svc-java"]["languages"]["value"], ["java"])

        self.assertEqual(resolved_svcs["svc-dotnet"]["port"]["value"], 5000)
        self.assertEqual(resolved_svcs["svc-dotnet"]["user"]["value"]["uid"], 10004)
        self.assertEqual(resolved_svcs["svc-dotnet"]["languages"]["value"], ["csharp"])

    def test_04_multilang_manifest_rendering(self) -> None:
        cfg_data = {
            "version": 1,
            "provider": "azure",
            "cloud": {
                "acr_name": "crmultilangtest",
                "aks_cluster_name": "aks-multilang-test",
                "aks_resource_group": "rg-multilang-test",
                "namespace": "multilang-test",
            },
            "services": [
                {
                    "name": "svc-node",
                    "path": "examples/nodejs",
                    "dockerfile": "examples/nodejs/Dockerfile",
                    "health_path": "/health",
                },
                {
                    "name": "svc-go",
                    "path": "examples/go",
                    "dockerfile": "examples/go/Dockerfile",
                    "health_path": "/health",
                },
            ],
            "security": {
                "fail_on_severities": ["critical", "high"],
                "trust_policy_file": "security/cosign/trust-policy.env",
            },
            "defectdojo": {
                "url": "http://127.0.0.1:8080",
                "product_name": "multilang-test",
            },
        }

        test_cfg = REPO_ROOT / ".test_stage6_config.yaml"
        test_cfg.write_text(yaml.dump(cfg_data), encoding="utf-8")

        resolved = resolve_config.resolve_configuration(
            config_path=test_cfg,
            schema_path=CONFIG_SCHEMA_PATH,
        )
        resolved_path = self.tmp / "resolved.json"
        resolved_path.write_text(json.dumps(resolved), encoding="utf-8")

        out_k8s = self.tmp / "rendered_k8s"
        manifests = render_manifests.render_all(
            resolved_path=resolved_path,
            image_digests={
                "svc-node": "crmultilangtest.azurecr.io/svc-node@sha256:" + "a" * 64,
                "svc-go": "crmultilangtest.azurecr.io/svc-go@sha256:" + "b" * 64,
            },
            default_digest=None,
            templates_dir=TEMPLATES_DIR,
            output_dir=out_k8s,
            git_commit="testcommit123",
            pipeline_run_url="https://github.com/org/repo/actions/runs/1",
        )

        self.assertTrue(len(manifests) > 0)
        node_dep = (out_k8s / "services" / "svc-node" / "deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("containerPort: 3000", node_dep)
        self.assertIn("runAsUser: 65532", node_dep)

        go_dep = (out_k8s / "services" / "svc-go" / "deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("containerPort: 8080", go_dep)
        self.assertIn("runAsUser: 10002", go_dep)

    def test_05_sca_lockfile_policy_enforcement(self) -> None:
        policy_cfg = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
        for lang in ["nodejs", "python", "go", "java", "dotnet"]:
            lock_info = {"status": "present", "files": ["lockfile"]}
            run_sca.check_lockfile_policy(f"svc-{lang}", lock_info, policy_cfg, [])

        with self.assertRaises(ValueError) as ctx:
            run_sca.check_lockfile_policy("svc-missing", {"status": "missing"}, policy_cfg, [])
        self.assertIn("Lockfile siyasəti pozuntusu", str(ctx.exception))

    def test_06_sast_red_green_all_languages(self) -> None:
        """
        Executes SAST across all 5 languages.
        Verifies GREEN passes (exit 0) and RED fails closed (exit 1) with exact rule IDs.
        """
        targets = [
            ("nodejs", ["javascript"], "server.red.js.fixture", "server.red.js", "capstone-eval-like-construct"),
            ("python", ["python"], "app.red.py.fixture", "app.red.py", "python-subprocess-shell-true"),
            ("go", ["go"], "main.red.go.fixture", "main.red.go", "go-exec-command"),
            ("java", ["java"], "src/main/java/App.red.java.fixture", "src/main/java/App.red.java", "java-runtime-exec"),
            ("dotnet", ["csharp"], "Program.red.cs.fixture", "Program.red.cs", "csharp-process-start"),
        ]

        for name, lang_list, red_fix_rel, red_target_rel, expected_rule_sub in targets:
            svc_dir = EXAMPLES_DIR / name
            red_fixture = svc_dir / red_fix_rel
            red_dest = svc_dir / red_target_rel
            self.assertTrue(red_fixture.is_file(), f"Fixture missing: {red_fixture}")

            resolved_data = {
                "services": [{
                    "name": {"value": f"sample-{name}", "source": "config", "evidence": "test"},
                    "path": {"value": f"examples/{name}", "source": "config", "evidence": "test"},
                    "languages": {"value": lang_list, "source": "detected", "evidence": "test"},
                }]
            }
            res_file = self.tmp / f"resolved_{name}.json"
            res_file.write_text(json.dumps(resolved_data), encoding="utf-8")

            # 1. GREEN verification (clean code)
            out_green = self.tmp / f"report_green_{name}.json"
            green_exit = run_sast.run_sast(
                resolved_path=res_file,
                packs_path=PACKS_PATH,
                policy_path=POLICY_PATH,
                config_path=REPO_ROOT / "pipeline.config.yaml",
                output_json=out_green,
                offline=True,
            )
            self.assertEqual(green_exit, 0, f"Language {name} GREEN run failed with exit {green_exit}")
            green_rep = json.loads(out_green.read_text(encoding="utf-8"))
            self.assertEqual(len(green_rep.get("results", [])), 0, f"Expected 0 findings in GREEN for {name}")

            # 2. RED verification (vulnerable fixture temporarily staged)
            shutil.copy(red_fixture, red_dest)
            try:
                out_red = self.tmp / f"report_red_{name}.json"
                red_exit = run_sast.run_sast(
                    resolved_path=res_file,
                    packs_path=PACKS_PATH,
                    policy_path=POLICY_PATH,
                    config_path=REPO_ROOT / "pipeline.config.yaml",
                    output_json=out_red,
                    offline=True,
                )
                self.assertNotEqual(red_exit, 0, f"Language {name} RED run did NOT block (exit {red_exit})")
                self.assertEqual(red_exit, 1, f"Language {name} RED expected exit code 1, got {red_exit}")

                red_rep = json.loads(out_red.read_text(encoding="utf-8"))
                rule_ids = [r["check_id"] for r in red_rep.get("results", [])]
                matched = any(expected_rule_sub in rid for rid in rule_ids)
                self.assertTrue(
                    matched,
                    f"Language {name} RED run did not match expected rule '{expected_rule_sub}'. Triggered: {rule_ids}",
                )
            finally:
                red_dest.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
