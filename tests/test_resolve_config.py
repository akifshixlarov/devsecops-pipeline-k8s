#!/usr/bin/env python3
"""
Unit tests for Stage 2 Central Configuration Engine (`ci/resolve-config.py`).
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "pipeline.config.schema.json"
POLICY_PATH = REPO_ROOT / "ci" / "policy.yaml"
RESOLVER_PATH = REPO_ROOT / "ci" / "resolve-config.py"


def _load_resolver():
    spec = importlib.util.spec_from_file_location("resolve_config", RESOLVER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


resolver = _load_resolver()


class TestResolveConfig(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="resolve-cfg-test-"))
        (self.tmp / "ci").mkdir(parents=True)
        shutil.copy2(POLICY_PATH, self.tmp / "ci" / "policy.yaml")
        shutil.copy2(SCHEMA_PATH, self.tmp / "pipeline.config.schema.json")
        (self.tmp / "security" / "cosign").mkdir(parents=True)
        (self.tmp / "security" / "cosign" / "trust-policy.env").write_text(
            'CERT_OIDC_ISSUER="https://token.actions.githubusercontent.com"\n', encoding="utf-8"
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _base_config(self, services: list[dict], **extra) -> dict:
        cfg = {
            "version": 1,
            "provider": "azure",
            "cloud": {
                "acr_name": "testcompanyacr",
                "aks_cluster_name": "test-aks",
                "aks_resource_group": "test-rg",
                "namespace": "test-ns",
            },
            "defectdojo": {
                "url": "https://dd.example.com",
                "product_name": "test-product",
            },
            "services": services,
        }
        cfg.update(extra)
        return cfg

    def _write_cfg(self, cfg: dict, filename: str = "pipeline.config.yaml") -> Path:
        p = self.tmp / filename
        p.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        return p

    def _make_service(
        self,
        rel_dir: str,
        dockerfile_body: str,
        files: dict[str, str],
    ) -> None:
        sdir = self.tmp / rel_dir
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "Dockerfile").write_text(dockerfile_body, encoding="utf-8")
        for fname, content in files.items():
            fpath = sdir / fname
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8")

    # 1. Real repository config resolution
    def test_repo_default_config_resolves_with_provenance(self) -> None:
        resolved = resolver.resolve_configuration(
            REPO_ROOT / "pipeline.config.yaml",
            SCHEMA_PATH,
        )
        self.assertEqual(resolved["provider"]["value"], "azure")
        self.assertEqual(resolved["provider"]["source"], "config")
        svc = resolved["services"][0]
        self.assertEqual(svc["port"]["value"], 3000)
        self.assertEqual(svc["port"]["source"], "detected")
        self.assertEqual(svc["user"]["value"], {"uid": 65532, "gid": 65532})
        self.assertEqual(svc["user"]["source"], "detected")
        self.assertEqual(svc["probe"]["value"], {"type": "httpGet", "path": "/health", "port": 3000})
        self.assertEqual(svc["probe"]["source"], "config")
        self.assertEqual(svc["lockfile"]["value"]["status"], "present")
        self.assertIn("javascript", svc["languages"]["value"])

    # 2. Monorepo multi-service resolution & probe fallback (tcpSocket)
    def test_monorepo_multi_service_and_tcpsocket_probe(self) -> None:
        self._make_service(
            "services/api",
            "FROM python:3.12-slim\nUSER 10001:10001\nEXPOSE 8000/tcp\n",
            {"app.py": "print('hi')\n", "requirements.txt": "fastapi==0.115.0\n"},
        )
        self._make_service(
            "services/worker",
            "FROM golang:1.22 AS builder\nEXPOSE 9999\nFROM gcr.io/distroless/static:nonroot\nARG WORKER_PORT=9000\nUSER 65532:65532\nEXPOSE ${WORKER_PORT}\n",
            {"main.go": "package main\nfunc main(){}\n", "go.mod": "module w\n", "go.sum": ""},
        )
        cfg = self._base_config([
            {"name": "api", "path": "services/api", "dockerfile": "services/api/Dockerfile", "health_path": "/healthz"},
            {"name": "worker", "path": "services/worker", "dockerfile": "services/worker/Dockerfile"},
        ])
        cfg_path = self._write_cfg(cfg)
        resolved = resolver.resolve_configuration(cfg_path, self.tmp / "pipeline.config.schema.json")

        self.assertEqual(len(resolved["services"]), 2)
        api_svc, worker_svc = resolved["services"]

        self.assertEqual(api_svc["languages"]["value"], ["python"])
        self.assertEqual(api_svc["port"]["value"], 8000)
        self.assertEqual(api_svc["probe"]["value"], {"type": "httpGet", "path": "/healthz", "port": 8000})

        self.assertEqual(worker_svc["languages"]["value"], ["go"])
        self.assertEqual(worker_svc["port"]["value"], 9000)
        self.assertEqual(worker_svc["port"]["source"], "detected")
        self.assertEqual(worker_svc["probe"]["value"], {"type": "tcpSocket", "port": 9000})
        self.assertEqual(worker_svc["probe"]["source"], "default")

    # 3. Schema validation failures
    def test_schema_rejects_missing_required_invalid_type_and_unknown_keys(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

        bad_missing = self._base_config([])
        bad_missing.pop("defectdojo")
        self.assertTrue(resolver.validate_schema(bad_missing, schema))

        bad_typo = self._base_config([
            {"name": "api", "path": "app", "dockerfile": "app/Dockerfile", "unknown_typo_key": 123}
        ])
        errs = resolver.validate_schema(bad_typo, schema)
        self.assertTrue(any("unknown_typo_key" in e for e in errs))

        bad_type = self._base_config([
            {"name": "api", "path": "app", "dockerfile": "app/Dockerfile", "port": "not-an-int"}
        ])
        self.assertTrue(resolver.validate_schema(bad_type, schema))

    # 4. Precedence: config overrides detected
    def test_precedence_config_overrides_detected(self) -> None:
        self._make_service(
            "svc",
            "FROM nginx:alpine\nUSER 10001:10001\nEXPOSE 80 443\n",
            {"index.js": "console.log(1);\n", "package.json": "{}"},
        )
        cfg = self._base_config([
            {
                "name": "svc",
                "path": "svc",
                "dockerfile": "svc/Dockerfile",
                "port": 8443,
                "hardening": {"run_as_user": 20002},
            }
        ])
        cfg_path = self._write_cfg(cfg)
        resolved = resolver.resolve_configuration(cfg_path, self.tmp / "pipeline.config.schema.json")
        svc = resolved["services"][0]
        self.assertEqual(svc["port"]["value"], 8443)
        self.assertEqual(svc["port"]["source"], "config")
        self.assertEqual(svc["user"]["value"], {"uid": 20002, "gid": 20002})
        self.assertEqual(svc["user"]["source"], "config")

    # 5. Dockerfile EXPOSE failures (ambiguous & missing)
    def test_dockerfile_expose_ambiguous_or_missing_fails(self) -> None:
        for label, df_body in [
            ("ambiguous", "FROM alpine\nUSER 10001\nEXPOSE 80 443\n"),
            ("missing", "FROM alpine\nUSER 10001\n"),
        ]:
            with self.subTest(label=label):
                self._make_service(f"svc-{label}", df_body, {"main.py": "pass\n"})
                cfg = self._base_config([
                    {"name": f"svc-{label}", "path": f"svc-{label}", "dockerfile": f"svc-{label}/Dockerfile"}
                ])
                cfg_path = self._write_cfg(cfg, f"cfg-{label}.yaml")
                with self.assertRaises(ValueError):
                    resolver.resolve_configuration(cfg_path, self.tmp / "pipeline.config.schema.json")

    # 6. Container USER edge cases
    def test_container_user_invalid_cases_fail(self) -> None:
        for label, user_line in [
            ("root", "USER root"),
            ("zero", "USER 0:0"),
            ("missing", ""),
            ("non-numeric", "USER appuser"),
        ]:
            with self.subTest(label=label):
                self._make_service(
                    f"u-{label}",
                    f"FROM alpine\n{user_line}\nEXPOSE 8080\n",
                    {"main.go": "package main\n"},
                )
                cfg = self._base_config([
                    {"name": f"u-{label}", "path": f"u-{label}", "dockerfile": f"u-{label}/Dockerfile"}
                ])
                cfg_path = self._write_cfg(cfg, f"u-{label}.yaml")
                with self.assertRaises(ValueError):
                    resolver.resolve_configuration(cfg_path, self.tmp / "pipeline.config.schema.json")

    # 7. Language & lockfile detection across ecosystems + empty source failure
    def test_language_and_lockfile_detection_ecosystems(self) -> None:
        ecosystems = [
            ("java-app", {"pom.xml": "<project/>", "App.java": "class App{}"}, "java", "present"),
            ("dotnet-app", {"MyApp.csproj": "<Project/>", "Program.cs": "class P{}"}, "csharp", "missing"),
        ]
        for name, files, expected_lang, expected_lock in ecosystems:
            with self.subTest(name=name):
                self._make_service(name, "FROM alpine\nUSER 10001\nEXPOSE 8080\n", files)
                langs, lock_info, _ = resolver.detect_languages_and_lockfile(self.tmp / name, self.tmp)
                self.assertIn(expected_lang, langs)
                self.assertEqual(lock_info["status"], expected_lock)

        # No recognizable source -> FAIL
        self._make_service("empty-svc", "FROM alpine\nUSER 10001\nEXPOSE 8080\n", {"README.txt": "docs"})
        with self.assertRaises(ValueError):
            resolver.detect_languages_and_lockfile(self.tmp / "empty-svc", self.tmp)

    # 8. Anti-bypass --base-config, expired exceptions & no partial output on CLI failure
    def test_antibypass_expired_exception_and_no_partial_output(self) -> None:
        self._make_service("app", "FROM alpine\nUSER 10001\nEXPOSE 8080\n", {"app.py": "pass\n"})
        base_cfg = self._base_config(
            [{"name": "app", "path": "app", "dockerfile": "app/Dockerfile"}],
            security={"fail_on_severities": ["critical", "high"], "dast_mode": "active"},
        )
        base_path = self._write_cfg(base_cfg, "base.yaml")

        pr_weak = self._base_config(
            [{"name": "app", "path": "app", "dockerfile": "app/Dockerfile"}],
            security={"fail_on_severities": ["critical"], "dast_mode": "baseline"},
        )
        pr_path = self._write_cfg(pr_weak, "pr-weak.yaml")
        with self.assertRaises(ValueError):
            resolver.resolve_configuration(pr_path, self.tmp / "pipeline.config.schema.json", base_path)

        # Expired exception
        expired_cfg = self._base_config(
            [{"name": "app", "path": "app", "dockerfile": "app/Dockerfile"}],
            exceptions=[{
                "id": "EXC-OLD-1",
                "scanner": "semgrep",
                "rule_or_finding": "js-eval",
                "justification": "legacy",
                "approver": "secops",
                "expires_at": "2026-10-01",
            }],
        )
        exp_path = self._write_cfg(expired_cfg, "expired.yaml")
        out_file = self.tmp / "resolved-should-not-exist.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(RESOLVER_PATH),
                "--config", str(exp_path),
                "--schema", str(self.tmp / "pipeline.config.schema.json"),
                "--output", str(out_file),
                "--today", "2026-11-30",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(out_file.exists())


if __name__ == "__main__":
    unittest.main()
