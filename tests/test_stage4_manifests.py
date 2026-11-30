#!/usr/bin/env python3
"""
Unit and negative tests for Stage 4 Kubernetes Manifest Renderer & Hardening Validator.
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
TEMPLATES_DIR = REPO_ROOT / "k8s" / "templates"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


renderer = _load("render_manifests", CI_DIR / "render-manifests.py")
hardening = _load("validate_hardening", CI_DIR / "validate-hardening.py")

VALID_DIGEST = "myorgacr.azurecr.io/payments/api@sha256:" + ("a" * 64)


class TestStage4Manifests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="stage4-test-"))
        self.trust_file = self.tmp / "trust-policy.env"
        self.trust_file.write_text(
            'CERT_OIDC_ISSUER="https://token.actions.githubusercontent.com"\n'
            'CERT_IDENTITY_REGEXP="^https://github\\.com/acme-corp/payments/\\.github/workflows/build\\.yml@refs/heads/main$"\n',
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_resolved(self, services: list[dict], filename: str = "resolved.json") -> Path:
        doc = {
            "schema_version": {"value": 1, "source": "config", "evidence": "test"},
            "provider": {"value": "azure", "source": "config", "evidence": "test"},
            "cloud": {
                "acr_name": {"value": "myorgacr", "source": "config", "evidence": "test"},
                "aks_cluster_name": {"value": "myorg-aks", "source": "config", "evidence": "test"},
                "aks_resource_group": {"value": "myorg-rg", "source": "config", "evidence": "test"},
                "namespace": {"value": "payments-prod", "source": "config", "evidence": "test"},
            },
            "security": {
                "trust_policy_file": {"value": str(self.trust_file), "source": "config", "evidence": "test"},
            },
            "services": services,
        }
        p = self.tmp / filename
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return p

    # 1. Zero leftover 3000, /health, 65532, or personal owner defaults
    def test_rendered_manifests_have_zero_hardcoded_defaults(self) -> None:
        resolved_path = self._write_resolved([{
            "name": {"value": "billing-api"},
            "image_repo": {"value": "payments/billing-api"},
            "port": {"value": 8080},
            "user": {"value": {"uid": 10001, "gid": 10001}},
            "probe": {"value": {"type": "httpGet", "path": "/readyz", "port": 8080}},
            "extra_writable_paths": {"value": ["/tmp", "/var/cache/app"]},
        }])
        out_dir = self.tmp / "out"
        written = renderer.render_all(
            resolved_path=resolved_path,
            image_digests={"billing-api": VALID_DIGEST},
            default_digest=None,
            templates_dir=TEMPLATES_DIR,
            output_dir=out_dir,
            git_commit="abc1234",
            pipeline_run_url="https://github.com/acme-corp/payments/actions/runs/1",
            repo_root=self.tmp,
        )
        self.assertGreaterEqual(len(written), 7)

        all_text = "\n".join(p.read_text(encoding="utf-8") for p in written)
        for forbidden in ("3000", "/health\n", "65532", "akifshixlarov", "capstone"):
            self.assertNotIn(forbidden, all_text, f"Unexpected hardcoded value found: {forbidden}")

        # Verify Deployment values
        dep = yaml.safe_load((out_dir / "services" / "billing-api" / "deployment.yaml").read_text(encoding="utf-8"))
        self.assertEqual(dep["metadata"]["namespace"], "payments-prod")
        self.assertEqual(dep["spec"]["template"]["spec"]["securityContext"]["runAsUser"], 10001)
        c = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(c["ports"][0]["containerPort"], 8080)
        self.assertEqual(c["readinessProbe"]["httpGet"]["path"], "/readyz")
        self.assertEqual(c["securityContext"]["readOnlyRootFilesystem"], True)
        self.assertEqual(c["securityContext"]["allowPrivilegeEscalation"], False)
        self.assertEqual(len(c["volumeMounts"]), 2)
        self.assertEqual(c["volumeMounts"][1]["mountPath"], "/var/cache/app")

        # Verify Kyverno policy values
        kyv = list(yaml.safe_load_all((out_dir / "policy" / "kyverno-billing-api.yaml").read_text(encoding="utf-8")))
        self.assertEqual(kyv[0]["spec"]["rules"][0]["match"]["any"][0]["resources"]["namespaces"], ["payments-prod"])
        self.assertIn("myorgacr.azurecr.io/payments/billing-api*", kyv[0]["spec"]["rules"][0]["verifyImages"][0]["imageReferences"])
        self.assertIn("acme-corp/payments", kyv[0]["spec"]["rules"][0]["verifyImages"][0]["attestors"][0]["entries"][0]["keyless"]["subject"])

    # 2. tcpSocket probe when health_path is omitted
    def test_tcpsocket_probe_rendered_when_health_path_omitted(self) -> None:
        resolved_path = self._write_resolved([{
            "name": {"value": "worker"},
            "image_repo": {"value": "payments/worker"},
            "port": {"value": 9000},
            "user": {"value": {"uid": 2000, "gid": 2000}},
            "probe": {"value": {"type": "tcpSocket", "port": 9000}},
            "extra_writable_paths": {"value": ["/tmp"]},
        }])
        out_dir = self.tmp / "out-tcp"
        renderer.render_all(
            resolved_path=resolved_path,
            image_digests={"worker": VALID_DIGEST},
            default_digest=None,
            templates_dir=TEMPLATES_DIR,
            output_dir=out_dir,
            git_commit="abc1234",
            pipeline_run_url="https://github.com/acme-corp/payments/actions/runs/1",
            repo_root=self.tmp,
        )
        dep = yaml.safe_load((out_dir / "services" / "worker" / "deployment.yaml").read_text(encoding="utf-8"))
        c = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("tcpSocket", c["readinessProbe"])
        self.assertEqual(c["readinessProbe"]["tcpSocket"]["port"], 9000)
        self.assertNotIn("httpGet", c["readinessProbe"])

    # 3. Monorepo multi-service rendering
    def test_monorepo_multi_service_isolation(self) -> None:
        resolved_path = self._write_resolved([
            {
                "name": {"value": "svc-a"},
                "image_repo": {"value": "org/svc-a"},
                "port": {"value": 8080},
                "user": {"value": {"uid": 10001, "gid": 10001}},
                "probe": {"value": {"type": "httpGet", "path": "/healthz", "port": 8080}},
                "extra_writable_paths": {"value": ["/tmp"]},
            },
            {
                "name": {"value": "svc-b"},
                "image_repo": {"value": "org/svc-b"},
                "port": {"value": 9090},
                "user": {"value": {"uid": 10002, "gid": 10002}},
                "probe": {"value": {"type": "tcpSocket", "port": 9090}},
                "extra_writable_paths": {"value": []},
            },
        ])
        out_dir = self.tmp / "out-mono"
        renderer.render_all(
            resolved_path=resolved_path,
            image_digests={"svc-a": VALID_DIGEST, "svc-b": VALID_DIGEST},
            default_digest=None,
            templates_dir=TEMPLATES_DIR,
            output_dir=out_dir,
            git_commit="abc1234",
            pipeline_run_url="https://github.com/acme-corp/payments/actions/runs/1",
            repo_root=self.tmp,
        )
        self.assertTrue((out_dir / "services" / "svc-a" / "deployment.yaml").is_file())
        self.assertTrue((out_dir / "services" / "svc-b" / "deployment.yaml").is_file())
        self.assertTrue((out_dir / "policy" / "kyverno-svc-a.yaml").is_file())
        self.assertTrue((out_dir / "policy" / "kyverno-svc-b.yaml").is_file())

    # 4. Fail-closed negative cases
    def test_fail_closed_digest_root_uid_and_invalid_writable_path(self) -> None:
        # Mutable tag rejected
        with self.assertRaises(ValueError):
            renderer.validate_image_digest("myorgacr.azurecr.io/app:latest")

        # Root '/' writable mount rejected
        with self.assertRaises(ValueError):
            renderer.validate_writable_paths(["/"])

        # Root UID rejected in renderer and hardening validator
        bad_uid_path = self._write_resolved([{
            "name": {"value": "bad-svc"},
            "image_repo": {"value": "org/bad"},
            "port": {"value": 8080},
            "user": {"value": {"uid": 0, "gid": 0}},
            "probe": {"value": {"type": "tcpSocket", "port": 8080}},
            "extra_writable_paths": {"value": ["/tmp"]},
        }], "bad-uid.json")
        with self.assertRaises(ValueError):
            renderer.render_all(
                resolved_path=bad_uid_path,
                image_digests={"bad-svc": VALID_DIGEST},
                default_digest=None,
                templates_dir=TEMPLATES_DIR,
                output_dir=self.tmp / "out-bad",
                git_commit="abc",
                pipeline_run_url="https://github.com/acme/repo/actions/runs/1",
                repo_root=self.tmp,
            )

        # Privileged port < 1024 rejected by hardening validator
        with self.assertRaises(ValueError):
            hardening.validate_service_static({
                "name": {"value": "priv-svc"},
                "port": {"value": 80},
                "user": {"value": {"uid": 10001, "gid": 10001}},
                "extra_writable_paths": {"value": ["/tmp"]},
            })


if __name__ == "__main__":
    unittest.main()
