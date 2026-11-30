#!/usr/bin/env python3
"""Stage 8A unit tests: Tetragon policy scoping/schema and runtime event correlation."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = REPO_ROOT / "k8s" / "runtime" / "tetragon"
VERIFY_SCRIPT = REPO_ROOT / "ci" / "runtime-verify.py"

sys.path.insert(0, str(REPO_ROOT / "ci"))
import importlib.util

_spec = importlib.util.spec_from_file_location("runtime_verify", VERIFY_SCRIPT)
runtime_verify = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
sys.modules["runtime_verify"] = runtime_verify
_spec.loader.exec_module(runtime_verify)


class TestStage8PoliciesAndCorrelation(unittest.TestCase):
    def test_01_policies_are_namespaced_and_capstone_scoped(self) -> None:
        files = sorted(POLICY_DIR.glob("*.yaml"))
        self.assertGreaterEqual(len(files), 4, "Expected at least 4 Tetragon policies")
        for f in files:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
            self.assertEqual(doc.get("apiVersion"), "cilium.io/v1alpha1", f.name)
            self.assertEqual(doc.get("kind"), "TracingPolicyNamespaced", f.name)
            self.assertEqual(doc["metadata"].get("namespace"), "capstone", f.name)
            pod_sel = doc["spec"].get("podSelector", {})
            exprs = pod_sel.get("matchExpressions", [])
            self.assertTrue(
                any(
                    e.get("key") == "app.kubernetes.io/name"
                    and "capstone-app" in e.get("values", [])
                    for e in exprs
                ),
                f"{f.name} must scope podSelector to capstone-app",
            )

    def test_02_egress_policy_is_detection_only(self) -> None:
        egress = yaml.safe_load(
            (POLICY_DIR / "04-capstone-detect-egress-connect.yaml").read_text(encoding="utf-8")
        )
        kprobes = egress["spec"]["kprobes"]
        self.assertEqual(kprobes[0]["call"], "tcp_connect")
        actions = [
            a["action"]
            for s in kprobes[0]["selectors"]
            for a in s["matchActions"]
        ]
        self.assertEqual(actions, ["Post"], "Egress policy must be detection-only (Post)")

    def test_03_correlation_filters_namespace_pod_policy_and_time_window(self) -> None:
        sample_lines = [
            # Unrelated namespace ('prod') SIGKILL — must be ignored
            json.dumps({
                "time": "2026-11-30T12:00:05Z",
                "process_kprobe": {
                    "policy_name": "prod-block-shell",
                    "action": "KPROBE_ACTION_SIGKILL",
                    "function_name": "sys_execve",
                    "process": {
                        "binary": "/bin/sh",
                        "arguments": "-c id",
                        "pod": {
                            "namespace": "prod",
                            "name": "nginx-123",
                            "container": {"name": "nginx"},
                        },
                    },
                },
            }),
            # Stale event in capstone before window — must be ignored
            json.dumps({
                "time": "2026-11-30T11:50:00Z",
                "process_kprobe": {
                    "policy_name": "capstone-block-shell",
                    "action": "KPROBE_ACTION_SIGKILL",
                    "function_name": "sys_execve",
                    "process": {
                        "binary": "/bin/sh",
                        "arguments": "-c old",
                        "pod": {
                            "namespace": "capstone",
                            "name": "capstone-runtime-red-test",
                            "container": {"name": "red-test"},
                        },
                    },
                },
            }),
            # Valid correlated RED test event inside window
            json.dumps({
                "time": "2026-11-30T12:00:10.123456789Z",
                "process_kprobe": {
                    "policy_name": "capstone-block-shell",
                    "action": "KPROBE_ACTION_SIGKILL",
                    "function_name": "sys_execve",
                    "process": {
                        "binary": "/bin/sh",
                        "arguments": "-c pwn",
                        "pod": {
                            "namespace": "capstone",
                            "name": "capstone-runtime-red-test",
                            "container": {"name": "red-test"},
                        },
                    },
                },
            }),
        ]

        since = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
        until = datetime(2026, 11, 30, 12, 1, 0, tzinfo=timezone.utc)

        # GREEN check on capstone-app -> 0 violations
        green_events = runtime_verify.correlate_events(
            sample_lines,
            namespace="capstone",
            pod_prefix="capstone-app",
            since=since,
            until=until,
        )
        self.assertEqual(len(green_events), 0)

        # RED check on capstone-runtime-red-test -> 1 correlated SIGKILL
        red_events = runtime_verify.correlate_events(
            sample_lines,
            namespace="capstone",
            pod_prefix="capstone-runtime-red-test",
            policy="capstone-block-shell",
            action="KPROBE_ACTION_SIGKILL",
            since=since,
            until=until,
        )
        self.assertEqual(len(red_events), 1)
        self.assertEqual(red_events[0].binary, "/bin/sh")

        dd = runtime_verify.to_defectdojo_generic(red_events)
        self.assertEqual(len(dd["findings"]), 1)
        self.assertEqual(dd["findings"][0]["severity"], "High")

    def test_04_cli_expect_min_and_expect_max(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "events.json"
            log_path.write_text("", encoding="utf-8")

            ok = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--input", str(log_path),
                    "--namespace", "capstone",
                    "--expect-max", "0",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            fail = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--input", str(log_path),
                    "--namespace", "capstone",
                    "--expect-min", "1",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(fail.returncode, 1)


if __name__ == "__main__":
    unittest.main()
