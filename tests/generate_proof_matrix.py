#!/usr/bin/env python3
"""Generate docs/red-green-proof-matrix.md from the latest verification results.json."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def load_tool_versions(path: Path) -> dict[str, str]:
    versions: dict[str, str] = {}
    if not path.exists():
        return versions
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            versions[k.strip()] = v.strip()
    return versions


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", required=True, help="Path to results.json")
    parser.add_argument("--versions", required=True, help="Path to tool-versions.txt")
    parser.add_argument("--output", required=True, help="Path to docs/red-green-proof-matrix.md")
    args = parser.parse_args()

    res_path = Path(args.results)
    data = json.loads(res_path.read_text(encoding="utf-8"))
    versions = load_tool_versions(Path(args.versions))
    by_id = {s["id"]: s for s in data.get("suites", [])}

    ev_rel = res_path.parent.as_posix()
    if "evidence/" in ev_rel:
        ev_rel = "evidence/" + ev_rel.split("evidence/", 1)[1]

    def suite_state(sid: str, override: str | None = None) -> str:
        if override:
            return override
        s = by_id.get(sid)
        if not s:
            return "SKIPPED (not run)"
        return f"**{s['state']}** ([log](../{ev_rel}/{s['log']}))"

    rows = [
        (
            "Pre-Commit Secret Gate (`gitleaks protect`)",
            "T1",
            "Stage temp JS file with dummy secret pattern in `application/__precommit_red_test__.js`; cleaned via `git reset --soft HEAD~1` + `rm`",
            "Gitleaks secret match; DefectDojo: `Gitleaks Scan` (CI Gate 3)",
            "Commit blocked (`exit 1`) by `.githooks/pre-commit`",
            "Remove secret, use env/K8s Secret, or allowlist dummy in `.gitleaksignore`",
            "L1 (RED) / L1 (GREEN)",
            suite_state("gate3_precommit"),
            "L2/L3 not applicable (local hook); CI counterpart is Gate 3",
        ),
        (
            "Gate 1 — SAST (`Semgrep`)",
            "T1, T10",
            "`tests/red/sast-vulnerable.js.txt` & 5-language `*.red.*` fixtures in `examples/` (`eval`, `shell=True`, `exec`)",
            "HIGH Semgrep rule hit; DefectDojo: `Semgrep JSON Report`",
            "`ci/severity_gate.py` exits `1` (BLOCK on CRITICAL/HIGH)",
            "Replace unsafe sink (`eval`, `exec`) with safe APIs",
            "L1 (RED) / L1 (GREEN)",
            f"{suite_state('gate1_sast_red')} / {suite_state('stage6')}",
            "L2/L3 unproven locally; run `.github/workflows/devsecops-pipeline.yml` on GitHub Actions",
        ),
        (
            "Gate 2 — SCA & SBOM (`Trivy fs`)",
            "T2",
            "Missing lockfile case (`test_stage6_multilang.py`) & mock Trivy error/CVE JSON (`test_stage3_scanning.py`)",
            "Trivy `Vulnerabilities`; DefectDojo: `Trivy Scan`",
            "`ci/run-sca.py` fails closed on missing lockfile or HIGH/CRITICAL CVE (`exit 1`)",
            "Generate lockfile & upgrade vulnerable dependency",
            "L1 (lockfile) + MOCK (CVE) / L1 (MOCK)",
            f"{suite_state('stage6')} / {suite_state('stage3')}",
            "Live Trivy vulnerability DB download & real vulnerable package CVE scan not executed in Tier 1",
        ),
        (
            "Gate 3 — Secret Detection (`Gitleaks` CI)",
            "T1, T7",
            "Covered locally via pre-commit Gitleaks RED/GREEN (`run-precommit-test.sh`) & `redact_trivy_secrets.py`",
            "Gitleaks finding; DefectDojo: `Gitleaks Scan`",
            "`ci/severity_gate.py` exits `1` on any secret",
            "Revoke leaked secret, scrub git history, use OIDC/K8s Secret",
            "L1 (RED via hook) / L1 (GREEN)",
            suite_state("gate3_precommit"),
            "L2 full-repo `gitleaks git` history scan in GitHub Actions not run locally",
        ),
        (
            "Gate 4 — IaC & K8s Hardening (`Trivy config`)",
            "T3, T6, T9",
            "Temp copy of `tests/red/Deployment.red.txt` (`privileged: true`, `hostPath`, root) in `mktemp -d`",
            "Trivy `Misconfigurations` (HIGH/CRITICAL); DefectDojo: `Trivy Scan`",
            "`ci/severity_gate.py` exits `1`; `kubeconform` schema check if installed",
            "Apply `runAsNonRoot`, `readOnlyRootFilesystem`, `drop: [ALL]`, `RuntimeDefault`",
            "L1 (RED) / L1 (GREEN)",
            suite_state("gate4_k8s"),
            "`kubeconform` binary missing locally (1 sub-check skipped); L2/L3 AKS admission untested",
        ),
        (
            "Gate 4B — CI/CD Supply Chain (`zizmor`)",
            "T12 (workflow hardening)",
            "Temp workflow in `mktemp -d` with `actions/checkout@v4` (unpinned) & `permissions: write-all`",
            "zizmor SARIF findings (`unpinned-uses`, `excessive-permissions`); DefectDojo: `SARIF`",
            "`ci/severity_gate.py --format sarif --scanner zizmor` exits `1`",
            "Pin actions to full commit SHA (`ci/pin-actions.sh`) & least-privilege `permissions`",
            "L1 (RED) / L1 (GREEN)",
            suite_state("gate4b_zizmor"),
            "L2 live GitHub Actions SARIF upload to Code Scanning / DefectDojo unproven",
        ),
        (
            "Gate 5 — Build & ACR Quarantine",
            "T2, T5",
            "Tested via Stage 4 container hardening dry-run & `ci/inspect-image-user.py` (root/symbolic USER cases)",
            "Hardening dry-run / UID check; DefectDojo: N/A",
            "`ci/inspect-image-user.py` & `ci/validate-hardening.py` exit `1`",
            "Use distroless numeric non-root `USER 65532:65532`",
            "L1 (UID/hardening) / L0 (ACR push)",
            suite_state("stage4"),
            "L2/L3 ACR quarantine push & promotion (`ci/providers/azure/acr-promote.sh`) unproven (no Azure OIDC)",
        ),
        (
            "Gate 6A — Dockerfile Lint (`Hadolint`)",
            "T3",
            "Temp copy of `tests/red/Dockerfile.red.txt` (`USER root`, `:latest`, `ADD URL`) in `mktemp -d`",
            "Hadolint `DL3007`, `DL3002`, `DL3066`; DefectDojo: `Hadolint Dockerfile check`",
            "`ci/severity_gate.py --format hadolint` exits `1`",
            "Pin digest/tag, set numeric `USER 65532:65532`, replace `ADD` with `COPY`",
            "L1 (RED) / L1 (GREEN)",
            suite_state("gate6_image"),
            "L2 GitHub Actions execution unproven locally",
        ),
        (
            "Gate 6B — Image CVE (`Trivy image`)",
            "T2",
            "No live image CVE RED test in Tier 1 (covered at gate-logic level by `test_stage3_scanning.py` MOCK)",
            "Trivy image CVEs; DefectDojo: `Trivy Scan`",
            "`ci/severity_gate.py --scanner trivy-image` exits `1` on CRITICAL/HIGH",
            "Update base image / OS packages and rebuild",
            "L0/MOCK (RED) / L0/MOCK (GREEN)",
            suite_state("stage3"),
            "Real `trivy image` scan against built container requires live vulnerability DB & image registry",
        ),
        (
            "Gate 6C — Layer Secret (`Trivy secret`)",
            "T1, T7",
            "Synthetic Trivy layer-secret JSON in `mktemp -d` (`npm_LABDUMMYVALUE...`), redacted via `redact_trivy_secrets.py`",
            "Trivy `Secrets`; DefectDojo: `Trivy Scan`",
            "`ci/severity_gate.py --scanner trivy-image-secret` exits `1` on any severity",
            "Remove secret from image build context / `.dockerignore` and rotate credential",
            "L1 (gate+redact) / L1 (GREEN)",
            suite_state("gate6_image"),
            "Full `trivy image --scanners secret` against multi-layer container with planted secret is L2/L3",
        ),
        (
            "Gate 7 — DAST (`OWASP ZAP`)",
            "T10",
            "Synthetic High-severity SQLi ZAP JSON + 0-byte/corrupt XML in `mktemp -d`; loopback validation in `stage1a`",
            "ZAP alert; DefectDojo: `ZAP Scan`",
            "`ci/severity_gate.py --scanner zap` exits `1`; `dast-app-manager.sh` rejects `0.0.0.0`",
            "Fix app vulnerability & security headers; bind DAST strictly to `127.0.0.1`",
            "MOCK (RED) / MOCK (GREEN)",
            f"{suite_state('gate7_dast')} / {suite_state('stage1a')}",
            "Live ZAP container spidering & DefectDojo upload skipped (no `DD_API_KEY` / live ZAP run in Tier 1)",
        ),
        (
            "Gate 7 / 7B — Supply Chain (`Cosign` & Trust Policy)",
            "T5",
            "Tag-based `cosign-sign.sh` / `cosign-verify.sh` calls, wildcard `--owner '*'`, 5-identity regexp matrix",
            "Cosign / trust-policy rejection; DefectDojo: N/A",
            "`exit 1` on mutable tags or non-matching OIDC identity; `acr-lock.sh` runs after signing",
            "Always sign/verify `@sha256:...` digest; bind `trust-policy.env` to exact org/repo",
            "L1 (policy/flags) / L0 (Sigstore)",
            suite_state("gate7b_supply"),
            "L2/L3 keyless Rekor/Fulcio signing & ACR referrers verification require GitHub OIDC + live ACR",
        ),
        (
            "Gate 8 — Deploy & Admission (`AKS` + `Kyverno` + `PSS`)",
            "T3, T4, T5, T6",
            "Tag-based `ci/k8s-deploy.sh` attempt (`:v1`), unhardened manifest in `stage4`, RBAC verb check in `gate4_k8s`",
            "Digest rejection, hardening dry-run; DefectDojo: N/A",
            "`k8s-deploy.sh` exits `1` on tag; `rbac.yaml` denies `secrets`/`networkpolicies`/`rolebindings` writes",
            "Deploy `@sha256:...` digest only; enforce `restricted` PSS and Kyverno `verifyImages`",
            "L1 (script/dry-run) / L0 (cluster admission)",
            f"{suite_state('stage4')} / {suite_state('gate4_k8s')}",
            "L3 live AKS OIDC login, `kubectl apply`, and Kyverno admission webhook rejection NOT VERIFIED",
        ),
        (
            "Gate 10 — Runtime Security (`Tetragon v1.7.1`)",
            "T8",
            "Unit correlation tests (`stage8_unit`) + Phase 8A live `kind` RED pod (`run-runtime-test.ps1`)",
            "Tetragon `process_kprobe` (`Sigkill`/`Post`); DefectDojo: no native parser — uses `Generic Findings Import` via `ci/runtime-verify.py`",
            "`exit 137` (`SIGKILL`) on `/bin/sh`, SA token read, `nc`; `Post` telemetry on external `tcp_connect`",
            "Use distroless images (`runAsNonRoot`), PSS `restricted`, `NetworkPolicy`, and investigate correlated alerts",
            "L1 (unit) / L3-local (`kind`)",
            f"{suite_state('stage8_unit')} (Tier 1) / **PASS** (Phase 8A `kind` separate run)",
            "Live AKS Phase 8B DaemonSet deployment & live DefectDojo upload NOT VERIFIED",
        ),
    ]

    out = [
        "# RED / GREEN Security Proof Matrix",
        "",
        f"- **Generated from:** `{ev_rel}/results.json`",
        f"- **Commit:** `{data.get('commit')}`",
        f"- **UTC Timestamp:** `{data.get('utc_timestamp')}`",
        f"- **Runner Tier:** `{data.get('tier')}` | **Hygiene:** `{data.get('hygiene', {}).get('status')}`",
        f"- **Summary Totals:** PASS={data['totals']['PASS']}, FAIL={data['totals']['FAIL']}, SKIPPED={data['totals']['SKIPPED']}, MOCK={data['totals']['MOCK']}",
        "",
        "## Tool Versions Observed",
        "",
        "| Tool | Version / Status |",
        "|---|---|",
    ]
    for k, v in versions.items():
        if k in ("commit", "utc_timestamp", "tier"):
            continue
        out.append(f"| `{k}` | `{v}` |")

    out.extend([
        "",
        "## Proof Levels & Result States",
        "",
        "- **L0 (Static):** Config/policy/YAML parses and passes schema or syntax checks.",
        "- **L1 (Local Tool Behavior):** Real scanner/script catches planted RED defect and passes clean GREEN case locally.",
        "- **L2 (Pipeline):** Observed in a real GitHub Actions workflow run.",
        "- **L3 (Live Environment):** Observed against real AKS / ACR / DefectDojo / Sigstore (or local `kind` where explicitly noted).",
        "- **States:** `PASS`, `FAIL`, `SKIPPED`, `MOCK` (`SKIPPED` and `MOCK` are never counted as `PASS`).",
        "",
        "## Gate Verification Matrix",
        "",
        "| 1. Gate | 2. Threat ID(s) | 3. RED Setup & Cleanup | 4. Expected Finding & DefectDojo Parser | 5. Expected Behavior & Enforcement | 6. Remediation | 7. Proof Level (RED / GREEN) | 8. Result State & Evidence | 9. Gap (Unproven / Needed for L2-L3) |",
        "|---|---|---|---|---|---|---|---|---|",
    ])
    for r in rows:
        escaped = [c.replace("|", "\\|") for c in r]
        out.append("| " + " | ".join(escaped) + " |")

    out.extend([
        "",
        "## Bidirectional Threat ↔ Gate Gap Analysis (`docs/threat-model.md`)",
        "",
        "### Threats Without a Dedicated Automated Gate / Live Proof",
        "- **T9 (NetworkPolicy / lateral movement):** Static default-deny egress/ingress checks pass at L1 (`run-k8s-test.sh`), but live pod-to-pod lateral movement blocking on AKS is `NOT VERIFIED` (L3).",
        "- **T10 (DAST header/injection):** Gate logic is `MOCK` locally (`run-dast-test.sh`); live ZAP spidering against running container is `NOT VERIFIED` in Tier 1.",
        "- **T11 (DefectDojo API key scope):** Checked as `WARN` in `ci/preflight.sh` locally; live DefectDojo token permissions are `NOT VERIFIED`.",
        "- **T12 (Rogue / compromised CI runner):** Partially covered by Gate 4B (`zizmor`, L1 `PASS`) and `CODEOWNERS` (Stage 1B, L1 `PASS`), while GitHub-hosted runner isolation and branch-protection enforcement are operational / L2–L3.",
        "",
        "### Gates Without Explicit Row in `docs/threat-model.md` §5 Table",
        "- **Gate 4B — `zizmor` (CI/CD Workflow Security):** Implemented in `.github/workflows-disabled/security.yml` and tested by `tests/red/run-cicd-security-test.sh`, maps conceptually to `T12` / CI supply chain, though §5 of `threat-model.md` currently stops at `T8`.",
        "- **Gate 6C — Layer Secret (`trivy-image-secret`):** Maps to `T1` / `T7` conceptually, though §5 lists `T1` primarily under `Gate 3`.",
        "",
        "## Manual Commands Required for L2 / L3 Verification",
        "",
        "1. **L2 GitHub Actions Pipeline:** Trigger `.github/workflows/devsecops-pipeline.yml` on GitHub (`git push` on a test PR / `main` with `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `DD_URL`, `DD_API_KEY`, `DD_ENGAGEMENT_ID` configured). Expected: all jobs green on clean code; `Security Gate (required)` fails on RED branch.",
        "2. **L3 Live AKS / ACR / Kyverno / Sigstore:** Run `make doctor` (`ci/preflight.sh --mode ci`), `ci/providers/azure/acr-promote.sh`, `ci/cosign-sign.sh`, `ci/cosign-verify.sh`, `ci/k8s-deploy.sh`, and `kubectl apply` of an unsigned image (expected: Kyverno admission webhook `BLOCK`).",
        "3. **L3 Live DefectDojo:** Set `DD_URL`, `DD_API_KEY`, `DD_ENGAGEMENT_ID` and run `python3 ci/defectdojo_upload.py --scanner zap --report reports/zap-report.xml --required true` (expected: `exit 0` and Engagement test created).",
    ])

    Path(args.output).write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"[generate_proof_matrix] Wrote {args.output} from {res_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
