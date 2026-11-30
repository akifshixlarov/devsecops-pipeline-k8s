# `devsecops-pipeline-k8s` — Language-Agnostic DevSecOps Pipeline to Cloud Kubernetes

A reusable, fail-closed DevSecOps platform template designed to enforce end-to-end security controls from pre-commit through build, supply-chain signing, hardened Kubernetes deployment, DAST, and eBPF runtime monitoring.

> **Verification Transparency:** All local security gates, multi-language SAST/config resolution, and local `kind` + Cilium Tetragon `v1.7.1` runtime enforcement have been executed and verified locally (`PASS`, with `MOCK` and `SKIPPED` states explicitly separated). Live Azure cloud integrations (Entra ID OIDC, ACR, AKS, Kyverno admission, Sigstore registry verification, DefectDojo API ingestion, and GitHub branch protection) are **IMPLEMENTED** in code/workflows and remain **NOT VERIFIED** without live cloud credentials.

---

## 1. Project Overview

### Main Objectives & Capabilities
- **Central Configuration Engine:** Single declarative [pipeline.config.yaml](pipeline.config.yaml) validated against [pipeline.config.schema.json](pipeline.config.schema.json) and resolved deterministically by [ci/resolve-config.py](ci/resolve-config.py) into `resolved-config.json` (deriving ports, non-root UIDs, language packs, lockfile status, and health probes).
- **Immutable Policy Floor & Anti-Bypass:** Non-negotiable severity floor (`CRITICAL`/`HIGH` = `BLOCK`, max 90-day exception cap, no wildcards) enforced by [ci/policy.yaml](ci/policy.yaml), [ci/validate-exceptions.py](ci/validate-exceptions.py), and [.github/CODEOWNERS](.github/CODEOWNERS).
- **Language-Agnostic Scanning:** Targeted Semgrep SAST packs ([security/semgrep/language-packs.yaml](security/semgrep/language-packs.yaml)) and Trivy SCA/SBOM checks across **Node.js, Python, Go, Java, and .NET**.
- **Keyless Supply Chain & Hardened Kubernetes:** Digest-only (`@sha256:...`) deployments, distroless non-root containers (`USER 65532:65532`), Pod Security Standards (`restricted`), default-deny `NetworkPolicy`, least-privilege CI RBAC, and Kyverno image-signature admission templates.
- **eBPF Runtime Security (Phase 8A):** Namespace-scoped Cilium Tetragon `v1.7.1` `TracingPolicyNamespaced` rules with strict pod/time-window event correlation ([ci/runtime-verify.py](ci/runtime-verify.py)).

### End-to-End Security Lifecycle
`Threat Modeling → Secure CI/CD → Supply Chain Security → Hardened Kubernetes → DAST → Runtime Security → Centralized Findings`

*(Stages marked `IMPLEMENTED` for Azure/AKS/DefectDojo are not yet live-cloud verified; see [Section 9](#9-verification-scope--limitations).)*

---

## 2. Architecture

The diagram below reflects the implemented reusable workflow ([.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml)), provider boundary ([ci/providers/azure/](ci/providers/azure/)), Kubernetes manifests ([k8s/](k8s/)), and runtime policies ([k8s/runtime/tetragon/](k8s/runtime/tetragon/)).

```mermaid
flowchart LR
    subgraph SRC["Source & CI/CD (GitHub)"]
        DEV["Developer Commit<br/>(.githooks/pre-commit Gitleaks)"]
        GH["GitHub Repository<br/>(CODEOWNERS + pipeline.config.yaml)"]
        GHA["GitHub Actions<br/>(devsecops-pipeline.yml)"]
        GATES["Security Gates 1–4B<br/>Semgrep · Trivy · Gitleaks · Hadolint · zizmor"]
        DEV --> GH --> GHA --> GATES
    end

    subgraph SC["Build & Supply Chain (Target: Azure ACR)"]
        ACR_Q["ACR Quarantine Repo<br/>(Gate 5 / 6B / 6C)"]
        COSIGN["Cosign Keyless Signing<br/>(GitHub OIDC + SBOM Attach)"]
        ACR_P["ACR Production Repo<br/>(Immutable Lock: acr-lock.sh)"]
        GATES --> ACR_Q --> COSIGN --> ACR_P
    end

    subgraph K8S["Cloud & Kubernetes Deployment (Target: Azure AKS)"]
        OIDC["Entra ID OIDC Login<br/>(kubelogin, No Admin Kubeconfig)"]
        ADM["Admission & Hardening<br/>(Kyverno verifyImages · PSS Restricted · NetworkPolicy)"]
        POD["Hardened Workload Pod<br/>(Digest @sha256 · UID 65532 · ReadOnlyRootFS)"]
        ACR_P --> POD
        OIDC --> ADM --> POD
    end

    subgraph RT["Runtime Security & DAST"]
        TETRA["Cilium Tetragon v1.7.1<br/>(TracingPolicyNamespaced: kprobes)"]
        ZAP["OWASP ZAP<br/>(Loopback 127.0.0.1 DAST)"]
        TETRA -. monitors .-> POD
        ZAP -. scans .-> POD
    end

    subgraph FM["Findings Management (Target: DefectDojo)"]
        DD["DefectDojo<br/>(/api/v2/reimport-scan/ · Pre-Gate Upload)"]
        GATES --> DD
        ZAP --> DD
        TETRA -->|"ci/runtime-verify.py (Generic Findings)"| DD
    end
```

---

## 3. Threat Model & Defense in Depth

Summarized from the STRIDE analysis in [docs/threat-model.md](docs/threat-model.md).

| Threat ID | Threat | Mitigation | Security Gate / Control | Verification Status |
|---|---|---|---|---|
| `T1` | Hardcoded secret committed to repo | Pre-commit `gitleaks protect` + CI `gitleaks` + layer secret scan | Pre-Commit Gate, Gate 3, Gate 6C | **PASS** (Local L1) |
| `T2` | Vulnerable dependency reaches production | Lockfile enforcement + Trivy SCA + CycloneDX SBOM + Image CVE | Gate 2, Gate 6B | **PASS** (lockfile L1) / **MOCK** (CVE) |
| `T3` | Container runs as root / writable rootfs | Numeric non-root `USER`, Hadolint, PSS `restricted`, hardening dry-run | Gate 6A, Gate 4, Gate 8 | **PASS** (Local L1) / **NOT VERIFIED** (AKS PSS) |
| `T4` | Over-privileged deploy ServiceAccount | Namespaced CI `Role` denying `secrets`, `networkpolicies`, `rolebindings` writes | Gate 8 (`k8s/bootstrap/rbac.yaml`) | **PASS** (Static L1) / **NOT VERIFIED** (AKS RBAC) |
| `T5` | Unsigned or mutable-tag image deployed | Digest-only `@sha256:...` enforcement, Cosign OIDC signing, Kyverno policy | Gate 7 / 7B, Gate 8 | **PASS** (Policy/Flags L1) / **NOT VERIFIED** (Sigstore/Kyverno L3) |
| `T6` | IaC misconfiguration (`privileged: true`) | Trivy `config` scan against rendered K8s manifests | Gate 4 | **PASS** (Trivy L1) / **SKIPPED** (`kubeconform` missing) |
| `T7` | Secret leakage in CI logs or image layers | `redact_gitleaks.py`, `redact_trivy_secrets.py`, masked OIDC login | Gate 3, Gate 6C, Cross-cutting | **PASS** (Redaction L1) / **NOT VERIFIED** (L2 logs) |
| `T8` | Runtime attack goes undetected | Tetragon `TracingPolicyNamespaced` (`Sigkill` + `Post`) & event correlation | Gate 10 (Phase 8A) | **PASS** (Local `kind` Phase 8A) / **NOT VERIFIED** (AKS Phase 8B) |
| `T9` | No NetworkPolicy enabling lateral movement | Default-deny ingress/egress + DNS/app allow rules (`networkpolicy.yaml`) | Gate 4 / `k8s/bootstrap/` | **PASS** (Static L1) / **NOT VERIFIED** (Live AKS L3) |
| `T10` | Live app vulnerability (headers/injection) | OWASP ZAP DAST bound strictly to `127.0.0.1` | Gate 7 | **MOCK** (Local gate) / **NOT VERIFIED** (Live ZAP) |
| `T11` | Over-scoped / leaked DefectDojo API key | Env var scoping & `ci/preflight.sh` readiness check | Preflight (`make doctor`) | **NOT VERIFIED** (Local env unset) |
| `T12` | Compromised CI runner / unpinned actions | `zizmor` SARIF scan, SHA pinning (`ci/pin-actions.sh`), `CODEOWNERS` | Gate 4B, Anti-Bypass | **PASS** (Local L1) / **NOT VERIFIED** (L2 GitHub) |

---

## 4. Security Gates & Tooling

Proof levels follow [docs/red-green-proof-matrix.md](docs/red-green-proof-matrix.md): **L0** (Static schema/syntax), **L1** (Local tool RED/GREEN behavior), **L2** (GitHub Actions run), **L3** (Live cluster/registry/DefectDojo).

| Gate | Tool / Control | Purpose | Blocking Policy (`ci/policy.yaml`) | Verification Status |
|---|---|---|---|---|
| Pre-Commit | Gitleaks (`gitleaks protect`) | Block secrets before commit | Any match → `exit 1` | **PASS** (L1) |
| Gate 1 | Semgrep (`--metrics=off`) | Language-targeted SAST (`language-packs.yaml`) | `CRITICAL`/`HIGH` → `BLOCK`; `MEDIUM` > 10 → `WARN` | **PASS** (L1; 5 languages) |
| Gate 2 | Trivy (`trivy fs`) | Dependency CVE & mandatory lockfile check | `require_lockfile: true`; `CRITICAL`/`HIGH` → `BLOCK` | **PASS** (lockfile L1) / **MOCK** (CVE) |
| Gate 3 | Gitleaks + `redact_gitleaks.py` | Repo secret detection + safe artifact redaction | Any severity → `BLOCK` | **PASS** (Hook L1) / **NOT VERIFIED** (L2) |
| Gate 4 | Trivy (`trivy config`) | Kubernetes manifest IaC & hardening scan | `CRITICAL`/`HIGH` → `BLOCK` | **SKIPPED** (`kubeconform` missing; Trivy L1 **PASS**) |
| Gate 4B | zizmor (`--format sarif`) | GitHub Actions workflow supply-chain audit | `CRITICAL`/`HIGH`/`MEDIUM` → `BLOCK` | **PASS** (L1) |
| Gate 5 | Docker + `validate-hardening.py` | Build + ACR quarantine push + hardening dry-run | Non-root numeric UID & `readOnlyRootFilesystem` | **PASS** (Dry-run L1) / **NOT VERIFIED** (ACR L3) |
| Gate 6A | Hadolint | Dockerfile best-practice & `USER` linting | `CRITICAL`/`HIGH` → `BLOCK` | **PASS** (L1) |
| Gate 6B | Trivy (`trivy image`) | Container base OS & package CVE scan | `CRITICAL`/`HIGH` → `BLOCK` | **MOCK** (L0/MOCK) |
| Gate 6C | Trivy (`secret`) + redaction | Image layer secret scan + value redaction | Any severity → `BLOCK` | **PASS** (L1 fixture) / **NOT VERIFIED** (L3) |
| Gate 7 | OWASP ZAP (`127.0.0.1`) | Isolated DAST against running container | `CRITICAL`/`HIGH` → `BLOCK`; `MEDIUM` > 10 | **MOCK** (Gate) / **SKIPPED** (No `capstone-local:test` image) |
| Gate 7 / 7B | Cosign + `trust-policy.env` | Keyless OIDC signing, SBOM attach, ACR lock | `@sha256:...` digest required; no wildcard orgs | **PASS** (Policy/Flags L1) / **NOT VERIFIED** (Sigstore L3) |
| Gate 8 | AKS + PSS + Kyverno + RBAC | Least-privilege deploy & admission enforcement | `restricted` PSS, digest-only Kyverno policy | **PASS** (Render/Dry-run L1) / **NOT VERIFIED** (AKS L3) |
| Gate 10 | Cilium Tetragon `v1.7.1` | Runtime syscall enforcement & egress detection | `Sigkill` (shell/files/net-tools), `Post` (egress) | **PASS** (Local `kind` Phase 8A) / **NOT VERIFIED** (AKS Phase 8B) |
| Findings | DefectDojo (`defectdojo_upload.py`) | Pre-gate `/api/v2/reimport-scan/` ingestion | Upload runs before `severity_gate.py` | **IMPLEMENTED** / **NOT VERIFIED** (No live API) |

Verified DefectDojo parser names in [ci/defectdojo_upload.py](ci/defectdojo_upload.py): `Semgrep JSON Report`, `Trivy Scan`, `Gitleaks Scan`, `Hadolint Dockerfile check`, `SARIF` (`zizmor`), `ZAP Scan`. Tetragon has no native parser in `ci/defectdojo_upload.py`; [ci/runtime-verify.py](ci/runtime-verify.py) exports `Generic Findings Import` JSON.

---

## 5. Engineering Challenges & Architectural Decisions

### A. DefectDojo Failure Semantics
[ci/defectdojo_upload.py](ci/defectdojo_upload.py) uses `/api/v2/reimport-scan/` (rather than `import-scan`) so repeated pipeline runs update existing Tests and transition fixed findings to `Mitigated` without creating duplicates. In [.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml), uploads execute **before** `ci/severity_gate.py` so blocked builds still record findings in DefectDojo. Report integrity is validated locally before upload (`validate_report()` rejects 0-byte or corrupt files so `close_old_findings=true` never wipes findings). Live DefectDojo ingestion remains **NOT VERIFIED** in this environment.

### B. Runtime Security Kernel Boundaries (Tetragon `v1.7.1`)
Phase 8A targets the already-deployed Cilium Tetragon **`v1.7.1`** release on `kind` (WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`):
- **Kprobes over BPF LSM:** Stock WSL2 `/proc/cmdline` lacks `lsm=...,bpf` and disables `CONFIG_BPF_KPROBE_OVERRIDE`, so `lsmhooks` and `Override` (`-EPERM`) are unavailable. Policies use `kprobes` (`sys_execve`, `fd_install`, `tcp_connect`) with `Sigkill` or `Post`.
- **Detection vs. Enforcement:** [04-capstone-detect-egress-connect.yaml](k8s/runtime/tetragon/04-capstone-detect-egress-connect.yaml) uses `tcp_connect` + `NotDAddr` (RFC1918/loopback CIDRs) with `action: Post` (**detection-only**). L3/L4 network blocking is enforced separately by [k8s/bootstrap/networkpolicy.yaml](k8s/bootstrap/networkpolicy.yaml). Blocking shell/tool execution via `Sigkill` is a defense-in-depth layer and does **not** claim complete container-escape prevention.

### C. Short-Lived Process Attribution
On short-lived `kubectl exec` processes or early `sys_execve` `Sigkill` terminations, Tetragon's userspace process cache can emit `process_kprobe` events before populating `process.pod.namespace`. [ci/runtime-verify.py](ci/runtime-verify.py) correlates events by `namespace`, `pod_prefix`, `container`, `policy_name`, `action`, and UTC `--since`/`--until` time windows, and restricts unpopulated-namespace matching (`--allow-unpopulated-early-kill`) strictly to `TracingPolicyNamespaced` names owned by `capstone`.

### D. Reusable Product Architecture
Adopting repositories keep only their app in [application/](application/) and settings in [pipeline.config.yaml](pipeline.config.yaml), calling [.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml) via `workflow_call` (with `config_file` and `deploy_enabled` inputs). [ci/resolve-config.py](ci/resolve-config.py) removes hardcoded ports, UIDs, and repository names across scanning and manifest rendering ([docs/ADOPTION.md](docs/ADOPTION.md), [docs/UPGRADING.md](docs/UPGRADING.md)).

---

## 6. RED → GREEN Security Proof

1. **SAST Across 5 Languages (Gate 1 — `PASS`, L1):**
   - *RED:* Planted `eval()` / `subprocess(..., shell=True)` / `exec.Command` / `Runtime.getRuntime().exec()` / `Process.Start()` in `examples/<lang>/` (`tests/test_stage6_multilang.py`). Semgrep (`--metrics=off`) triggered `HIGH` findings and `ci/severity_gate.py` exited `1`.
   - *GREEN:* Clean sample variants returned `0` findings (`exit 0`). Evidence: `evidence/verification/20261130T155836Z/logs/stage6.log`.
2. **Pre-Commit Secret Detection (Pre-Commit Gate — `PASS`, L1):**
   - *RED:* Staged a generated dummy secret in `application/__precommit_red_test__.js` ([tests/red/run-precommit-test.sh](tests/red/run-precommit-test.sh)). `.githooks/pre-commit` blocked the commit (`exit 1`).
   - *GREEN:* Removing the secret allowed commit (`exit 0`), followed by index cleanup. Evidence: `evidence/verification/20261130T155836Z/logs/gate3_precommit.log`.
3. **Kubernetes Hardening & IaC Gate (Gate 4 — `PASS` on Trivy, `SKIPPED` on `kubeconform`, L1):**
   - *RED:* [tests/red/Deployment.red.txt](tests/red/Deployment.red.txt) (`privileged: true`, `hostPath`, root) scanned by `trivy config` yielded `7 HIGH, 6 MEDIUM, 11 LOW`; `ci/severity_gate.py` blocked (`exit 1`).
   - *GREEN:* Hardened [k8s/app/deployment.yaml](k8s/app/deployment.yaml) + [k8s/bootstrap/](k8s/bootstrap/) passed `trivy config` (`exit 0`). Evidence: `evidence/verification/20261130T155836Z/logs/gate4_k8s.log`.
4. **Tetragon Runtime Security (Gate 10 — `PASS` in Local `kind` Phase 8A):**
   - *RED:* Executed `/bin/sh`, K8s SA token read (`head`), `nc -h`, and external `wget http://1.1.1.1` inside a PSS-restricted test pod in `capstone` ([tests/red/run-runtime-test.ps1](tests/red/run-runtime-test.ps1)). Shells, SA token reads, and `nc` terminated with `exit 137` (`KPROBE_ACTION_SIGKILL`); external `tcp_connect` emitted `3` correlated `KPROBE_ACTION_POST` events and DefectDojo Generic Findings JSON.
   - *GREEN:* Hardened distroless `capstone-app` served `/health` (`200 OK`) with `0` correlated policy violations (`9 PASSED, 0 FAILED`).

---

## 7. Quickstart & Local Verification

Running local verification does **not** provision Azure infrastructure or touch any cloud environment.

### Prerequisites
- Python 3.12+ (`PyYAML`, `jsonschema`, `requests` from [ci/requirements.txt](ci/requirements.txt))
- WSL2 / Bash with local scanner binaries (`semgrep`, `trivy`, `gitleaks`, `hadolint`, `cosign`, `zizmor`)

### Verified Local Commands
```bash
# Resolve pipeline.config.yaml -> resolved-config.json
make resolve

# Read-only enterprise diagnostic check (reports local PASS/WARN/FAIL)
make doctor

# Repository structure and permissions check
bash tests/verify-structure.sh

# Tier 0: Strictly offline verification (no network, no cluster, no cloud)
bash tests/verify-all-gates.sh --tier 0

# Tier 1: Full local verification (local caches allowed, no cloud/DefectDojo/cluster)
bash tests/verify-all-gates.sh --tier 1
```

Verification runs write timestamped artifacts (`results.json`, `summary.md`, `tool-versions.txt`, `hygiene.txt`, and `logs/*.log`) under `evidence/verification/<UTC_TIMESTAMP>/` (gitignored).

---

## 8. Product Adoption

1. Place your application code and `Dockerfile` inside [application/](application/) (must expose a single explicit port via `EXPOSE` and use a numeric non-root `USER`).
2. Update [pipeline.config.yaml](pipeline.config.yaml) with your `cloud` (ACR/AKS/namespace), `defectdojo`, and `services` metadata, and replace `@<YOUR_ORG>/security-team` in [.github/CODEOWNERS](.github/CODEOWNERS).
3. Run `make init` ([ci/bootstrap.sh](ci/bootstrap.sh)) to configure git hooks and trust policy, followed by `make doctor` ([ci/preflight.sh](ci/preflight.sh)) to audit prerequisites.
4. Reference `.github/workflows/devsecops-pipeline.yml@v1.0.0` via `workflow_call` ([docs/UPGRADING.md](docs/UPGRADING.md)).

### Supported Languages ([docs/LANGUAGE-SUPPORT.md](docs/LANGUAGE-SUPPORT.md))
`Node.js`, `Python`, `Go`, `Java`, and `.NET` are **SUPPORTED (CI/CD Gates Verified)** for Dockerfile port/UID resolution, SAST RED/GREEN gating, lockfile checks, and Kubernetes manifest rendering (`Live DAST` and `Live AKS Deployment` remain **NOT VERIFIED** for sample apps).

---

## 9. Verification Scope & Limitations

### Verified Locally / in Local Kubernetes
- Latest Tier 1 run (`evidence/verification/20261130T155836Z`, commit `fbeb952`): **12 PASS, 0 FAIL, 2 SKIPPED, 3 MOCK**, with git hygiene **PASS**.
- Runner negative controls ([tests/test_verify_all_gates.sh](tests/test_verify_all_gates.sh)): **4/4 PASS** (proving failing suites, hidden skips, missing tools, and stray files are never reported as `PASS`).
- Phase 8A local `kind` (`kind-runtime-security-lab`, Tetragon `v1.7.1`): **9/9 PASS** (`tests/red/run-runtime-test.ps1`) + **4/4 PASS** (`tests/test_stage8_runtime.py`).

### Pending Live Cloud Verification (`NOT VERIFIED`)
- Azure Entra ID OIDC token exchange (`ci/providers/azure/cloud-login.sh`)
- ACR quarantine push, promotion, and immutability lock (`ci/providers/azure/acr-promote.sh`, `ci/acr-lock.sh`)
- Live AKS deployment (`ci/providers/azure/cluster-login.sh`, `ci/k8s-deploy.sh`)
- Kyverno `verifyImages` admission webhook on live AKS
- Live Cosign Sigstore/Rekor signing & registry verification
- Live DefectDojo `/api/v2/reimport-scan/` ingestion & GitHub branch protection enforcement

**Phase 8A local Kubernetes runtime security validation is distinct from Phase 8B live Azure AKS validation.** Phase 8B is not completed and remains `NOT VERIFIED`.

---

## 10. Live Cloud Activation Checklist

Detailed provisioning commands are documented in [docs/azure-setup.md](docs/azure-setup.md) and [docs/ADOPTION.md](docs/ADOPTION.md); exact resource names and IDs must be supplied by the adopting organization:

1. **Azure Resource Provisioning:** Create Resource Group, ACR (`--admin-enabled false`), and AKS cluster (`--enable-aad --enable-azure-rbac --disable-local-accounts --attach-acr`).
2. **Microsoft Entra ID / GitHub OIDC:** Create User-Assigned Managed Identity / App with federated credentials scoped strictly to `repo:<ORG>/<REPO>:ref:refs/heads/main`, `environment:production`, and `pull_request`, and assign `AcrPush`, `ACR Image Lock Manager`, and `Azure Kubernetes Service Cluster User Role`.
3. **Kubernetes Bootstrap & Kyverno:** Apply [k8s/bootstrap/](k8s/bootstrap/) once as cluster admin, install Kyverno via Helm, and apply rendered [ci/render-kyverno-policy.sh](ci/render-kyverno-policy.sh).
4. **GitHub Secrets & Branch Protection:** Configure `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `DD_URL`, `DD_API_KEY`, and `DD_ENGAGEMENT_ID`, and enable rulesets per [security/BRANCH-PROTECTION.md](security/BRANCH-PROTECTION.md).
5. **Preflight & Activation:** Run `make doctor` (`ci/preflight.sh --mode ci`) and trigger [.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml).

---

## 11. Repository Structure

```text
devsecops-pipeline-k8s/
├── .github/
│   ├── CODEOWNERS                       # Anti-bypass review protection
│   ├── workflows/devsecops-pipeline.yml # Reusable workflow_call pipeline
│   └── workflows-disabled/              # Legacy reference workflows
├── application/                         # Clean adopter application template
├── ci/                                  # Policy, resolver, scanners, gates, preflight, runtime-verify
│   └── providers/azure/                 # Isolated Azure OIDC/ACR/AKS scripts
├── docs/                                # Threat model, runtime security, proof matrix, adoption docs
├── examples/                            # 5-language RED/GREEN reference samples
├── k8s/
│   ├── bootstrap/                       # Admin-once Namespace (PSS), RBAC, NetworkPolicy, Service
│   ├── app/                             # CI-managed Deployment & PDB
│   ├── policy/                          # Kyverno verifyImages policy
│   ├── runtime/tetragon/                # Phase 8A TracingPolicyNamespaced manifests
│   └── templates/                       # Stage 4 deterministic Jinja/template sources
├── security/                            # Semgrep packs/rules, Gitleaks, Hadolint, Trivy, ZAP, Cosign
├── tests/                               # Stage 1A–8 unit tests, RED/GREEN harnesses, verify-all-gates.sh
├── Makefile                             # init, doctor, resolve, validate-exceptions, test targets
├── pipeline.config.yaml                 # Central configuration source of truth
├── pipeline.config.schema.json          # JSON Schema for pipeline.config.yaml
└── CHANGELOG.md                         # Release v1.0.0 changelog
```

---

## 12. Final Project Status

- **Version:** `v1.0.0` (per [CHANGELOG.md](CHANGELOG.md), base commit `fbeb952` + Phase 8A/9/10 additions)
- **Implemented:** Phases 0–9 (Config engine, fail-closed policy floor, multi-language SAST/SCA, hardening dry-run, Azure provider boundary, `make doctor`, reusable `workflow_call`, Tetragon `v1.7.1` runtime policies & correlation, and automated verification runner).
- **Locally Verified (`PASS`):** 12 suites in Tier 1 (`verify-all-gates.sh`), 4/4 runner negative controls, and 9/9 Phase 8A `kind` runtime tests.
- **Mocked / Skipped Locally:** `stage3`, `stage5`, `gate7_dast` (`MOCK`); `stage1a` live container check and `gate4_k8s` `kubeconform` check (`SKIPPED`).
- **Live Cloud (`NOT VERIFIED`):** Azure OIDC, ACR push/lock, AKS deploy, Kyverno AKS admission, live Cosign registry verification, live DefectDojo API ingestion, and Phase 8B runtime validation on AKS.
