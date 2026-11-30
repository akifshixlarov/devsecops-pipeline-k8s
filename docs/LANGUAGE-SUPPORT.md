# Language & Ecosystem Support Matrix

This document defines the language and runtime support boundaries for the `devsecops-pipeline-k8s` platform.

The platform architecture is **language-agnostic**:
1. Discovery and resolution are performed by `ci/resolve-config.py` using file patterns, package manifests, and Dockerfile directives, producing `resolved-config.json`.
2. Static Application Security Testing (SAST) is orchestrated by `ci/run-sast.py` through Semgrep, selecting targeted language rulesets and packs defined in `security/semgrep/language-packs.yaml` (never using `--config auto`, always keeping `--metrics=off`).
3. Software Composition Analysis (SCA) & SBOM generation are handled by `ci/run-sca.py` through Trivy, strictly verifying lockfiles against policy floor rules.
4. Deployment manifest rendering is handled by `ci/render-manifests.py`, dynamically injecting container ports, non-root UIDs, and health probes from `resolved-config.json`.
5. Automated dependency updates are synchronized by `ci/sync-dependabot.py` during `make init`, dynamically configuring `.github/dependabot.yml` to track the matching package ecosystem (`npm`, `pip`, `gomod`, `maven`, `gradle`, `nuget`, `cargo`) and `docker` for `/application` with noise-reducing PR groups, pruning unused ecosystems so Dependabot never fails on missing manifest files.

---

## 1. Support Matrix

Per our rigorous verification standards:
- **PASS**: Explicitly verified by executing automated RED (fail-closed, non-zero exit) and GREEN (clean, exit 0) tests with exact rule match.
- **NOT VERIFIED**: Infrastructure or test stages not executed in this environment (e.g., live cloud cluster deployment).

| Language / Ecosystem | Manifest / Lockfile | Dockerfile Resolution (Port & UID) | SAST Clean (GREEN) | SAST Vulnerable (RED Blocked) | SCA Lockfile Check | K8s Manifest Rendering | Live DAST (OWASP ZAP) | Live AKS Deployment | Platform Classification |
|---|---|---|---|---|---|---|---|---|---|
| **Node.js (JavaScript)** | `package.json` / `package-lock.json` | **PASS** (Port 3000, UID 65532) | **PASS** (Exit 0) | **PASS** (Exit 1) | **PASS** (`present`) | **PASS** | NOT VERIFIED | NOT VERIFIED | **SUPPORTED (CI/CD Gates Verified)** |
| **Python** | `requirements.txt` | **PASS** (Port 8000, UID 10001) | **PASS** (Exit 0) | **PASS** (Exit 1) | **PASS** (`present`) | **PASS** | NOT VERIFIED | NOT VERIFIED | **SUPPORTED (CI/CD Gates Verified)** |
| **Go (Golang)** | `go.mod` / `go.sum` | **PASS** (Port 8080, UID 10002) | **PASS** (Exit 0) | **PASS** (Exit 1) | **PASS** (`present`) | **PASS** | NOT VERIFIED | NOT VERIFIED | **SUPPORTED (CI/CD Gates Verified)** |
| **Java** | `pom.xml` | **PASS** (Port 8081, UID 10003) | **PASS** (Exit 0) | **PASS** (Exit 1) | **PASS** (`present`) | **PASS** | NOT VERIFIED | NOT VERIFIED | **SUPPORTED (CI/CD Gates Verified)** |
| **.NET (C#)** | `*.csproj` / `packages.lock.json` | **PASS** (Port 5000, UID 10004) | **PASS** (Exit 0) | **PASS** (Exit 1) | **PASS** (`present`) | **PASS** | NOT VERIFIED | NOT VERIFIED | **SUPPORTED (CI/CD Gates Verified)** |

> [!NOTE]
> Live AKS deployment and live DAST scans are labeled **NOT VERIFIED** for the sample applications because live cluster deployment and web spidering require an active cloud deployment, which is executed in end-to-end integration environments. The local DAST harness was proven on the primary reference application during Phase 7.

---

## 2. Language Verification Evidence

Sample applications for all 5 ecosystems are located under `examples/<language>/`. Automated end-to-end test validation is codified in `tests/test_stage6_multilang.py`.

### 2.1. Node.js (JavaScript)
- **Sample Path:** `examples/nodejs/`
- **Detected Language:** `javascript`
- **Lockfile Status:** `present` (`examples/nodejs/package-lock.json`)
- **Resolved Port:** `3000` (detected from `EXPOSE 3000`)
- **Resolved Non-Root User:** UID `65532`, GID `65532` (detected from `USER 65532:65532`)
- **SAST GREEN Run:** Exit code `0`, `0` findings.
- **SAST RED Run:** Exit code `1` (fail-closed).
  - Triggered rule: `security.semgrep.rules.javascript.capstone-eval-like-construct`
  - Triggering construct: `eval(userInput)` in `server.red.js`
- **Rendered Manifests:**
  - Deployment `containerPort`: `3000`
  - Pod SecurityContext `runAsUser`: `65532`

### 2.2. Python
- **Sample Path:** `examples/python/`
- **Detected Language:** `python`
- **Lockfile Status:** `present` (`examples/python/requirements.txt`)
- **Resolved Port:** `8000` (detected from `EXPOSE 8000`)
- **Resolved Non-Root User:** UID `10001`, GID `10001` (detected from `USER 10001:10001`)
- **SAST GREEN Run:** Exit code `0`, `0` findings.
- **SAST RED Run:** Exit code `1` (fail-closed).
  - Triggered rules:
    - `security.semgrep.rules.python.python-subprocess-shell-true`
    - `security.semgrep.rules.python.python-no-eval`
  - Triggering construct: `subprocess.run(..., shell=True)` and `eval(...)` in `app.red.py`
- **Rendered Manifests:**
  - Deployment `containerPort`: `8000`
  - Pod SecurityContext `runAsUser`: `10001`

### 2.3. Go (Golang)
- **Sample Path:** `examples/go/`
- **Detected Language:** `go`
- **Lockfile Status:** `present` (`examples/go/go.sum`)
- **Resolved Port:** `8080` (detected from `EXPOSE 8080`)
- **Resolved Non-Root User:** UID `10002`, GID `10002` (detected from `USER 10002:10002`)
- **SAST GREEN Run:** Exit code `0`, `0` findings.
- **SAST RED Run:** Exit code `1` (fail-closed).
  - Triggered rule: `security.semgrep.rules.go.go-exec-command`
  - Triggering construct: `exec.Command(...)` in `main.red.go`
- **Rendered Manifests:**
  - Deployment `containerPort`: `8080`
  - Pod SecurityContext `runAsUser`: `10002`

### 2.4. Java
- **Sample Path:** `examples/java/`
- **Detected Language:** `java`
- **Lockfile Status:** `present` (`examples/java/pom.xml`)
- **Resolved Port:** `8081` (detected from `EXPOSE 8081`)
- **Resolved Non-Root User:** UID `10003`, GID `10003` (detected from `USER 10003:10003`)
- **SAST GREEN Run:** Exit code `0`, `0` findings.
- **SAST RED Run:** Exit code `1` (fail-closed).
  - Triggered rule: `security.semgrep.rules.java.java-runtime-exec`
  - Triggering construct: `Runtime.getRuntime().exec(...)` in `App.red.java`
- **Rendered Manifests:**
  - Deployment `containerPort`: `8081`
  - Pod SecurityContext `runAsUser`: `10003`

### 2.5. .NET (C#)
- **Sample Path:** `examples/dotnet/`
- **Detected Language:** `csharp`
- **Lockfile Status:** `present` (`examples/dotnet/packages.lock.json`)
- **Resolved Port:** `5000` (detected from `EXPOSE 5000`)
- **Resolved Non-Root User:** UID `10004`, GID `10004` (detected from `USER 10004:10004`)
- **SAST GREEN Run:** Exit code `0`, `0` findings.
- **SAST RED Run:** Exit code `1` (fail-closed).
  - Triggered rule: `security.semgrep.rules.csharp.csharp-process-start`
  - Triggering construct: `Process.Start(...)` in `Program.red.cs`
- **Rendered Manifests:**
  - Deployment `containerPort`: `5000`
  - Pod SecurityContext `runAsUser`: `10004`

---

## 3. Test Suite Reference

All verification checks are automated in `tests/test_stage6_multilang.py`:
1. `test_01_language_and_lockfile_detection`: Validates language and lockfile detection for all 5 sample applications.
2. `test_02_dockerfile_port_and_user_detection`: Validates dynamic port and non-root UID/GID parsing for all 5 Dockerfiles.
3. `test_03_full_multiservice_config_resolution`: Resolves a multi-service `pipeline.config.yaml` containing all 5 services simultaneously into `resolved-config.json`.
4. `test_04_multilang_manifest_rendering`: Renders Kubernetes Deployments, Services, and Kyverno policies, verifying dynamically rendered container ports and UIDs.
5. `test_05_sca_lockfile_policy_enforcement`: Tests policy floor enforcement requiring lockfile presence, verifying fail-closed behavior on missing lockfiles.
6. `test_06_sast_red_green_all_languages`: Executes Semgrep SAST across all 5 languages, confirming exit code `0` on clean fixtures and exit code `1` on vulnerable fixtures.
