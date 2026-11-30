# Changelog

All notable changes to the `devsecops-pipeline-k8s` platform are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-11-30

### Summary
Initial commercial-grade release of the Turnkey Language-Agnostic DevSecOps Pipeline Platform to Cloud Kubernetes (Azure AKS + ACR).

### Added
- **Central Configuration Engine (`pipeline.config.yaml`):**
  - Declarative configuration validated against `pipeline.config.schema.json`.
  - Deterministic resolution engine (`ci/resolve-config.py`) that derives runtime metadata (ports, non-root UIDs, languages, lockfile status, probes) with strict provenance tracking into `resolved-config.json`.
- **Language-Agnostic Security Scanning (SAST & SCA):**
  - Semgrep SAST runner (`ci/run-sast.py`) consuming targeted language packs from `security/semgrep/language-packs.yaml` (never using `--config auto`, keeping `--metrics=off`).
  - Trivy SCA & SBOM runner (`ci/run-sca.py`) enforcing mandatory lockfile presence per policy floor and producing CycloneDX SBOMs.
- **Dynamic Kubernetes Manifest & Kyverno Rendering:**
  - Deterministic template rendering (`ci/render-manifests.py`) generating digest-only image deployments, parameterized numeric UIDs/GIDs, explicit health probes, and Kyverno image verification policies.
  - Container hardening dry-run validator (`ci/validate-hardening.py`) enforcing read-only root filesystems and privilege escalation prevention before cloud deployment.
- **Cloud Provider Boundary:**
  - Encapsulated provider scripts under `ci/providers/azure/` for Azure OIDC login, ACR quarantine/production promotion, and AKS cluster authentication.
- **Enterprise Preflight Doctor (`make doctor`):**
  - Read-only diagnostic suite (`ci/preflight.sh`) auditing local and CI prerequisites, environment variables, toolchain binaries, and branch protections with actionable remediation steps.
- **Multi-Language Proof Suite & Matrix:**
  - Automated test suite (`tests/test_stage6_multilang.py`) verifying deterministic RED (fail-closed, exit 1) and GREEN (clean, exit 0) behavior across Node.js, Python, Go, Java, and .NET.
  - Empirical support matrix published in `docs/LANGUAGE-SUPPORT.md`.
- **Reusable Workflow Consumption:**
  - Published `.github/workflows/devsecops-pipeline.yml` supporting `workflow_call` for centralized external repository consumption.
  - Onboarding bootstrap helper (`make init` / `ci/bootstrap.sh`) and clean starter directory (`application/`).

### Security
- **Policy Floor & Anti-Bypass Enforcement (`ci/policy.yaml`):**
  - Immutable policy floor blocking Critical and High findings across all scanners.
  - Time-bounded exception validator (`ci/validate-exceptions.py`) rejecting expired (>90 days), non-approved, or wildcard exceptions.
  - Mandatory CODEOWNERS protection (`.github/CODEOWNERS`) covering security-critical paths (`/.github/`, `/ci/`, `/security/`, `/k8s/`, `/pipeline.config.yaml`).
- **Secret Lifecycle Gates:**
  - Pre-commit secret prevention via Gitleaks (`.githooks/pre-commit`).
  - CI secret scanning gate with automatic masking and DefectDojo upload before block.
- **Supply Chain Integrity:**
  - Keyless container signing with Cosign via GitHub Actions OIDC and Sigstore Fulcio/Rekor.
  - Narrow trust policy verification (`ci/cosign-verify.sh`) and immutable ACR digest enforcement.

### Changed
- Replaced legacy Phase 1–7 capstone root `app/` folder with clean starter directory `application/` and consolidated all reference application files under `examples/nodejs/`.
- Replaced hardcoded personal and author identifiers across the repository with neutral placeholders (`<YOUR_ORG>`, `<YOUR_REPO>`).
