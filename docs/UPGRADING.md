# Upgrading & Version Pinning Guide

This guide describes how adopting organizations consume, version-pin, and safely upgrade the `devsecops-pipeline-k8s` platform.

---

## 1. Reusable Workflow Consumption (`workflow_call`)

The primary entry point for application repositories is the central reusable workflow:
`.github/workflows/devsecops-pipeline.yml`

An application repository consumes the pipeline without duplicating security scripts or GitHub Action steps:

```yaml
name: CI/CD Pipeline

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  devsecops:
    # Pin to a released semantic tag or an immutable 40-character commit SHA
    uses: <YOUR_ORG>/devsecops-pipeline-k8s/.github/workflows/devsecops-pipeline.yml@v1.0.0
    with:
      config_file: 'pipeline.config.yaml'
      deploy_enabled: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}
    secrets:
      AZURE_CLIENT_ID: ${{ secrets.AZURE_CLIENT_ID }}
      AZURE_TENANT_ID: ${{ secrets.AZURE_TENANT_ID }}
      AZURE_SUBSCRIPTION_ID: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
      DD_URL: ${{ secrets.DD_URL }}
      DD_API_KEY: ${{ secrets.DD_API_KEY }}
      DD_ENGAGEMENT_ID: ${{ secrets.DD_ENGAGEMENT_ID }}
```

### Supported Inputs
- `config_file` (string, optional, default: `pipeline.config.yaml`): Path to your central pipeline configuration.
- `deploy_enabled` (boolean, optional, default: `false`): When `true`, enables image promotion, Cosign signing, ACR lock, manifest rendering, and AKS deployment.

### Required Secrets
- `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`: Entra ID Workload Identity federation credentials for Azure OIDC login.
- `DD_URL`, `DD_API_KEY`, `DD_ENGAGEMENT_ID`: DefectDojo API URL, authentication token, and target engagement ID.

---

## 2. Version Pinning Strategy

To safeguard against upstream supply-chain poisoning and unexpected breaking changes, companies should follow one of two pinning strategies:

### Option A: Immutable Commit SHA Pinning (Highest Security — Recommended)
Pin to the full 40-character commit SHA of the verified release:
```yaml
uses: <YOUR_ORG>/devsecops-pipeline-k8s/.github/workflows/devsecops-pipeline.yml@1155294...
```
- **Pros:** 100% immutable; cryptographic guarantee against git tag mutation.
- **Cons:** Requires explicit PRs to bump the commit hash for new features or scanner rule updates.

### Option B: Semantic Version Tag Pinning
Pin to a major or minor semantic release tag:
```yaml
uses: <YOUR_ORG>/devsecops-pipeline-k8s/.github/workflows/devsecops-pipeline.yml@v1.0.0
```
- **Pros:** Clear human-readable version tracking.
- **Cons:** Tags in git are technically mutable unless protected by repository tag-protection rules.

---

## 3. Safe Upgrading Procedure

When upgrading to a newer pipeline version, follow this 4-step migration verification:

### Step 1: Review CHANGELOG.md
Read [CHANGELOG.md](../CHANGELOG.md) to inspect breaking changes, new scanner rules, modified policy floor thresholds, or schema updates.

### Step 2: Validate `pipeline.config.yaml` Schema
Verify that your existing `pipeline.config.yaml` satisfies the new release's `pipeline.config.schema.json`:
```bash
python3 ci/resolve-config.py --config pipeline.config.yaml --schema pipeline.config.schema.json
```

### Step 3: Verify Active Policy Exceptions
Check that no existing time-bounded exceptions in `pipeline.config.yaml` or `ci/policy.yaml` have expired:
```bash
python3 ci/validate-exceptions.py --policy ci/policy.yaml
```

### Step 4: Run Preflight Diagnostics
Run the read-only enterprise preflight suite:
```bash
make doctor
```
Once all preflight checks pass (`0 FAIL`), update your caller workflow's ref (`@v1.x.y`) in a test branch and open a Pull Request.
