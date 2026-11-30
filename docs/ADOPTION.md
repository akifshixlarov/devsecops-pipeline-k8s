# Enterprise Adoption Guide

This guide outlines the requirements, setup steps, and operational boundaries for integrating `devsecops-pipeline-k8s` into enterprise environments.

---

## 1. List 1: "You Must Provide" (Company Prerequisites)

The pipeline automates security gates, vulnerability management, container signing, and Kubernetes deployment. To operate the cloud stages, your organization must provision the following cloud and security infrastructure:

### 1. Azure Tenant, Subscription & Entra ID Workload Identity Federation
- **What is required:** An Azure Subscription and an Entra ID Application / User-Assigned Managed Identity federated via GitHub Actions OIDC (credential-free login).
- **Exact Provisioning CLI:**
  ```bash
  # 1. Create User-Assigned Managed Identity
  az identity create --name id-devsecops-pipeline --resource-group <YOUR_RG>

  # 2. Add Federated Identity Credential for main branch
  az identity federated-credential create \
    --name fedcred-main \
    --identity-name id-devsecops-pipeline \
    --resource-group <YOUR_RG> \
    --issuer "https://token.actions.githubusercontent.com" \
    --subject "repo:<YOUR_ORG>/<YOUR_REPO>:ref:refs/heads/main" \
    --audiences "api://AzureADTokenExchange"
  ```
- **How `make doctor` verifies it:**
  Checks that `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and `AZURE_SUBSCRIPTION_ID` are present in environment variables, and in CI mode executes `ci/providers/azure/cloud-login.sh` to test OIDC token exchange.

### 2. Azure Container Registry (ACR) with Quarantine/Production Repositories
- **What is required:** An Azure Container Registry (Premium or Standard) with AcrPush permissions and OCI 1.1 artifact support for Cosign signatures.
- **Exact Provisioning CLI:**
  ```bash
  az acr create --name <YOUR_ACR_NAME> --resource-group <YOUR_RG> --sku Standard --admin-enabled false
  # Assign AcrPush role to Managed Identity
  ACR_ID=$(az acr show --name <YOUR_ACR_NAME> --query id -o tsv)
  IDENTITY_SP_ID=$(az identity show --name id-devsecops-pipeline --resource-group <YOUR_RG> --query principalId -o tsv)
  az role assignment create --assignee "${IDENTITY_SP_ID}" --role "AcrPush" --scope "${ACR_ID}"
  ```
- **How `make doctor` verifies it:**
  Executes `az acr repository list --name <YOUR_ACR_NAME>` to confirm network reachability and authorization.

### 3. Azure Kubernetes Service (AKS) with NetworkPolicy and Kyverno
- **What is required:** An AKS cluster with NetworkPolicy enabled (`azure` or `calico`), Workload Identity enabled, and Kyverno admission controller installed.
- **Exact Provisioning CLI:**
  ```bash
  # 1. Create AKS cluster with Azure CNI & NetworkPolicy
  az aks create \
    --resource-group <YOUR_RG> \
    --name <YOUR_AKS_NAME> \
    --network-plugin azure \
    --network-policy azure \
    --enable-managed-identity \
    --attach-acr <YOUR_ACR_NAME>

  # 2. Install Kyverno Admission Controller via Helm
  helm repo add kyverno https://kyverno.github.io/kyverno/
  helm repo update
  helm install kyverno kyverno/kyverno -n kyverno --create-namespace
  ```
- **How `make doctor` verifies it:**
  Runs `kubectl cluster-info` and queries `kubectl get crd clusterpolicies.kyverno.io` to ensure the admission webhook is ready to evaluate Cosign image signatures.

### 4. GitHub Repository Secrets & Branch Rulesets
- **What is required:**
  - Repository / Environment Secrets: `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `DD_URL`, `DD_API_KEY`, `DD_ENGAGEMENT_ID`. <!-- gitleaks:allow -->
  - Branch Protection / Ruleset on `main`:
    - Require pull request with minimum 1 approval.
    - Require review from Code Owners (`.github/CODEOWNERS`).
    - Dismiss stale approvals on push.
    - Require status checks: `Security Gate (required)`.
- **Exact Portal / CLI Path:**
  GitHub Web UI $\rightarrow$ **Settings** $\rightarrow$ **Rules** $\rightarrow$ **Rulesets** $\rightarrow$ **New ruleset**.
  Or via GitHub CLI:
  ```bash
  gh secret set AZURE_CLIENT_ID --body "<GUID>" # gitleaks:allow
  gh secret set AZURE_TENANT_ID --body "<GUID>" # gitleaks:allow
  gh secret set AZURE_SUBSCRIPTION_ID --body "<GUID>" # gitleaks:allow
  gh secret set DD_URL --body "https://defectdojo.yourcompany.com" # gitleaks:allow
  gh secret set DD_API_KEY --body "<TOKEN>" # gitleaks:allow
  gh secret set DD_ENGAGEMENT_ID --body "<ID>" # gitleaks:allow
  ```
- **How `make doctor` verifies it:**
  Audits `.github/CODEOWNERS` for protected security paths and inspects branch rulesets via GitHub API if `GITHUB_TOKEN` is present.

### 5. DefectDojo Instance & API Engagement
- **What is required:** A running DefectDojo v2.x server with an active Product and Engagement configured for automated report ingestion before security gate evaluation.
- **Exact Web UI Path:**
  DefectDojo UI $\rightarrow$ **Products** $\rightarrow$ **Add Product** (`product_name` in `pipeline.config.yaml`) $\rightarrow$ **Engagements** $\rightarrow$ **Add Interactive Engagement** $\rightarrow$ Copy API Key from user profile.
- **How `make doctor` verifies it:**
  Queries `GET ${DD_URL}/api/v2/products/?name=${DD_PROD_NAME}` to verify API endpoint availability, authentication, and product existence.

### 6. Ingress, Custom Domain & TLS (Optional — For Public Live DAST)
- **What is required:** If live DAST is to spider publicly hosted staging environments, an Ingress controller (e.g., ingress-nginx) with valid TLS certificates must route to the application Service.

---

## 2. List 2: "Known Limits" (Honest Scope Boundaries)

To ensure transparent operational expectations, the following boundaries represent deliberate architectural trade-offs:

1. **Cloud Provider Portability:**
   - The production container registry and Kubernetes admission stack are optimized for **Microsoft Azure** (`ci/providers/azure/`: Azure OIDC, ACR, AKS).
   - Supporting AWS (EKS + ECR) or GCP (GKE + Artifact Registry) requires implementing matching provider scripts under `ci/providers/aws/` or `ci/providers/gcp/` to encapsulate OIDC token exchange and cluster credentials.
2. **Restricted Container Security Profile & Legacy Applications:**
   - The pipeline enforces strict runtime hardening: `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, and non-root numeric `runAsUser > 0`.
   - Legacy monolithic applications that write runtime state into arbitrary root directories (e.g., `/var/log` or application root) will fail container execution unless explicit `hardening.extra_writable_paths` (backed by `emptyDir` mounts) are configured in `pipeline.config.yaml` or an active exception is documented.
3. **Detection Boundaries of Static SAST and SCA:**
   - SAST (Semgrep) and SCA (Trivy) detect known syntax vulnerabilities, insecure API usage patterns, hardcoded secrets, and published CVEs.
   - They **cannot detect**:
     - Business logic flaws (e.g., authorizing a transaction with incorrect privilege level).
     - Flaws in proprietary binary dependencies lacking metadata.
     - Zero-day vulnerabilities lacking an advisory or CVE identifier.
4. **Dynamic Application Security Testing (DAST) Scope:**
   - The OWASP ZAP DAST harness performs automated passive and baseline spidering against loopback (`127.0.0.1`) or reachable staging instances.
   - Applications requiring complex multi-factor authentication (MFA), CAPTCHA, or single-page JavaScript state machines without OpenAPI/Swagger specifications may experience limited crawl coverage unless authenticated ZAP contexts or integration test harnesses are provided.

---

## 3. Developer Onboarding & Multi-Language Bootstrap (`make init`)

When onboarding a new service or adopting repository:
1. Configure `pipeline.config.yaml` with your service directory, cloud parameters, and optional explicit `language` / `ecosystem` (e.g., `node`, `python`, `go`, `java`, `rust`).
2. Run `make init`:
   - Copies `pipeline.config.example.yaml` if not present.
   - Synchronizes Cosign OIDC trust policy against the Git remote.
   - Installs pre-commit security hooks (`.githooks/pre-commit`).
   - Automatically synchronizes `.github/dependabot.yml` via `ci/sync-dependabot.py` for the chosen `/application` language (`npm`, `pip`, `gomod`, `maven`, `cargo`, etc.) and `docker` with noise-reducing PR grouping, removing irrelevant ecosystems so Dependabot never fails on missing manifest files.
   - Runs `make doctor` to verify enterprise toolchains and policy configurations.
