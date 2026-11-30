# Cloud Provider Boundary Contract (`ci/providers/`)

Bu qovluq bulud-spesifik əməliyyatları (autentifikasiya, konteyner reyestri, Kubernetes klasteri girişi və preflight yoxlamaları) əsas DevSecOps məntiqindən ayırır.

## 1. Dəstəklənən Provider-lər

| Provider | Status | Qovluq |
|---|---|---|
| `azure` (Entra ID OIDC + ACR + AKS) | **IMPLEMENTED** | [ci/providers/azure/](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/ci/providers/azure/) |
| `aws` / `gcp` | **NOT IMPLEMENTED** | Gələcək genişlənmə üçün müqavilə aşağıda sənədləşdirilib |

> `ci/resolve-config.py` və `ci/preflight.sh` yalnız `ci/providers/<provider>/` qovluğu mövcud olan provider-ləri qəbul edir; naməlum provider olduqda fail-closed dayanır.

---

## 2. Provider Müqaviləsi (Interface)

Hər `ci/providers/<provider>/` qovluğu aşağıdakı 5 icra olunan skripti təmin etməlidir:

| Skript | Məqsəd | Tələb olunan Env / `resolved-config.json` Sahələri | Exit Code |
|---|---|---|---|
| `login.sh` | Keyless OIDC autentifikasiyası | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | `0` = OK, `!=0` = FAIL |
| `registry-push-quarantine.sh` | İmicin karantin reyestrinə push edilməsi | `ACR_NAME` (`cloud.acr_name`), `IMAGE_REPO`, `IMAGE_TAG` | `0` = OK, `!=0` = FAIL |
| `registry-promote-lock.sh` | Digest promote (`--promote`) və immutability kilidi (`--lock`) | `ACR_NAME`, `IMAGE_REPO`, `IMAGE_TAG`, `QUARANTINE_DIGEST` / `IMAGE_DIGEST` | `0` = OK, `!=0` = FAIL |
| `cluster-login.sh` | Klaster kubeconfig kontekstinin alınması | `AKS_RESOURCE_GROUP`, `AKS_CLUSTER_NAME`, `NAMESPACE` | `0` = OK, `!=0` = FAIL |
| `preflight-checks.sh` | **Strictly read-only** bağlantının yoxlanması (`local` / `ci`) | `ACR_NAME`, `AKS_CLUSTER_NAME`, `AKS_RESOURCE_GROUP` | `0` = PASS/WARN, `1` = FAIL |

---

## 3. Yeni Provider (məs. AWS ECR/EKS) Əlavə Etmək Üçün Portability Qeydləri

1. `pipeline.config.schema.json`-da `provider` enum-una yeni adı əlavə edin və provider-ə məxsus `cloud` sahələrini təyin edin.
2. `ci/providers/<provider>/` altında yuxarıdakı 5 skripti implementasiya edin.
3. **Portativ olmayan xüsusiyyətlər (DİQQƏT):**
   - **Image Lock:** Azure ACR manifest və tag səviyyəsində `write-enabled=false` + `delete-enabled=false` dəstəkləyir. AWS ECR-də bunun ekvivalenti repository-level **Tag Immutability** (`IMMUTABLE`) konfiqurasiyasıdır (fərdi digest kilidi yoxdur).
   - **OIDC Federation:** Azure `api://AzureADTokenExchange` audience istifadə edir; AWS IAM OIDC `sts.amazonaws.com` istifadə edir.
   - **Kubeconfig Auth:** Azure `kubelogin` + Entra ID RBAC istifadə edir; AWS `aws eks get-token` istifadə edir.
