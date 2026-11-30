# Dynamic Application Security Testing (DAST) with OWASP ZAP

Bu sənəd **Secure CI/CD Pipeline to Cloud Kubernetes** layihəsində **Phase 7 — Dynamic Application Security Testing (DAST)** inteqrasiyasını, arxitekturasını, skan növlərini, DefectDojo sinxronizasiyasını və təhlükəsizlik qapısı (severity gate) siyasətini ətraflı izah edir.

---

## 1. DAST Konsepsiyası və Əhəmiyyəti

Statik təhlillər (SAST, SCA, Secret Scanning, IaC) mənbə kodunu və konfiqurasiya fayllarını "ağ qutu" (white-box) prizmasından yoxlayır. Lakin tətbiqin real mühitdə necə davrandığı, HTTP başlıqlarının necə formalaşdığı, server bannerlərinin sızıb-sızmadığı, sessiya idarəetməsi və cache davranışları yalnız **işlək tətbiqə kənardan sorğular göndərməklə** (black-box / dynamic testing) aşkar edilə bilər.

DAST-ın əsas hədəfləri:
- Tətbiqi xarici hücumçu baxış bucağından test etmək.
- Çatışmayan təhlükəsizlik başlıqlarını (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` və s.) aşkar etmək.
- İnformasiya sızması və texnologiya barmaq izlərini (`X-Powered-By`, ətraflı server xətaları) müəyyənləşdirmək.
- Zəif cookie və keş konfiqurasiyalarını aşkarlamaq.
- İnjection (SQLi, XSS, Command Injection) və zəif yönləndirmə zəifliklərini real HTTP axınında yoxlamaq.

---

## 2. DAST Arxitekturası və İş Axını

Layihənin DAST arxitekturası ardıcıl və təhlükəsiz addımlardan ibarətdir:

```mermaid
flowchart TD
    A["GitHub Actions / Local Trigger"] --> B["Build Hardened App Container\n(capstone-local:test)"]
    B --> C["Start Isolated Container\n(ci/dast-app-manager.sh start)"]
    C --> D{"Health Check Probe\nGET /health -> HTTP 200 OK"}
    D -- "Sağlam" --> E["OWASP ZAP Runner\n(zaproxy/zap-stable:2.16.0)"]
    D -- "Uğursuz" --> X["Container Teardown & FAIL"]
    E --> F["Generate Multi-format Reports\n(JSON, HTML, XML, LOG)"]
    F --> G["Stop & Cleanup Test Container\n(ci/dast-app-manager.sh stop)"]
    G --> H["Fail-Closed Report Validation\n(ci/defectdojo_upload.py)"]
    H --> I["DefectDojo Reimport\n(/api/v2/reimport-scan/)"]
    I --> J["Read-back Finding Verification\n(API /api/v2/findings/?test=ID)"]
    J --> K["Severity Policy Evaluation\n(ci/severity_gate.py)"]
    K -- "CRITICAL/HIGH > 0" --> L["❌ Pipeline BLOCK (Exit 1)"]
    K -- "Only LOW/INFO / Policy OK" --> M["✅ Pipeline PASS (Exit 0)"]
```

### Kritik Qaydalar:
1. **İzolyasiya**: ZAP heç vaxt production mühitini və ya xarici servisləri skan etmir. Skan yalnız CI/CD zamanı müvəqqəti qaldırılan və disposable olan konteynerə qarşı icra edilir.
2. **Fail-Closed Teardown**: Skan uğurla və ya xəta ilə başa çatmasından asılı olmayaraq, test konteyneri həmişə dayandırılır və silinir (`trap` və GitHub Actions `if: always()`).
3. **Mərkəzi İdxal Əvvəl, Gate Qərarı Sonra**: DefectDojo upload-u severity gate-dən **ƏVVƏL** icra olunur ki, hətta gate FAIL etsə belə, tapıntılar DefectDojo-da arxivlənsin və sübut itməsin.

---

## 3. OWASP ZAP Skan Növləri

Layihə iki əsas rejim təqdim edir:

### A. Baseline Scan (`zap-baseline.py`)
- **Təyinatı**: Gündəlik Pull Request-lər və push hadisələri üçün standart yoxlama.
- **Xüsusiyyətləri**:
  - Qeyri-invaziv (non-intrusive) passiv analiz.
  - ZAP Spider vasitəsilə tətbiqin bütün daxili endpoint-lərini (`/`, `/health`, `/api/tasks`) kəşf edir.
  - Cavab başlıqlarını, keş siyasətini, cookie bayraqlarını və təhlükəsizlik konfiqurasiyalarını yoxlayır.
  - Tətbiqin işinə xələl gətirmir və sürətli icra olunur (təxminən 1-2 dəqiqə).
- **İcra əmri**:
  ```bash
  bash ci/run-dast.sh baseline
  ```

### B. Active Scan (`zap-full-scan.py`)
- **Təyinatı**: Həftəlik planlaşdırılmış (scheduled) və ya `workflow_dispatch` ilə manual icra.
- **Xüsusiyyətləri**:
  - Dərin penetrasiya testləri və hücum payload-ları göndərir (SQL injection, XSS, Path Traversal, header manipulation).
  - Yalnız izolə edilmiş mühitdə icra olunur; real və ya prod məlumatlarına toxunmur.
- **İcra əmri**:
  ```bash
  bash ci/run-dast.sh active
  ```

---

## 4. Tətbiq Konteynerinin İdarə Olunması və Sağlamlıq Yoxlanışı

Tətbiqin idarə olunması üçün xüsusi [ci/dast-app-manager.sh](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/ci/dast-app-manager.sh) skripti tərtib edilmişdir:

- **Konteyner**: `capstone-local:test` (hardened Dockerfile əsasında non-root `65532` istifadəçisi ilə).
- **Port**: `3000` (konfiqurasiya olunan `APP_PORT`).
- **Target URL**: `http://host.docker.internal:3000` (ZAP konteynerindən host şəbəkəsinə çıxış üçün).
- **Sağlamlıq endpoint-i**: `GET /health` (`status: ok`).
- **Gözləmə müddəti**: 30 saniyəyə qədər hər 1 saniyədən bir probe; əgər tətbiq 200 OK qaytarmasa, proses fail-closed olaraq dayanır.

---

## 5. Hesabat Formatları və Validasiya

ZAP icrası nəticəsində 3 fərqli hesabat generasiya edilir:

| Fayl | Format | Təyinatı |
|---|---|---|
| `reports/zap-report.json` | JSON | `ci/severity_gate.py` tərəfindən avtomatlaşdırılmış risk təhlili üçün |
| `reports/zap-report.html` | HTML | Mühəndislər və auditorlar üçün qrafik vizual hesabat |
| `reports/zap-report.xml` | XML | DefectDojo `ZAP Scan` parser-inin tələb etdiyi format |

### Fail-Closed Validasiya ([ci/defectdojo_upload.py](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/ci/defectdojo_upload.py))
- Boş (0-byte) fayllar qəti şəkildə rədd edilir.
- Zədələnmiş XML/JSON strukturları rədd edilir.
- Yalnız kök elementi `<OWASPZAPReport>` olan və ya etibarlı ZAP JSON strukturu daşıyan hesabatlar qəbul edilir.

---

## 6. DefectDojo İnteqrasiyası

DefectDojo ilə inteqrasiya layihənin mərkəzi v2 API-si vasitəsilə həyata keçirilir:

- **Endpoint**: `/api/v2/reimport-scan/`
- **Scan Type**: `ZAP Scan`
- **Engagement**: `CI/CD Security Gates` (Engagement ID: `1`)
- **Product**: `devsecops-pipeline-k8s` (Product ID: `1`)
- **Doğrulama**: Upload bitdikdən dərhal sonra `/api/v2/findings/?test=<ID>&active=true` çağırılaraq tapıntıların DefectDojo bazasına yazıldığı təsdiqlənir.

---

## 7. Severity Gate Siyasəti

Vahid təhlükəsizlik siyasəti [ci/policy.yaml](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/ci/policy.yaml) faylında müəyyən edilmişdir:

```yaml
  # DAST — Dynamic Application Security Testing (OWASP ZAP — Phase 7)
  zap:
    critical: { action: block }
    high:     { action: block }
    medium:   { action: warn, max_allowed: 10 }
    low:      { action: warn }
    unknown:  { action: warn }
```

### Risk Kodlarının Uyğunlaşdırılması:
`ci/severity_gate.py` daxilində ZAP risk kodları aşağıdakı kimi xəritələnir:
- `riskcode: "3"` $\rightarrow$ **HIGH** (siqnal: dərhal BLOCK)
- `riskcode: "2"` $\rightarrow$ **MEDIUM** (siqnal: xəbərdarlıq, limit: 10)
- `riskcode: "1"` $\rightarrow$ **LOW** (siqnal: xəbərdarlıq)
- `riskcode: "0"` $\rightarrow$ **LOW / INFORMATIONAL** (siqnal: xəbərdarlıq)
- `confidence: "0"` (False Positive) $\rightarrow$ avtomatik kənarlaşdırılır.

---

## 8. RED/GREEN Test Harness

Gate-in etibarlılığını sübut etmək üçün [tests/red/run-dast-test.sh](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/tests/red/run-dast-test.sh) ssenarisi yaradılmışdır:

1. **GREEN Test**: Təmiz tətbiqin baseline hesabatı yoxlanılır $\rightarrow$ **PASS** (exit 0).
2. **RED Test**: Süni SQL Injection (High severity) tapıntısı olan hesabat verilir $\rightarrow$ **BLOCK** (exit 1).
3. **Fail-Closed Test**: 0-byte və zədələnmiş XML faylları verilir $\rightarrow$ Validasiya xətası ilə **REJECT**.
4. **DefectDojo Live Test**: ZAP XML hesabatı DefectDojo-ya yüklənir və aktiv tapıntı sayı oxunaraq təsdiqlənir.

### Testin İcrası:
```bash
export DD_API_KEY="<DEFECTDOJO_TOKEN>"
export DD_URL="http://localhost:8080"
export DD_ENGAGEMENT_ID="1"
bash tests/red/run-dast-test.sh
```

---

## 9. GitHub Actions CI/CD İnteqrasiyası

Layihədə iki səviyyəli workflow təmin olunmuşdur:
1. **Müstəqil DAST Workflow**: [.github/workflows-disabled/dast.yml](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/.github/workflows-disabled/dast.yml) — PR və push hadisələrində baseline, manual/schedule olduqda isə aktiv skan seçimi təqdim edir.
2. **Vahid Security Gates Workflow**: [.github/workflows-disabled/security.yml](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/.github/workflows-disabled/security.yml) — `gate-7-dast` job-u əlavə edilərək bütün təhlükəsizlik qapılarını (SAST, SCA, Secret, IaC, CI, DAST) tək bir mütləq status check-də birləşdirir.
