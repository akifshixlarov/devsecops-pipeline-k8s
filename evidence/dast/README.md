# Phase 7 — Dynamic Application Security Testing (DAST) Evidence

Bu qovluq **Phase 7 — OWASP ZAP DAST** inteqrasiyasının icra və yoxlama sübutlarını saxlayır.

---

## 1. DAST İnteqrasiya Arxitekturası

```text
GitHub Push / PR / Dispatch
       │
       ▼
İzolə edilmiş test mühiti (Docker: capstone-local:test)
       │
       ▼
Sağlamlıq yoxlanışı (GET /health -> HTTP 200 OK)
       │
       ▼
OWASP ZAP Konteyneri (zaproxy/zap-stable:2.16.0)
       ├── zap-baseline.py (Passive Scan + Spider)
       └── zap-full-scan.py (Active Penetration Scan)
       │
       ▼
Hesabat generasiyası
       ├── reports/zap-report.json
       ├── reports/zap-report.html
       └── reports/zap-report.xml
       │
       ▼
Fail-Closed Hesabat Validasiyası (ci/defectdojo_upload.py)
       │
       ▼
DefectDojo Reimport (/api/v2/reimport-scan/)
       ├── Parser: "ZAP Scan"
       ├── Test ID: 11
       └── Aktiv Finding Sayı Təsdiqi
       │
       ▼
Vahid Severity Gate (ci/severity_gate.py + ci/policy.yaml)
       │
       ▼
Qərar: PASS (exit 0) və ya BLOCK (exit 1)
```

---

## 2. Saxlanılan Sübut Faylları

| Fayl | Təsvir |
|---|---|
| [zap-report.json](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/evidence/dast/zap-report.json) | OWASP ZAP tərəfindən generasiya edilmiş strukturlaşdırılmış JSON hesabatı |
| [zap-report.html](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/evidence/dast/zap-report.html) | OWASP ZAP insan oxunaqlı vizual HTML audit hesabatı |
| [zap-report.xml](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/evidence/dast/zap-report.xml) | DefectDojo `ZAP Scan` parser-i üçün generasiya edilmiş XML hesabatı |
| [zap-scan.log](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/evidence/dast/zap-scan.log) | ZAP runner-in tam çıxış və konsol jurnalı |
| [defectdojo-findings.json](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/evidence/dast/defectdojo-findings.json) | DefectDojo API-dən (`/api/v2/findings/?test=11`) oxunmuş aktiv tapıntılar |
| [red-green-test.log](file:///e:/Main%20Programs/dell/Projects/devsecops-pipeline-k8s/evidence/dast/red-green-test.log) | RED/GREEN test icrasının nəticəsi (5/5 PASS) |

---

## 3. DefectDojo İdxal Detalları

- **Məhsul**: `devsecops-pipeline-k8s` (ID: `1`)
- **Engagement**: `CI/CD Security Gates` (ID: `1`)
- **Test ID**: `11`
- **Test Növü**: `ZAP Scan`
- **Aktiv Tapıntılar**:
  1. `ZAP Is Out of Date` (CWE-1104, Severity: Low, Finding ID: 130)
  2. `Storable and Cacheable Content` (CWE-524, Severity: Info, Finding ID: 131)

---

## 4. Severity Gate Doğrulaması

`ci/policy.yaml` üzrə DAST siyasəti:
- `critical`: **BLOCK**
- `high`: **BLOCK**
- `medium`: **WARN** (max allowed: 10)
- `low`: **WARN**
- `unknown`: **WARN**

Təmiz baza skanında yalnız 2 ədəd `LOW`/`INFO` səviyyəli tövsiyə xarakterli alert aşkar edildiyinə görə gate **PASS** (exit code 0) vermişdir.
Süni şəkildə High riskli zəiflik daxil edildikdə isə gate dərhal **BLOCK** (exit code 1) vermişdir.
