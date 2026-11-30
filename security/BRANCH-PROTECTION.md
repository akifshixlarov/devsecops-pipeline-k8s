# GitHub Branch Protection & Ruleset Anti-Bypass Guide

Bu sənəd təhlükəsizlik qapılarının (Security Gates) Pull Request və ya birbaşa `push` yolu ilə **bypass edilməsinin qarşısını almaq** üçün GitHub Repository Ruleset / Branch Protection tələblərini müəyyən edir.

---

## 1. Məcburi Ruleset / Branch Protection Parametrləri (`main` branch)

GitHub Repository Settings $\rightarrow$ **Rules** $\rightarrow$ **Rulesets** (və ya **Branches** $\rightarrow$ **Branch protection rules**) bölməsində `main` branch-ı üçün aşağıdakı qaydalar məcburidir:

| Parametr | Tələb olunan dəyər | Səbəb (Anti-Bypass) |
|---|---|---|
| **Require a pull request before merging** | **Aktiv** (Minimum approvals: `1`) | Birbaşa `main`-ə kod itələməklə SAST/SCA/DAST yoxlamalarından yayınmanı bloklayır. |
| **Require review from Code Owners** | **Aktiv** (`.github/CODEOWNERS`) | Developer-in PR-da `ci/policy.yaml`, `ci/severity_gate.py`, `.github/`, `security/` və ya `k8s/` fayllarını dəyişib gate-i söndürməsinin qarşısını alır. |
| **Dismiss stale pull request approvals when new commits are pushed** | **Aktiv** | Təsdiqdən sonra zərərli və ya policy zəiflədən commit əlavə edilməsini bloklayır. |
| **Require status checks to pass before merging** | **Aktiv** + **Require branches to be up to date** | Köhnə ("stale") yaşıl nəticə ilə yeni commit-in merge edilməsinin (race condition) qarşısını alır. |
| **Required Status Check Name** | `Security Gate (required)` (`security-gate`) | Tək agregator check istifadə olunur ki, ayrı-ayrı job-ların adı dəyişəndə və ya job `skipped` olanda bypass baş verməsin. |
| **Do not allow bypassing the above settings** (Include administrators) | **Aktiv** | Admin hesablarının belə təhlükəsizlik qapılarını keçməsini əngəlləyir. |
| **Restrict deletions** & **Block force pushes** | **Aktiv** | Git tarixçəsinin və audit izlərinin silinməsini bloklayır. |

---

## 2. Exception İdarəetməsi və Code Owner Nəzarəti

1. Hər hansı qayda və ya CVE üçün müvəqqəti istisna (`exceptions[]` in `ci/policy.yaml`) əlavə edildikdə `.github/CODEOWNERS` avtomatik olaraq **Security/DevSecOps** komandasının rəyini tələb edir.
2. `ci/validate-exceptions.py` hər CI run-da işləyərək:
   - Müddəti bitmiş (`expires_at < today`) exception-ları rədd edir,
   - `90` gündən uzun müddətli exception-ları rədd edir,
   - Wildcard (`*`, `.*`) istisnalarını rədd edir.

---

## 3. Şirkət İnteqrasiyası Üçün Addımlar

1. `.github/CODEOWNERS` faylında `@<YOUR_ORG>/security-team` sahibliyini öz təşkilatınızın GitHub Security / AppSec komandası ilə dəqiqləşdirin.
2. GitHub Repository Settings-də `main` branch-ı üçün yuxarıdakı **Ruleset** parametrlərini aktivləşdirin.
3. `Security Gate (required)` status check-ini məcburi siyahıya əlavə edin.
