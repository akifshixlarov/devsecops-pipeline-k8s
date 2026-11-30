#!/usr/bin/env python3
"""
validate-exceptions.py — Security Policy Floor & Time-Bounded Exception Validator.

ci/policy.yaml faylındakı `policy_floor` və `exceptions` bölmələrini fail-closed
prinsipi ilə yoxlayır.

Qaydalar:
  - Hər exception-da `id`, `scanner`, `rule_or_finding`, `justification`,
    `approver` və `expires_at` (YYYY-MM-DD) mütləqdir və boş ola bilməz.
  - `rule_or_finding` wildcard (`*`, `?`, `.*`) ola bilməz.
  - `expires_at` keçmişdə (expired) ola bilməz və cari tarixdən maksimum 90 gün
    sonraya təyin edilə bilər.
  - `id` unikal olmalıdır.

Exit codes:
  0 → Bütün exception-lar və policy floor etibarlıdır
  1 → Validasiya pozuntusu (expired, >90 gün, wildcard, əskik sahə və s.)
  2 → Fayl oxunmadı və ya YAML xətası
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML tələb olunur (pip install -r ci/requirements.txt)", file=sys.stderr)
    sys.exit(2)

ALLOWED_SCANNERS = {
    "semgrep",
    "trivy",
    "trivy-sca",
    "trivy-config",
    "trivy-image",
    "trivy-image-secret",
    "gitleaks",
    "hadolint",
    "zap",
    "kyverno",
    "zizmor",
}

REQUIRED_FIELDS = (
    "id",
    "scanner",
    "rule_or_finding",
    "justification",
    "approver",
    "expires_at",
)

MAX_DAYS_HARD_CAP = 90
GH_STEP_SUMMARY = os.environ.get("GITHUB_STEP_SUMMARY")


def _emit_summary(markdown: str) -> None:
    print(markdown)
    if GH_STEP_SUMMARY:
        try:
            with open(GH_STEP_SUMMARY, "a", encoding="utf-8") as fh:
                fh.write(markdown + "\n")
        except OSError:
            pass


def _parse_iso_date(value: Any) -> dt.date:
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value
    s = str(value).strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        raise ValueError(f"'{value}' YYYY-MM-DD formatında deyil")
    return dt.date.fromisoformat(s)


def validate_policy_and_exceptions(cfg: dict[str, Any], today: dt.date) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []

    # 1. Policy Floor yoxlaması
    floor = cfg.get("policy_floor")
    if not isinstance(floor, dict):
        errors.append("`policy_floor` bölməsi tapılmadı və ya obyekt deyil.")
        max_days = MAX_DAYS_HARD_CAP
    else:
        for sev in floor.get("fail_on_severities") or ["critical", "high"]:
            default_action = ((cfg.get("default") or {}).get(sev) or {}).get("action")
            if default_action != "block":
                errors.append(
                    f"Policy floor pozuntusu: `default.{sev}.action` 'block' olmalıdır (hazırda: '{default_action}')."
                )
        raw_cap = floor.get("max_exception_days", MAX_DAYS_HARD_CAP)
        try:
            max_days = int(raw_cap)
            if max_days <= 0 or max_days > MAX_DAYS_HARD_CAP:
                errors.append(
                    f"`policy_floor.max_exception_days` 1–{MAX_DAYS_HARD_CAP} arasında olmalıdır (verilən: {max_days})."
                )
                max_days = MAX_DAYS_HARD_CAP
        except (TypeError, ValueError):
            errors.append(f"`policy_floor.max_exception_days` tam ədəd deyil: '{raw_cap}'.")
            max_days = MAX_DAYS_HARD_CAP

    # 2. Exceptions yoxlaması
    exceptions = cfg.get("exceptions")
    if exceptions is None:
        exceptions = []
    if not isinstance(exceptions, list):
        errors.append("`exceptions` siyahı (list) formatında olmalıdır.")
        return [], errors

    seen_ids: set[str] = set()
    active_rows: list[dict[str, Any]] = []

    for idx, entry in enumerate(exceptions, start=1):
        prefix = f"Exception #{idx}"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: obyekt (mapping) deyil.")
            continue

        missing = [f for f in REQUIRED_FIELDS if entry.get(f) is None or str(entry.get(f)).strip() == ""]
        if missing:
            errors.append(f"{prefix} ({entry.get('id', '?')}): əskik və ya boş sahələr: {', '.join(missing)}.")
            continue

        exc_id = str(entry["id"]).strip()
        if exc_id in seen_ids:
            errors.append(f"{prefix}: təkrarlanan exception ID '{exc_id}'.")
        seen_ids.add(exc_id)

        scanner = str(entry["scanner"]).strip().lower()
        if scanner not in ALLOWED_SCANNERS:
            errors.append(f"{exc_id}: naməlum scanner '{scanner}'. İcazə verilən: {', '.join(sorted(ALLOWED_SCANNERS))}.")

        rule = str(entry["rule_or_finding"]).strip()
        if "*" in rule or "?" in rule or rule in (".*", "all", "ANY", "any"):
            errors.append(f"{exc_id}: `rule_or_finding` wildcard bypass ehtiva edə bilməz ('{rule}').")

        try:
            exp_date = _parse_iso_date(entry["expires_at"])
        except ValueError as exc:
            errors.append(f"{exc_id}: etibarsız `expires_at` ({exc}).")
            continue

        days_left = (exp_date - today).days
        if days_left < 0:
            errors.append(f"{exc_id}: müddəti bitib (expired {abs(days_left)} gün əvvəl: {exp_date.isoformat()}).")
        elif days_left > max_days:
            errors.append(
                f"{exc_id}: bitmə müddəti ({days_left} gün) maksimum {max_days} gün limitini aşır ({exp_date.isoformat()})."
            )

        active_rows.append({
            "id": exc_id,
            "scanner": scanner,
            "rule_or_finding": rule,
            "approver": str(entry["approver"]).strip(),
            "expires_at": exp_date.isoformat(),
            "days_left": days_left,
            "justification": str(entry["justification"]).strip(),
        })

    return active_rows, errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate security policy floor and time-bounded exceptions.")
    ap.add_argument("--policy", type=Path, default=Path("ci/policy.yaml"))
    ap.add_argument("--today", default=None, help="Testlər üçün ISO tarix (YYYY-MM-DD)")
    args = ap.parse_args()

    if not args.policy.is_file():
        print(f"ERROR: Policy faylı tapılmadı: '{args.policy}'", file=sys.stderr)
        return 2

    try:
        cfg = yaml.safe_load(args.policy.read_text(encoding="utf-8")) or {}
        if not isinstance(cfg, dict):
            raise ValueError("Policy YAML root obyekti dict olmalıdır.")
    except Exception as exc:
        print(f"ERROR: Policy YAML oxuna bilmədi: {exc}", file=sys.stderr)
        return 2

    try:
        today = _parse_iso_date(args.today) if args.today else dt.date.today()
    except ValueError as exc:
        print(f"ERROR: Etibarsız --today tarixi: {exc}", file=sys.stderr)
        return 2

    rows, errors = validate_policy_and_exceptions(cfg, today)

    lines = [
        "",
        "## Security Policy Floor & Exceptions",
        "",
        f"- **Policy:** `{args.policy}`",
        f"- **Aktiv exception sayı:** {len(rows)}",
        "",
    ]

    if rows:
        lines.extend([
            "| ID | Scanner | Rule / Finding | Approver | Expires | Days Left |",
            "|---|---|---|---|---|---:|",
        ])
        for r in rows:
            lines.append(
                f"| `{r['id']}` | `{r['scanner']}` | `{r['rule_or_finding']}` | "
                f"{r['approver']} | {r['expires_at']} | {r['days_left']} |"
            )
        lines.append("")

    if errors:
        lines.append("### ❌ Validasiya UĞURSUZ")
        for err in errors:
            lines.append(f"- {err}")
        _emit_summary("\n".join(lines))
        return 1

    lines.append("### ✅ Policy Floor və Exception-lar PASS")
    _emit_summary("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
