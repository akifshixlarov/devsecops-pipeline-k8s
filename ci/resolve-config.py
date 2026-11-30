#!/usr/bin/env python3
"""
resolve-config.py — Central Configuration Engine & Deterministic Resolver (Stage 2).

Validates `pipeline.config.yaml` against `pipeline.config.schema.json`, enforces
`ci/policy.yaml` policy floor & time-bounded exceptions, performs optional
`--base-config` anti-bypass comparison, and deterministically resolves per-service
runtime metadata (languages, lockfile, port, non-root UID/GID, K8s probes).

Precedence:
  1. Explicit `pipeline.config.yaml`
  2. Deterministic detection (reusing Stage 1A/1B helpers)
  3. FAIL (never silently invent defaults for required/ambiguous data)

Every resolved field in `resolved-config.json` has provenance:
  {"value": <val>, "source": "config" | "detected" | "default", "evidence": "<path/rule>"}
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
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

try:
    import jsonschema
except ImportError:
    print("ERROR: jsonschema tələb olunur (pip install -r ci/requirements.txt)", file=sys.stderr)
    sys.exit(2)


CI_DIR = Path(__file__).resolve().parent


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Modul yüklənə bilmədi: {file_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_port_mod = _load_module("detect_dast_port", CI_DIR / "detect_dast_port.py")
_user_mod = _load_module("inspect_image_user", CI_DIR / "inspect-image-user.py")
_exc_mod = _load_module("validate_exceptions", CI_DIR / "validate-exceptions.py")


def _prov(value: Any, source: str, evidence: str) -> dict[str, Any]:
    if source not in ("config", "detected", "default"):
        raise ValueError(f"Invalid provenance source: {source}")
    return {"value": value, "source": source, "evidence": evidence}


# ─────────────────────────────────────────────────────────────────────────────
# Schema & Anti-Bypass Validation
# ─────────────────────────────────────────────────────────────────────────────

def validate_schema(cfg: Any, schema: dict[str, Any]) -> list[str]:
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(cfg), key=lambda e: list(e.path))
    formatted: list[str] = []
    for err in errors:
        path = ".".join(str(p) for p in err.path) or "<root>"
        formatted.append(f"Schema xətası [{path}]: {err.message}")
    return formatted


def check_anti_bypass(base_cfg: dict[str, Any], pr_cfg: dict[str, Any]) -> list[str]:
    """Ensures a PR config does not weaken security settings relative to protected base."""
    errors: list[str] = []

    if base_cfg.get("provider") != pr_cfg.get("provider"):
        errors.append(
            f"Anti-bypass: `provider` dəyişdirilə bilməz ('{base_cfg.get('provider')}' -> '{pr_cfg.get('provider')}')."
        )

    base_sec = base_cfg.get("security") or {}
    pr_sec = pr_cfg.get("security") or {}

    base_sevs = set(base_sec.get("fail_on_severities") or ["critical", "high"])
    pr_sevs = set(pr_sec.get("fail_on_severities") or ["critical", "high"])
    removed_sevs = sorted(base_sevs - pr_sevs)
    if removed_sevs:
        errors.append(
            f"Anti-bypass: `security.fail_on_severities` zəiflədilə bilməz (silinən: {', '.join(removed_sevs)})."
        )

    if base_sec.get("dast_mode") == "active" and pr_sec.get("dast_mode", "baseline") != "active":
        errors.append("Anti-bypass: `security.dast_mode` 'active'-dən 'baseline'-a endirilə bilməz.")

    for key in ("policy_file", "trust_policy_file"):
        if base_sec.get(key) and pr_sec.get(key) != base_sec.get(key):
            errors.append(
                f"Anti-bypass: `security.{key}` bazadan fərqlənə bilməz ('{base_sec.get(key)}' -> '{pr_sec.get(key)}')."
            )

    base_excs = {str(e.get("id")): e for e in (base_cfg.get("exceptions") or []) if isinstance(e, dict)}
    for exc in pr_cfg.get("exceptions") or []:
        if not isinstance(exc, dict):
            continue
        eid = str(exc.get("id", ""))
        if eid not in base_excs:
            errors.append(f"Anti-bypass: PR-da təsdiqlənməmiş yeni exception əlavə edilib ('{eid}').")
        else:
            if str(exc.get("expires_at", "")) > str(base_excs[eid].get("expires_at", "")):
                errors.append(
                    f"Anti-bypass: '{eid}' exception müddəti PR-da uzadıla bilməz."
                )

    return errors


# ─────────────────────────────────────────────────────────────────────────────
# Language & Lockfile Detection
# ─────────────────────────────────────────────────────────────────────────────

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".pytest_cache",
}

LANGUAGE_EXTENSIONS = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".py": "python",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
}

ECOSYSTEM_MANIFESTS = [
    ("javascript", "package.json", ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"]),
    ("python", "pyproject.toml", ["poetry.lock", "uv.lock"]),
    ("python", "Pipfile", ["Pipfile.lock"]),
    ("python", "requirements.txt", ["requirements.txt"]),
    ("go", "go.mod", ["go.sum"]),
    ("java", "pom.xml", ["pom.xml"]),
    ("java", "build.gradle", ["gradle.lockfile"]),
    ("java", "build.gradle.kts", ["gradle.lockfile"]),
    ("ruby", "Gemfile", ["Gemfile.lock"]),
    ("php", "composer.json", ["composer.lock"]),
    ("rust", "Cargo.toml", ["Cargo.lock"]),
]


def detect_languages_and_lockfile(service_dir: Path, repo_root: Path) -> tuple[list[str], dict[str, Any], list[str]]:
    if not service_dir.is_dir():
        raise ValueError(f"Service qovluğu tapılmadı: '{service_dir}'")

    detected_langs: list[str] = []
    evidence: list[str] = []
    lock_status = "missing"
    lock_files: list[str] = []

    def _rel(p: Path) -> str:
        try:
            return p.relative_to(repo_root).as_posix()
        except ValueError:
            return p.as_posix()

    # 1. Manifest və lockfile yoxlaması
    for lang, manifest, lock_candidates in ECOSYSTEM_MANIFESTS:
        m_path = service_dir / manifest
        if m_path.is_file():
            if lang not in detected_langs:
                detected_langs.append(lang)
            evidence.append(f"manifest:{_rel(m_path)}")
            for lf in lock_candidates:
                lf_path = service_dir / lf
                if lf_path.is_file():
                    lock_status = "present"
                    rel_lf = _rel(lf_path)
                    if rel_lf not in lock_files:
                        lock_files.append(rel_lf)

    # .NET *.csproj yoxlaması
    for csproj in sorted(service_dir.glob("*.csproj")):
        if "csharp" not in detected_langs:
            detected_langs.append("csharp")
        evidence.append(f"manifest:{_rel(csproj)}")
        pkg_lock = service_dir / "packages.lock.json"
        if pkg_lock.is_file():
            lock_status = "present"
            rel_lf = _rel(pkg_lock)
            if rel_lf not in lock_files:
                lock_files.append(rel_lf)

    # 2. Source fayl uzantıları
    for root, dirs, files in os.walk(service_dir):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        for fname in sorted(files):
            ext = Path(fname).suffix.lower()
            lang = LANGUAGE_EXTENSIONS.get(ext)
            if lang and lang not in detected_langs:
                detected_langs.append(lang)
                evidence.append(f"source:{_rel(Path(root) / fname)}")

    if not detected_langs:
        raise ValueError(
            f"'{_rel(service_dir)}' daxilində heç bir tanınan proqramlaşdırma dili və ya manifest tapılmadı."
        )

    lock_info = {
        "status": lock_status,
        "files": lock_files,
    }
    return detected_langs, lock_info, evidence


# ─────────────────────────────────────────────────────────────────────────────
# Main Resolution Engine
# ─────────────────────────────────────────────────────────────────────────────

def resolve_configuration(
    config_path: Path,
    schema_path: Path,
    base_config_path: Path | None = None,
    today: dt.date | None = None,
) -> dict[str, Any]:
    repo_root = config_path.resolve().parent

    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    schema_errors = validate_schema(cfg, schema)
    if schema_errors:
        raise ValueError("\n".join(schema_errors))

    provider_name = str(cfg["provider"])
    provider_dir = CI_DIR / "providers" / provider_name
    if not provider_dir.is_dir():
        raise ValueError(f"Dəstəklənməyən cloud provider '{provider_name}': '{provider_dir}' tapılmadı.")

    # Policy floor & exceptions validation (reusing Stage 1B validate-exceptions.py)
    sec_cfg = cfg.get("security") or {}
    policy_rel = sec_cfg.get("policy_file") or "ci/policy.yaml"
    policy_path = (repo_root / policy_rel).resolve()
    if not policy_path.is_file():
        raise ValueError(f"Policy faylı tapılmadı: '{policy_rel}'")

    policy_cfg = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    merged_policy = dict(policy_cfg)
    merged_policy["exceptions"] = list(policy_cfg.get("exceptions") or []) + list(cfg.get("exceptions") or [])

    check_date = today or dt.date.today()
    active_exceptions, exc_errors = _exc_mod.validate_policy_and_exceptions(merged_policy, check_date)
    if exc_errors:
        raise ValueError("\n".join(exc_errors))

    # Enforce policy_floor.fail_on_severities in config
    floor_sevs = set((policy_cfg.get("policy_floor") or {}).get("fail_on_severities") or ["critical", "high"])
    cfg_sevs = sec_cfg.get("fail_on_severities")
    if cfg_sevs is not None:
        missing_floor = sorted(floor_sevs - set(cfg_sevs))
        if missing_floor:
            raise ValueError(
                f"Policy floor pozuntusu: `security.fail_on_severities` minimum {sorted(floor_sevs)} ehtiva etməlidir "
                f"(əskik: {', '.join(missing_floor)})."
            )

    # Optional --base-config anti-bypass check
    if base_config_path is not None:
        base_cfg = yaml.safe_load(base_config_path.read_text(encoding="utf-8"))
        base_schema_errs = validate_schema(base_cfg, schema)
        if base_schema_errs:
            raise ValueError("Base config schema xətası:\n" + "\n".join(base_schema_errs))
        bypass_errs = check_anti_bypass(base_cfg, cfg)
        if bypass_errs:
            raise ValueError("\n".join(bypass_errs))

    cfg_name = config_path.name
    cloud_cfg = cfg["cloud"]
    dd_cfg = cfg["defectdojo"]

    resolved_services: list[dict[str, Any]] = []
    seen_service_names: set[str] = set()

    for idx, svc in enumerate(cfg["services"]):
        svc_name = svc["name"]
        if svc_name in seen_service_names:
            raise ValueError(f"Təkrarlanan service adı: '{svc_name}'.")
        seen_service_names.add(svc_name)

        svc_dir = (repo_root / svc["path"]).resolve()
        dockerfile_path = (repo_root / svc["dockerfile"]).resolve()

        if not svc_dir.is_dir():
            raise ValueError(f"Service '{svc_name}' qovluğu mövcud deyil: '{svc['path']}'")
        if not dockerfile_path.is_file():
            raise ValueError(f"Service '{svc_name}' Dockerfile-ı mövcud deyil: '{svc['dockerfile']}'")

        # 1. Language & lockfile detection
        langs, lock_info, lang_evidence = detect_languages_and_lockfile(svc_dir, repo_root)
        if svc.get("language"):
            lang_alias = {
                "node": "javascript",
                "nodejs": "javascript",
                "js": "javascript",
                "ts": "typescript",
                "py": "python",
                "golang": "go",
                "dotnet": "csharp",
            }
            custom_lang = str(svc["language"]).lower()
            canon = lang_alias.get(custom_lang, custom_lang)
            if canon not in langs:
                langs.insert(0, canon)
            lang_evidence.insert(0, f"config:services[{svc_name}].language={svc['language']}")

        # 2. Port resolution (config > Dockerfile EXPOSE > FAIL)
        if svc.get("port") is not None:
            port_val = _port_mod._validate_port(str(svc["port"]), f"{cfg_name}:services[{idx}].port")
            port_prov = _prov(port_val, "config", f"{cfg_name}:services[{svc_name}].port")
        else:
            port_val = _port_mod.detect_port_from_dockerfile(dockerfile_path)
            port_prov = _prov(port_val, "detected", f"{svc['dockerfile']} (final stage EXPOSE {port_val})")

        # 3. Container UID/GID resolution (reusing Stage 1B inspect-image-user.py)
        df_uid, df_gid = _user_mod.inspect_dockerfile_user(dockerfile_path)
        hardening = svc.get("hardening") or {}
        if hardening.get("run_as_user") is not None:
            cfg_uid = int(hardening["run_as_user"])
            uid, gid = _user_mod.parse_numeric_user(str(cfg_uid), f"{cfg_name}:services[{svc_name}].hardening.run_as_user")
            user_prov = _prov(
                {"uid": uid, "gid": gid},
                "config",
                f"{cfg_name}:services[{svc_name}].hardening.run_as_user (Dockerfile USER {df_uid}:{df_gid})",
            )
        else:
            user_prov = _prov(
                {"uid": df_uid, "gid": df_gid},
                "detected",
                f"{svc['dockerfile']} (final stage USER {df_uid}:{df_gid})",
            )

        # 4. Probe resolution (explicit health_path -> httpGet; omitted -> tcpSocket)
        if svc.get("health_path"):
            probe_prov = _prov(
                {"type": "httpGet", "path": svc["health_path"], "port": port_prov["value"]},
                "config",
                f"{cfg_name}:services[{svc_name}].health_path",
            )
        else:
            probe_prov = _prov(
                {"type": "tcpSocket", "port": port_prov["value"]},
                "default",
                f"health_path omitted; tcpSocket fallback on resolved port {port_prov['value']}",
            )

        # 5. Image repo & extra writable paths
        if svc.get("image_repo"):
            repo_prov = _prov(svc["image_repo"], "config", f"{cfg_name}:services[{svc_name}].image_repo")
        else:
            repo_prov = _prov(svc_name, "default", f"derived from service.name '{svc_name}'")

        if "extra_writable_paths" in hardening:
            writable_prov = _prov(
                hardening["extra_writable_paths"],
                "config",
                f"{cfg_name}:services[{svc_name}].hardening.extra_writable_paths",
            )
        else:
            writable_prov = _prov(["/tmp"], "default", "default temporary writable mount for readOnlyRootFilesystem")

        resolved_services.append({
            "name": _prov(svc_name, "config", f"{cfg_name}:services[{svc_name}].name"),
            "path": _prov(svc["path"], "config", f"{cfg_name}:services[{svc_name}].path"),
            "dockerfile": _prov(svc["dockerfile"], "config", f"{cfg_name}:services[{svc_name}].dockerfile"),
            "image_repo": repo_prov,
            "languages": _prov(langs, "detected", ", ".join(lang_evidence[:5])),
            "lockfile": _prov(lock_info, "detected", f"{svc['path']} manifest/lockfile scan"),
            "port": port_prov,
            "user": user_prov,
            "probe": probe_prov,
            "extra_writable_paths": writable_prov,
        })

    trust_rel = sec_cfg.get("trust_policy_file") or "security/cosign/trust-policy.env"
    dast_mode = sec_cfg.get("dast_mode") or "baseline"
    fail_sevs = sec_cfg.get("fail_on_severities") or ["critical", "high"]

    resolved = {
        "schema_version": _prov(cfg["version"], "config", f"{cfg_name}:version"),
        "provider": _prov(cfg["provider"], "config", f"{cfg_name}:provider"),
        "cloud": {
            "acr_name": _prov(cloud_cfg["acr_name"], "config", f"{cfg_name}:cloud.acr_name"),
            "aks_cluster_name": _prov(cloud_cfg["aks_cluster_name"], "config", f"{cfg_name}:cloud.aks_cluster_name"),
            "aks_resource_group": _prov(cloud_cfg["aks_resource_group"], "config", f"{cfg_name}:cloud.aks_resource_group"),
            "namespace": _prov(cloud_cfg["namespace"], "config", f"{cfg_name}:cloud.namespace"),
        },
        "defectdojo": {
            "url": _prov(dd_cfg["url"], "config", f"{cfg_name}:defectdojo.url"),
            "product_name": _prov(dd_cfg["product_name"], "config", f"{cfg_name}:defectdojo.product_name"),
            "engagement_name": _prov(
                dd_cfg.get("engagement_name") or "CI/CD Security Gates",
                "config" if dd_cfg.get("engagement_name") else "default",
                f"{cfg_name}:defectdojo.engagement_name" if dd_cfg.get("engagement_name") else "default engagement",
            ),
        },
        "security": {
            "policy_file": _prov(
                policy_rel,
                "config" if sec_cfg.get("policy_file") else "default",
                f"{cfg_name}:security.policy_file" if sec_cfg.get("policy_file") else "default policy path",
            ),
            "trust_policy_file": _prov(
                trust_rel,
                "config" if sec_cfg.get("trust_policy_file") else "default",
                f"{cfg_name}:security.trust_policy_file" if sec_cfg.get("trust_policy_file") else "default trust policy path",
            ),
            "dast_mode": _prov(
                dast_mode,
                "config" if sec_cfg.get("dast_mode") else "default",
                f"{cfg_name}:security.dast_mode" if sec_cfg.get("dast_mode") else "default DAST mode",
            ),
            "fail_on_severities": _prov(
                fail_sevs,
                "config" if sec_cfg.get("fail_on_severities") else "default",
                f"{cfg_name}:security.fail_on_severities" if sec_cfg.get("fail_on_severities") else "ci/policy.yaml floor",
            ),
            "active_exceptions_count": _prov(
                len(active_exceptions),
                "detected",
                "ci/validate-exceptions.py",
            ),
        },
        "services": resolved_services,
    }
    return resolved


def format_markdown_summary(resolved: dict[str, Any]) -> str:
    lines = [
        "## Resolved Pipeline Configuration",
        "",
        "| Field | Value | Source | Evidence |",
        "|---|---|---|---|",
        f"| `provider` | `{resolved['provider']['value']}` | `{resolved['provider']['source']}` | `{resolved['provider']['evidence']}` |",
        f"| `cloud.acr_name` | `{resolved['cloud']['acr_name']['value']}` | `{resolved['cloud']['acr_name']['source']}` | `{resolved['cloud']['acr_name']['evidence']}` |",
        f"| `cloud.namespace` | `{resolved['cloud']['namespace']['value']}` | `{resolved['cloud']['namespace']['source']}` | `{resolved['cloud']['namespace']['evidence']}` |",
        f"| `defectdojo.product_name` | `{resolved['defectdojo']['product_name']['value']}` | `{resolved['defectdojo']['product_name']['source']}` | `{resolved['defectdojo']['product_name']['evidence']}` |",
        f"| `security.dast_mode` | `{resolved['security']['dast_mode']['value']}` | `{resolved['security']['dast_mode']['source']}` | `{resolved['security']['dast_mode']['evidence']}` |",
    ]
    for svc in resolved["services"]:
        sname = svc["name"]["value"]
        lines.extend([
            f"| `service[{sname}].languages` | `{', '.join(svc['languages']['value'])}` | `{svc['languages']['source']}` | `{svc['languages']['evidence']}` |",
            f"| `service[{sname}].lockfile` | `{svc['lockfile']['value']['status']}` (`{', '.join(svc['lockfile']['value']['files']) or 'none'}`) | `{svc['lockfile']['source']}` | `{svc['lockfile']['evidence']}` |",
            f"| `service[{sname}].port` | `{svc['port']['value']}` | `{svc['port']['source']}` | `{svc['port']['evidence']}` |",
            f"| `service[{sname}].user` | `{svc['user']['value']['uid']}:{svc['user']['value']['gid']}` | `{svc['user']['source']}` | `{svc['user']['evidence']}` |",
            f"| `service[{sname}].probe` | `{svc['probe']['value']['type']}` (`{svc['probe']['value'].get('path', svc['probe']['value']['port'])}`) | `{svc['probe']['source']}` | `{svc['probe']['evidence']}` |",
        ])
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Deterministic Central Configuration Resolver (Stage 2).")
    ap.add_argument("--config", type=Path, default=Path("pipeline.config.yaml"))
    ap.add_argument("--schema", type=Path, default=Path("pipeline.config.schema.json"))
    ap.add_argument("--output", type=Path, default=Path("resolved-config.json"))
    ap.add_argument("--summary-file", type=Path, default=None)
    ap.add_argument("--base-config", type=Path, default=None, help="Protected base branch config for anti-bypass check")
    ap.add_argument("--today", default=None, help="Override date (YYYY-MM-DD) for exception expiry checks")
    args = ap.parse_args()

    if not args.config.is_file():
        print(f"ERROR: Config faylı tapılmadı: '{args.config}'", file=sys.stderr)
        return 2
    if not args.schema.is_file():
        print(f"ERROR: Schema faylı tapılmadı: '{args.schema}'", file=sys.stderr)
        return 2
    if args.base_config is not None and not args.base_config.is_file():
        print(f"ERROR: Base config faylı tapılmadı: '{args.base_config}'", file=sys.stderr)
        return 2

    try:
        today = _exc_mod._parse_iso_date(args.today) if args.today else None
        resolved = resolve_configuration(args.config, args.schema, args.base_config, today)
    except Exception as exc:
        print(f"RESOLUTION FAILED: {exc}", file=sys.stderr)
        return 1

    # Write output only after 100% of validations succeed
    args.output.write_text(json.dumps(resolved, indent=2) + "\n", encoding="utf-8")

    summary_md = format_markdown_summary(resolved)
    print(summary_md)

    summary_target = args.summary_file or (
        Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
    )
    if summary_target is not None:
        with summary_target.open("a", encoding="utf-8") as fh:
            fh.write(summary_md + "\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
