#!/usr/bin/env python3
"""
run-sca.py — Language-Agnostic Trivy SCA & SBOM Runner (Stage 3).

Reads `resolved-config.json` as the single source of truth for each service's
path and lockfile status, enforces `ci/policy.yaml` lockfile policy, runs
`trivy fs` for vulnerabilities and CycloneDX SBOM, validates outputs
fail-closed, filters only valid non-expired exceptions, and delegates gate
evaluation to `ci/severity_gate.py`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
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

CI_DIR = Path(__file__).resolve().parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Modul yüklənə bilmədi: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_exc_mod = _load_module("validate_exceptions", CI_DIR / "validate-exceptions.py")


def _to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if os.name == "nt" and len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return s.replace("\\", "/")


def _run_tool(cmd: list[str], cwd: Path, use_wsl: bool) -> subprocess.CompletedProcess[str]:
    if use_wsl:
        wsl_cmd = shlex.join(cmd)
        return subprocess.run(["bash", "-c", wsl_cmd], cwd=cwd, capture_output=True, text=True)
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def _find_trivy_cmd(explicit_bin: str | None = None) -> tuple[str, bool]:
    if explicit_bin:
        return explicit_bin, False
    env_bin = os.environ.get("TRIVY_BIN", "").strip()
    if env_bin:
        return env_bin, False
    found = shutil.which("trivy")
    if found:
        return found, False
    local_bin = Path.home() / ".local" / "bin" / "trivy"
    if local_bin.is_file():
        return str(local_bin), False
    if os.name == "nt" and shutil.which("bash"):
        try:
            wsl_home = subprocess.run(["bash", "-c", "echo $HOME"], capture_output=True, text=True, check=True).stdout.strip()
            wsl_bin = f"{wsl_home}/.local/bin/trivy"
            return wsl_bin, True
        except Exception:
            pass
    raise RuntimeError("trivy CLI tapılmadı. Quraşdırın: bash ci/install-scanners.sh trivy")


def check_lockfile_policy(
    svc_name: str,
    lockfile_info: dict[str, Any],
    policy_cfg: dict[str, Any],
    active_exceptions: list[dict[str, Any]],
) -> None:
    """Enforces lockfile presence per ci/policy.yaml policy_floor."""
    status = lockfile_info.get("status", "missing")
    if status == "present":
        return

    require_lockfile = bool((policy_cfg.get("policy_floor") or {}).get("require_lockfile", True))
    exempted = any(
        e["scanner"] in ("trivy", "trivy-sca") and e["rule_or_finding"] == "missing-lockfile"
        for e in active_exceptions
    )
    if require_lockfile and not exempted:
        raise ValueError(
            f"Lockfile siyasəti pozuntusu: '{svc_name}' xidmətində lockfile tapılmadı "
            "(policy_floor.require_lockfile=true). Reproducible SCA üçün lockfile əlavə edin."
        )
    print(f"[run-sca] WARNING: '{svc_name}' üçün lockfile əskikdir (exception ilə icazə verildi).", file=sys.stderr)


def validate_trivy_vuln_report(doc: Any) -> None:
    if not isinstance(doc, dict):
        raise ValueError("Trivy SCA hesabatı JSON obyekti deyil.")
    if "Results" not in doc and "SchemaVersion" not in doc:
        raise ValueError("Trivy SCA hesabatında 'Results' və ya 'SchemaVersion' tapılmadı.")
    if "Results" in doc and not isinstance(doc["Results"], list):
        raise ValueError("Trivy SCA hesabatında 'Results' siyahı formatında deyil.")


def validate_cyclonedx_sbom(doc: Any) -> None:
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("Trivy SBOM etibarlı CycloneDX JSON deyil.")


def filter_trivy_exceptions(
    doc: dict[str, Any],
    active_exceptions: list[dict[str, Any]],
) -> tuple[dict[str, Any], int]:
    """Filters out CVEs matched by valid, non-expired trivy/trivy-sca exceptions."""
    exempt_cves = {
        e["rule_or_finding"]
        for e in active_exceptions
        if e["scanner"] in ("trivy", "trivy-sca")
    }
    if not exempt_cves:
        return doc, 0

    exempted = 0
    new_results = []
    for res in doc.get("Results") or []:
        new_res = dict(res)
        vulns = res.get("Vulnerabilities") or []
        kept_vulns = []
        for v in vulns:
            vid = str(v.get("VulnerabilityID", ""))
            if vid in exempt_cves:
                exempted += 1
            else:
                kept_vulns.append(v)
        new_res["Vulnerabilities"] = kept_vulns
        new_results.append(new_res)

    filtered = dict(doc)
    filtered["Results"] = new_results
    return filtered, exempted


def run_sca(
    resolved_path: Path,
    policy_path: Path,
    config_path: Path,
    output_json: Path,
    output_sbom: Path,
    output_sarif: Path | None = None,
    no_gate: bool = False,
    trivy_bin: str | None = None,
    today: dt.date | None = None,
) -> int:
    if not resolved_path.is_file():
        print(f"ERROR: resolved-config.json tapılmadı: '{resolved_path}'", file=sys.stderr)
        return 2

    resolved = json.loads(resolved_path.read_text(encoding="utf-8"))
    repo_root = CI_DIR.parent

    policy_cfg = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    app_cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
    merged_policy = dict(policy_cfg)
    merged_policy["exceptions"] = list(policy_cfg.get("exceptions") or []) + list((app_cfg or {}).get("exceptions") or [])

    active_exceptions, exc_errors = _exc_mod.validate_policy_and_exceptions(merged_policy, today or dt.date.today())
    if exc_errors:
        for err in exc_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    tool_bin, use_wsl = _find_trivy_cmd(trivy_bin)
    merged_results: list[dict[str, Any]] = []
    merged_components: list[dict[str, Any]] = []
    merged_sarif_runs: list[dict[str, Any]] = []
    last_sbom_meta: dict[str, Any] = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1}

    with tempfile.TemporaryDirectory(prefix="sca-") as tmpdir:
        for svc in resolved.get("services") or []:
            svc_name = svc["name"]["value"]
            svc_rel_path = svc["path"]["value"]
            lock_info = (svc.get("lockfile") or {}).get("value") or {"status": "missing", "files": []}

            # Lockfile policy enforcement
            check_lockfile_policy(svc_name, lock_info, policy_cfg, active_exceptions)

            vuln_json = Path(tmpdir) / f"{svc_name}-vuln.json"
            sbom_json = Path(tmpdir) / f"{svc_name}-sbom.cdx.json"
            sarif_json = Path(tmpdir) / f"{svc_name}-sca.sarif"

            vuln_arg = _to_wsl_path(vuln_json) if use_wsl else str(vuln_json)
            sbom_arg = _to_wsl_path(sbom_json) if use_wsl else str(sbom_json)
            sarif_arg = _to_wsl_path(sarif_json) if use_wsl else str(sarif_json)

            print(f"[run-sca] Service '{svc_name}' -> Trivy FS scan: {svc_rel_path}")
            cmd_vuln = [
                tool_bin,
                "fs",
                "--scanners", "vuln",
                "--ignore-unfixed",
                "--format", "json",
                "--output", vuln_arg,
                "--exit-code", "0",
                svc_rel_path,
            ]
            proc_v = _run_tool(cmd_vuln, cwd=repo_root, use_wsl=use_wsl)
            if proc_v.returncode != 0 or not vuln_json.is_file() or vuln_json.stat().st_size == 0:
                print(f"ERROR: Trivy SCA '{svc_name}' üçün uğursuz oldu (exit {proc_v.returncode}).", file=sys.stderr)
                if proc_v.stderr:
                    print(proc_v.stderr[-500:], file=sys.stderr)
                return 1

            vdoc = json.loads(vuln_json.read_text(encoding="utf-8"))
            validate_trivy_vuln_report(vdoc)
            merged_results.extend(vdoc.get("Results") or [])

            cmd_sbom = [
                tool_bin,
                "fs",
                "--format", "cyclonedx",
                "--output", sbom_arg,
                svc_rel_path,
            ]
            proc_s = _run_tool(cmd_sbom, cwd=repo_root, use_wsl=use_wsl)
            if proc_s.returncode != 0 or not sbom_json.is_file() or sbom_json.stat().st_size == 0:
                print(f"ERROR: Trivy SBOM '{svc_name}' üçün uğursuz oldu (exit {proc_s.returncode}).", file=sys.stderr)
                if proc_s.stderr:
                    print(proc_s.stderr[-500:], file=sys.stderr)
                return 1

            sdoc = json.loads(sbom_json.read_text(encoding="utf-8"))
            validate_cyclonedx_sbom(sdoc)
            last_sbom_meta = {k: v for k, v in sdoc.items() if k != "components"}
            merged_components.extend(sdoc.get("components") or [])

            if output_sarif is not None:
                cmd_sarif = [
                    tool_bin,
                    "fs",
                    "--scanners", "vuln",
                    "--ignore-unfixed",
                    "--format", "sarif",
                    "--output", sarif_arg,
                    "--exit-code", "0",
                    svc_rel_path,
                ]
                proc_sar = _run_tool(cmd_sarif, cwd=repo_root, use_wsl=use_wsl)
                if proc_sar.returncode != 0 or not sarif_json.is_file():
                    print(f"ERROR: Trivy SARIF '{svc_name}' üçün uğursuz oldu (exit {proc_sar.returncode}).", file=sys.stderr)
                    return 1
                sar_doc = json.loads(sarif_json.read_text(encoding="utf-8"))
                merged_sarif_runs.extend(sar_doc.get("runs") or [])

    output_json.parent.mkdir(parents=True, exist_ok=True)
    raw_report = {"SchemaVersion": 2, "Results": merged_results}
    output_json.write_text(json.dumps(raw_report, indent=2) + "\n", encoding="utf-8")

    output_sbom.parent.mkdir(parents=True, exist_ok=True)
    sbom_out = dict(last_sbom_meta)
    sbom_out["components"] = merged_components
    output_sbom.write_text(json.dumps(sbom_out, indent=2) + "\n", encoding="utf-8")

    if output_sarif is not None:
        output_sarif.parent.mkdir(parents=True, exist_ok=True)
        output_sarif.write_text(json.dumps({"version": "2.1.0", "runs": merged_sarif_runs}, indent=2) + "\n", encoding="utf-8")

    print(f"[run-sca] SCA + SBOM tamamlandı: {len(merged_components)} komponent -> {output_json}, {output_sbom}")

    if no_gate:
        return 0

    filtered_report, exempted_count = filter_trivy_exceptions(raw_report, active_exceptions)
    if exempted_count:
        print(f"[run-sca] Etibarlı exception ilə {exempted_count} CVE istisna edildi.")

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(filtered_report, tf)
        gate_target = Path(tf.name)

    try:
        gate_proc = subprocess.run(
            [
                sys.executable,
                str(CI_DIR / "severity_gate.py"),
                "--report", str(gate_target),
                "--format", "trivy",
                "--scanner", "trivy-sca",
                "--policy", str(policy_path),
            ],
            check=False,
        )
        return gate_proc.returncode
    finally:
        gate_target.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Language-agnostic Trivy SCA & SBOM runner (Stage 3).")
    ap.add_argument("--resolved-config", type=Path, default=Path("resolved-config.json"))
    ap.add_argument("--policy", type=Path, default=Path("ci/policy.yaml"))
    ap.add_argument("--config", type=Path, default=Path("pipeline.config.yaml"))
    ap.add_argument("--output", type=Path, default=Path("reports/trivy-sca.json"))
    ap.add_argument("--sbom-output", type=Path, default=Path("reports/sbom.cdx.json"))
    ap.add_argument("--sarif-output", type=Path, default=Path("reports/trivy-sca.sarif"))
    ap.add_argument("--no-gate", action="store_true", help="Yalnız scan + SBOM et (upload-before-gate üçün)")
    ap.add_argument("--trivy-bin", default=None)
    ap.add_argument("--today", default=None)
    args = ap.parse_args()

    try:
        today = _exc_mod._parse_iso_date(args.today) if args.today else None
        return run_sca(
            resolved_path=args.resolved_config,
            policy_path=args.policy,
            config_path=args.config,
            output_json=args.output,
            output_sbom=args.sbom_output,
            output_sarif=args.sarif_output,
            no_gate=args.no_gate,
            trivy_bin=args.trivy_bin,
            today=today,
        )
    except Exception as exc:
        print(f"SCA FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
