#!/usr/bin/env python3
"""
run-sast.py — Language-Agnostic Semgrep SAST Runner (Stage 3).

Reads `resolved-config.json` as the single source of truth, maps each service's
detected languages to explicit rules in `security/semgrep/language-packs.yaml`
(NEVER `--config auto`, ALWAYS `--metrics=off`), enforces fail-closed integrity
checks, applies only valid non-expired exceptions, and delegates gate evaluation
to `ci/severity_gate.py`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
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


def build_semgrep_configs(
    languages: list[str],
    packs_cfg: dict[str, Any],
    repo_root: Path,
    offline: bool = False,
) -> list[str]:
    """Assembles explicit Semgrep --config entries for detected languages."""
    if not languages:
        raise ValueError("Service üçün heç bir proqramlaşdırma dili aşkarlanmayıb (languages=[]).")

    lang_map = packs_cfg.get("languages") or {}
    base_packs = packs_cfg.get("base_packs") or []
    configs: list[str] = []

    def _add(item: str) -> None:
        if item not in configs:
            configs.append(item)

    if not offline:
        for bp in base_packs:
            _add(str(bp))

    for lang in languages:
        entry = lang_map.get(lang)
        if not entry:
            continue
        if not offline:
            for rp in entry.get("registry_packs") or []:
                _add(str(rp))
        custom_dir = entry.get("custom_rules_dir")
        if custom_dir:
            cpath = repo_root / str(custom_dir)
            if cpath.is_dir() and any(cpath.glob("*.y*ml")):
                _add(str(custom_dir))

    if not configs:
        raise ValueError(
            f"Aşkarlanan dillər ({', '.join(languages)}) üçün heç bir Semgrep qayda paketi və ya lokal qayda tapılmadı."
        )
    return configs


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


def _find_semgrep_cmd(explicit_bin: str | None = None) -> tuple[str, bool]:
    if explicit_bin:
        return explicit_bin, False
    env_bin = os.environ.get("SEMGREP_BIN", "").strip()
    if env_bin:
        return env_bin, False
    found = shutil.which("semgrep")
    if found:
        return found, False
    venv_bin = Path.home() / ".local" / "share" / "capstone-scanners-venv" / "bin" / "semgrep"
    if venv_bin.is_file():
        return str(venv_bin), False
    if os.name == "nt" and shutil.which("bash"):
        try:
            wsl_home = subprocess.run(["bash", "-c", "echo $HOME"], capture_output=True, text=True, check=True).stdout.strip()
            wsl_venv = f"{wsl_home}/.local/share/capstone-scanners-venv/bin/semgrep"
            return wsl_venv, True
        except Exception:
            pass
    raise RuntimeError("semgrep CLI tapılmadı. Quraşdırın: bash ci/install-scanners.sh semgrep")


def _count_source_files(service_dir: Path) -> int:
    ignored = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target"}
    exts = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".java", ".kt", ".cs", ".rb", ".php", ".rs"}
    count = 0
    for root, dirs, files in os.walk(service_dir):
        dirs[:] = [d for d in dirs if d not in ignored]
        for fname in files:
            if Path(fname).suffix.lower() in exts:
                count += 1
    return count


def _parse_rules_loaded(stderr_text: str, doc: dict[str, Any]) -> int | None:
    m = re.search(r"Ran\s+(\d+)\s+rules?\s+on\s+(\d+)\s+files?", stderr_text)
    if m:
        return int(m.group(1))
    time_rules = (doc.get("time") or {}).get("rules")
    if isinstance(time_rules, list):
        return len(time_rules)
    return None


def validate_semgrep_output(
    doc: Any,
    returncode: int,
    stderr_text: str,
    service_dir: Path,
) -> None:
    """Enforces fail-closed integrity checks on Semgrep execution."""
    if returncode != 0:
        raise ValueError(f"Semgrep qəza ilə dayandı (exit {returncode}): {stderr_text.strip()[:300]}")
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise ValueError("Semgrep JSON hesabatında 'results' siyahısı yoxdur.")
    errors = doc.get("errors") or []
    if errors:
        raise ValueError(f"Semgrep {len(errors)} daxili xəta qaytardı: {errors[0]}")

    rules_loaded = _parse_rules_loaded(stderr_text, doc)
    if rules_loaded is not None and rules_loaded == 0:
        raise ValueError("Semgrep 0 qayda yüklədi (rules_loaded == 0) — fail-closed dayandırılır.")

    scanned = (doc.get("paths") or {}).get("scanned") or []
    if _count_source_files(service_dir) > 0 and len(scanned) == 0:
        raise ValueError(
            f"'{service_dir}' daxilində source fayllar var, lakin Semgrep 0 fayl skan etdi."
        )


def filter_semgrep_exceptions(
    doc: dict[str, Any],
    active_exceptions: list[dict[str, Any]],
) -> tuple[dict[str, Any], int]:
    """Removes findings matched by valid, non-expired Semgrep exceptions."""
    semgrep_rules = {
        e["rule_or_finding"]
        for e in active_exceptions
        if e["scanner"] == "semgrep"
    }
    if not semgrep_rules:
        return doc, 0

    kept = []
    exempted = 0
    for res in doc.get("results") or []:
        cid = str(res.get("check_id", ""))
        if cid in semgrep_rules or any(cid.endswith("." + r) for r in semgrep_rules):
            exempted += 1
        else:
            kept.append(res)

    filtered = dict(doc)
    filtered["results"] = kept
    return filtered, exempted


def run_sast(
    resolved_path: Path,
    packs_path: Path,
    policy_path: Path,
    config_path: Path,
    output_json: Path,
    output_sarif: Path | None = None,
    offline: bool = False,
    no_gate: bool = False,
    semgrep_bin: str | None = None,
    today: dt.date | None = None,
) -> int:
    if not resolved_path.is_file():
        print(f"ERROR: resolved-config.json tapılmadı: '{resolved_path}'", file=sys.stderr)
        return 2

    resolved = json.loads(resolved_path.read_text(encoding="utf-8"))
    packs_cfg = yaml.safe_load(packs_path.read_text(encoding="utf-8")) or {}
    repo_root = CI_DIR.parent

    # Validate exceptions up front (fail-closed on expired/invalid exceptions)
    policy_cfg = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    app_cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
    merged_policy = dict(policy_cfg)
    merged_policy["exceptions"] = list(policy_cfg.get("exceptions") or []) + list((app_cfg or {}).get("exceptions") or [])
    active_exceptions, exc_errors = _exc_mod.validate_policy_and_exceptions(merged_policy, today or dt.date.today())
    if exc_errors:
        for err in exc_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    tool_bin, use_wsl = _find_semgrep_cmd(semgrep_bin)
    merged_results: list[dict[str, Any]] = []
    merged_scanned: list[str] = []
    merged_sarif_runs: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="sast-") as tmpdir:
        for svc in resolved.get("services") or []:
            svc_name = svc["name"]["value"]
            svc_rel_path = svc["path"]["value"]
            svc_dir = (repo_root / svc_rel_path).resolve()
            langs = svc.get("languages", {}).get("value") or []

            configs = build_semgrep_configs(langs, packs_cfg, repo_root, offline=offline)
            svc_json = Path(tmpdir) / f"{svc_name}.json"
            svc_sarif = Path(tmpdir) / f"{svc_name}.sarif"

            out_json_arg = _to_wsl_path(svc_json) if use_wsl else str(svc_json)
            out_sarif_arg = _to_wsl_path(svc_sarif) if use_wsl else str(svc_sarif)

            cmd = [tool_bin, "scan", "--metrics=off", "--json", "--output", out_json_arg]
            for c in configs:
                cmd += ["--config", c]
            cmd.append(svc_rel_path)

            print(f"[run-sast] Service '{svc_name}' ({', '.join(langs)}) -> configs: {configs}")
            proc = _run_tool(cmd, cwd=repo_root, use_wsl=use_wsl)

            if not svc_json.is_file() or svc_json.stat().st_size == 0:
                print(f"ERROR: Semgrep '{svc_name}' üçün JSON hesabat yaratmadı (exit {proc.returncode}).", file=sys.stderr)
                if proc.stderr:
                    print(proc.stderr[-500:], file=sys.stderr)
                return 1

            doc = json.loads(svc_json.read_text(encoding="utf-8"))
            validate_semgrep_output(doc, proc.returncode, proc.stderr or "", svc_dir)

            merged_results.extend(doc.get("results") or [])
            merged_scanned.extend((doc.get("paths") or {}).get("scanned") or [])

            if output_sarif is not None:
                sarif_cmd = [tool_bin, "scan", "--metrics=off", "--sarif", "--output", out_sarif_arg]
                for c in configs:
                    sarif_cmd += ["--config", c]
                sarif_cmd.append(svc_rel_path)
                sproc = _run_tool(sarif_cmd, cwd=repo_root, use_wsl=use_wsl)
                if sproc.returncode != 0 or not svc_sarif.is_file() or svc_sarif.stat().st_size == 0:
                    print(f"ERROR: Semgrep SARIF '{svc_name}' üçün uğursuz oldu (exit {sproc.returncode}).", file=sys.stderr)
                    return 1
                sdoc = json.loads(svc_sarif.read_text(encoding="utf-8"))
                merged_sarif_runs.extend(sdoc.get("runs") or [])

    output_json.parent.mkdir(parents=True, exist_ok=True)
    raw_report = {
        "results": merged_results,
        "errors": [],
        "paths": {"scanned": merged_scanned},
    }
    output_json.write_text(json.dumps(raw_report, indent=2) + "\n", encoding="utf-8")

    if output_sarif is not None:
        output_sarif.parent.mkdir(parents=True, exist_ok=True)
        output_sarif.write_text(json.dumps({"version": "2.1.0", "runs": merged_sarif_runs}, indent=2) + "\n", encoding="utf-8")

    print(f"[run-sast] Skan tamamlandı: {len(merged_scanned)} fayl, {len(merged_results)} xam tapıntı -> {output_json}")

    if no_gate:
        return 0

    filtered_report, exempted_count = filter_semgrep_exceptions(raw_report, active_exceptions)
    if exempted_count:
        print(f"[run-sast] Etibarlı exception ilə {exempted_count} tapıntı istisna edildi.")

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(filtered_report, tf)
        gate_target = Path(tf.name)

    try:
        gate_proc = subprocess.run(
            [
                sys.executable,
                str(CI_DIR / "severity_gate.py"),
                "--report", str(gate_target),
                "--format", "semgrep",
                "--scanner", "semgrep",
                "--policy", str(policy_path),
            ],
            check=False,
        )
        return gate_proc.returncode
    finally:
        gate_target.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Language-agnostic Semgrep SAST runner (Stage 3).")
    ap.add_argument("--resolved-config", type=Path, default=Path("resolved-config.json"))
    ap.add_argument("--packs", type=Path, default=Path("security/semgrep/language-packs.yaml"))
    ap.add_argument("--policy", type=Path, default=Path("ci/policy.yaml"))
    ap.add_argument("--config", type=Path, default=Path("pipeline.config.yaml"))
    ap.add_argument("--output", type=Path, default=Path("reports/semgrep.json"))
    ap.add_argument("--sarif-output", type=Path, default=Path("reports/semgrep.sarif"))
    ap.add_argument("--offline", action="store_true", help="Yalnız lokal custom qaydaları istifadə et")
    ap.add_argument("--no-gate", action="store_true", help="Yalnız scan + integrity yoxlaması et (upload-before-gate üçün)")
    ap.add_argument("--semgrep-bin", default=None)
    ap.add_argument("--today", default=None)
    args = ap.parse_args()

    try:
        today = _exc_mod._parse_iso_date(args.today) if args.today else None
        return run_sast(
            resolved_path=args.resolved_config,
            packs_path=args.packs,
            policy_path=args.policy,
            config_path=args.config,
            output_json=args.output,
            output_sarif=args.sarif_output,
            offline=args.offline or os.environ.get("SAST_OFFLINE", "") == "1",
            no_gate=args.no_gate,
            semgrep_bin=args.semgrep_bin,
            today=today,
        )
    except Exception as exc:
        print(f"SAST FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
