#!/usr/bin/env python3
"""
validate-hardening.py — Pre-Deploy Container Hardening & Runtime Dry-Run Validator (Stage 4).

Verifies each service in `resolved-config.json` against Kubernetes Restricted
Pod Security Standards:
  1. Numeric non-root UID/GID (`> 0`)
  2. Non-privileged listening port (`>= 1024`)
  3. Optional live Docker dry-run with `--read-only --cap-drop=ALL
     --security-opt=no-new-privileges --user <uid>:<gid>` and `--tmpfs` mounts
     for `extra_writable_paths`. Never auto-relaxes security controls.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

CI_DIR = Path(__file__).resolve().parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Modul yüklənə bilmədi: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_render_mod = _load_module("render_manifests", CI_DIR / "render-manifests.py")


def validate_service_static(svc: dict[str, Any]) -> None:
    sname = svc["name"]["value"]
    uid = int(svc["user"]["value"]["uid"])
    gid = int(svc["user"]["value"]["gid"])
    port = int(svc["port"]["value"])
    writable = svc.get("extra_writable_paths", {}).get("value") or []

    if uid <= 0 or gid <= 0:
        raise ValueError(f"[{sname}] Non-root UID/GID tələb olunur (alınan: {uid}:{gid}).")
    if port < 1024:
        raise ValueError(
            f"[{sname}] Privileged port ({port} < 1024) Restricted PSS/non-root ilə uyğun deyil. "
            "Tətbiqi >= 1024 portunda (məs. 3000 və ya 8080) dinlədin."
        )
    _render_mod.validate_writable_paths(writable)


def _check_tcp_ready(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _check_http_ready(host: str, port: int, path: str, timeout: float = 1.5) -> bool:
    try:
        req = urllib.request.Request(f"http://{host}:{port}{path}", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 400
    except Exception:
        return False


def run_docker_dry_run(svc: dict[str, Any], image_ref: str, host_port: int | None = None) -> None:
    if not shutil.which("docker"):
        raise RuntimeError("Docker CLI tapılmadı — runtime read-only dry-run icra edilə bilmədi.")

    sname = svc["name"]["value"]
    uid = int(svc["user"]["value"]["uid"])
    gid = int(svc["user"]["value"]["gid"])
    app_port = int(svc["port"]["value"])
    bind_port = host_port or app_port
    writable = _render_mod.validate_writable_paths(svc.get("extra_writable_paths", {}).get("value") or [])
    probe = svc["probe"]["value"]

    cname = f"hardening-dryrun-{sname}-{int(time.time())}"
    cmd = [
        "docker", "run", "-d",
        "--name", cname,
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user", f"{uid}:{gid}",
        "-p", f"127.0.0.1:{bind_port}:{app_port}",
        "-e", f"PORT={app_port}",
    ]
    for wp in writable:
        cmd.extend(["--tmpfs", f"{wp}:rw,noexec,nosuid,nodev"])
    cmd.append(image_ref)

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ValueError(f"[{sname}] Hardening dry-run konteyner işə düşmədi: {proc.stderr.strip()}")

    try:
        deadline = time.time() + 15.0
        while time.time() < deadline:
            insp = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", cname],
                capture_output=True,
                text=True,
            )
            if insp.stdout.strip() != "true":
                logs = subprocess.run(["docker", "logs", "--tail", "40", cname], capture_output=True, text=True)
                combined = (logs.stdout or "") + "\n" + (logs.stderr or "")
                ro_hint = ""
                if re.search(r"EROFS|read-only file system|permission denied", combined, flags=re.IGNORECASE):
                    ro_hint = (
                        "\nREMEDIATION: Tətbiq readOnlyRootFilesystem altında yazmağa cəhd etdi. "
                        "Yazılan yolu `pipeline.config.yaml` daxilində `services[].hardening.extra_writable_paths` "
                        "siyahısına əlavə edin (təhlükəsizlik kontrolunu söndürməyin)."
                    )
                raise ValueError(
                    f"[{sname}] Konteyner Restricted/read-only rejimdə dayandı.{ro_hint}\nLoqlar:\n{combined.strip()}"
                )

            if probe.get("type") == "httpGet":
                if _check_http_ready("127.0.0.1", bind_port, probe["path"]):
                    return
            else:
                if _check_tcp_ready("127.0.0.1", bind_port):
                    return
            time.sleep(0.5)

        raise ValueError(f"[{sname}] Konteyner 15s ərzində 127.0.0.1:{bind_port} üzərində hazır olmadı.")
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True, text=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate container hardening controls and runtime dry-run.")
    ap.add_argument("--resolved-config", type=Path, default=Path("resolved-config.json"))
    ap.add_argument("--service", default=None, help="Konkret service adı (opsional)")
    ap.add_argument("--image", default=None, help="Docker image reference (live read-only dry-run üçün)")
    ap.add_argument("--host-port", type=int, default=None, help="Host loopback port override (testlər üçün)")
    args = ap.parse_args()

    if not args.resolved_config.is_file():
        print(f"ERROR: resolved-config.json tapılmadı: '{args.resolved_config}'", file=sys.stderr)
        return 2

    resolved = json.loads(args.resolved_config.read_text(encoding="utf-8"))
    services = resolved.get("services") or []
    if args.service:
        services = [s for s in services if s["name"]["value"] == args.service]
        if not services:
            print(f"ERROR: Service '{args.service}' resolved-config.json-da tapılmadı.", file=sys.stderr)
            return 2

    try:
        for svc in services:
            sname = svc["name"]["value"]
            validate_service_static(svc)
            print(f"[validate-hardening] Static PSS checks PASS: {sname} (UID {svc['user']['value']['uid']}, port {svc['port']['value']})")
            if args.image:
                run_docker_dry_run(svc, args.image, host_port=args.host_port)
                print(f"[validate-hardening] Read-only Docker dry-run PASS: {sname} ({args.image})")
        return 0
    except Exception as exc:
        print(f"HARDENING VALIDATION FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
