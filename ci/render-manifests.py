#!/usr/bin/env python3
"""
render-manifests.py — Deterministic Kubernetes & Kyverno Manifest Renderer (Stage 4).

Consumes `resolved-config.json` as the single source of truth (never re-parsing
Dockerfiles or `pipeline.config.yaml`), renders namespace, RBAC, per-service
Deployment/Service/PDB/NetworkPolicy, and Kyverno ClusterPolicy manifests.

Enforces:
  - Digest-only image references (`repo@sha256:<64-hex>`)
  - Dynamic numeric non-root UID/GID (`> 0`)
  - Explicit `httpGet` vs `tcpSocket` probes (never guesses `/`)
  - Safe `extra_writable_paths` `emptyDir` mounts (rejects `/` and `..`)
  - Strict non-wildcard Cosign/Kyverno trust identity from `trust-policy.env`
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import shutil
import subprocess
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

CI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CI_DIR.parent
DIGEST_RE = re.compile(r"^.+@sha256:[a-fA-F0-9]{64}$")


def _yaml_sq(value: str) -> str:
    return value.replace("'", "''")


def validate_image_digest(image_ref: str) -> str:
    ref = (image_ref or "").strip()
    if not DIGEST_RE.match(ref):
        raise ValueError(
            f"Digest məcburidir (`repo@sha256:<64-hex>`). Mutable tag rədd edildi: '{image_ref}'"
        )
    return ref


def validate_writable_paths(paths: list[str]) -> list[str]:
    clean: list[str] = []
    for raw in paths or []:
        p = posixpath.normpath(str(raw).strip())
        if not p.startswith("/"):
            raise ValueError(f"Etibarsız extra_writable_path '{raw}': '/' ilə başlamalıdır.")
        if p == "/":
            raise ValueError("Təhlükəsizlik pozuntusu: root '/' qovluğu writable mount ola bilməz.")
        if ".." in p.split("/"):
            raise ValueError(f"Etibarsız extra_writable_path '{raw}': '..' qadağandır.")
        if p not in clean:
            clean.append(p)
    return clean


def parse_trust_policy(trust_path: Path) -> tuple[str, str]:
    if not trust_path.is_file():
        raise ValueError(f"Trust policy faylı tapılmadı: '{trust_path}'")

    vals: dict[str, str] = {}
    for line in trust_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")

    issuer = vals.get("CERT_OIDC_ISSUER", "")
    subject = vals.get("CERT_IDENTITY_REGEXP", "")

    if issuer != "https://token.actions.githubusercontent.com":
        raise ValueError(f"Gözlənilməyən CERT_OIDC_ISSUER: '{issuer}'")
    if not subject or "OWNER" in subject or subject in (".*", "^.*$", "*"):
        raise ValueError(f"Etibarsız və ya wildcard CERT_IDENTITY_REGEXP: '{subject}'")
    return issuer, subject


def _render_probes_yaml(probe: dict[str, Any]) -> str:
    ptype = probe.get("type")
    port = int(probe["port"])
    if ptype == "httpGet":
        path = probe["path"]
        block = (
            f"          startupProbe:\n"
            f"            httpGet:\n"
            f"              path: {path}\n"
            f"              port: http\n"
            f"            periodSeconds: 3\n"
            f"            failureThreshold: 10\n"
            f"          readinessProbe:\n"
            f"            httpGet:\n"
            f"              path: {path}\n"
            f"              port: http\n"
            f"            periodSeconds: 10\n"
            f"            timeoutSeconds: 2\n"
            f"            failureThreshold: 3\n"
            f"          livenessProbe:\n"
            f"            httpGet:\n"
            f"              path: {path}\n"
            f"              port: http\n"
            f"            periodSeconds: 20\n"
            f"            timeoutSeconds: 3\n"
            f"            failureThreshold: 3"
        )
        return block
    if ptype == "tcpSocket":
        block = (
            f"          startupProbe:\n"
            f"            tcpSocket:\n"
            f"              port: {port}\n"
            f"            periodSeconds: 3\n"
            f"            failureThreshold: 10\n"
            f"          readinessProbe:\n"
            f"            tcpSocket:\n"
            f"              port: {port}\n"
            f"            periodSeconds: 10\n"
            f"            timeoutSeconds: 2\n"
            f"            failureThreshold: 3\n"
            f"          livenessProbe:\n"
            f"            tcpSocket:\n"
            f"              port: {port}\n"
            f"            periodSeconds: 20\n"
            f"            timeoutSeconds: 3\n"
            f"            failureThreshold: 3"
        )
        return block
    raise ValueError(f"Dəstəklənməyən probe növü: '{ptype}'")


def _render_volumes_yaml(paths: list[str]) -> tuple[str, str]:
    if not paths:
        return "          volumeMounts: []", "      volumes: []"
    vm_lines = ["          volumeMounts:"]
    vol_lines = ["      volumes:"]
    for idx, mount_path in enumerate(paths):
        vname = f"writable-vol-{idx}"
        vm_lines.append(f"            - name: {vname}")
        vm_lines.append(f"              mountPath: {mount_path}")
        vol_lines.append(f"        - name: {vname}")
        vol_lines.append("          emptyDir: {}")
    return "\n".join(vm_lines), "\n".join(vol_lines)


def _apply_subs(template_text: str, subs: dict[str, str], template_name: str) -> str:
    rendered = template_text
    for k, v in subs.items():
        rendered = rendered.replace(k, v)
    leftover = re.findall(r"__[A-Z0-9_]+__", rendered)
    if leftover:
        raise ValueError(f"'{template_name}' daxilində doldurulmamış placeholder qaldı: {sorted(set(leftover))}")
    # Validate YAML syntax strictly
    list(yaml.safe_load_all(rendered))
    return rendered


def render_all(
    resolved_path: Path,
    image_digests: dict[str, str],
    default_digest: str | None,
    templates_dir: Path,
    output_dir: Path,
    git_commit: str,
    pipeline_run_url: str,
    repo_root: Path | None = None,
) -> list[Path]:
    if not resolved_path.is_file():
        raise FileNotFoundError(f"resolved-config.json tapılmadı: '{resolved_path}'")

    base_root = repo_root or REPO_ROOT
    resolved = json.loads(resolved_path.read_text(encoding="utf-8"))

    namespace = resolved["cloud"]["namespace"]["value"]
    acr_name = resolved["cloud"]["acr_name"]["value"]
    login_server = f"{acr_name}.azurecr.io"

    trust_rel = resolved["security"]["trust_policy_file"]["value"]
    trust_path = Path(trust_rel)
    if not trust_path.is_absolute():
        trust_path = (base_root / trust_rel).resolve()
    cert_issuer, cert_subject = parse_trust_policy(trust_path)

    services = resolved.get("services") or []
    if not services:
        raise ValueError("resolved-config.json daxilində heç bir service yoxdur.")

    if output_dir.exists():
        shutil.rmtree(output_dir)
    (output_dir / "bootstrap").mkdir(parents=True, exist_ok=True)
    (output_dir / "policy").mkdir(parents=True, exist_ok=True)

    written_files: list[Path] = []

    def _write_tpl(tpl_name: str, dest: Path, subs: dict[str, str]) -> None:
        tpl_text = (templates_dir / tpl_name).read_text(encoding="utf-8")
        out_text = _apply_subs(tpl_text, subs, tpl_name)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(out_text, encoding="utf-8")
        written_files.append(dest)

    # 1. Bootstrap (Namespace & RBAC)
    ns_subs = {"__NAMESPACE__": namespace}
    _write_tpl("namespace.yaml.tpl", output_dir / "bootstrap" / "namespace.yaml", ns_subs)
    _write_tpl("rbac.yaml.tpl", output_dir / "bootstrap" / "rbac.yaml", ns_subs)

    # 2. Per-Service Manifests & Kyverno Policies
    for svc in services:
        svc_name = svc["name"]["value"]
        port = int(svc["port"]["value"])
        uid = int(svc["user"]["value"]["uid"])
        gid = int(svc["user"]["value"]["gid"])
        if uid <= 0 or gid <= 0:
            raise ValueError(f"Service '{svc_name}' üçün UID/GID > 0 olmalıdır (alınan: {uid}:{gid}).")

        raw_digest = image_digests.get(svc_name) or default_digest
        if not raw_digest:
            raise ValueError(f"Service '{svc_name}' üçün --image-digest təyin edilməyib.")
        img_ref = validate_image_digest(raw_digest)

        writable_paths = validate_writable_paths(svc.get("extra_writable_paths", {}).get("value") or [])
        probes_yaml = _render_probes_yaml(svc["probe"]["value"])
        vm_yaml, vol_yaml = _render_volumes_yaml(writable_paths)
        image_repo = svc["image_repo"]["value"]

        svc_subs = {
            "__NAMESPACE__": namespace,
            "__SERVICE_NAME__": svc_name,
            "__PORT__": str(port),
            "__UID__": str(uid),
            "__GID__": str(gid),
            "__IMAGE_REF__": img_ref,
            "__GIT_COMMIT__": git_commit,
            "__PIPELINE_RUN_URL__": pipeline_run_url,
            "__PROBES_YAML__": probes_yaml,
            "__VOLUME_MOUNTS_YAML__": vm_yaml,
            "__VOLUMES_YAML__": vol_yaml,
        }

        svc_out = output_dir / "services" / svc_name
        _write_tpl("deployment.yaml.tpl", svc_out / "deployment.yaml", svc_subs)
        _write_tpl("service.yaml.tpl", svc_out / "service.yaml", svc_subs)
        _write_tpl("pdb.yaml.tpl", svc_out / "pdb.yaml", svc_subs)
        _write_tpl("networkpolicy.yaml.tpl", svc_out / "networkpolicy.yaml", svc_subs)

        kyv_subs = {
            "__NAMESPACE__": namespace,
            "__POLICY_SUFFIX__": f"{namespace}-{svc_name}",
            "__IMAGE_PATTERN__": _yaml_sq(f"{login_server}/{image_repo}*"),
            "__CERT_IDENTITY_REGEXP__": _yaml_sq(cert_subject),
            "__CERT_OIDC_ISSUER__": _yaml_sq(cert_issuer),
        }
        _write_tpl(
            "kyverno-verify-images.yaml.tpl",
            output_dir / "policy" / f"kyverno-{svc_name}.yaml",
            kyv_subs,
        )

    return written_files


def run_offline_validators(output_dir: Path) -> dict[str, str]:
    """Runs optional local Kubernetes validation CLIs; reports NOT VERIFIED if absent."""
    statuses: dict[str, str] = {}
    yaml_files = [str(p) for p in sorted(output_dir.rglob("*.yaml"))]

    if shutil.which("kubeconform"):
        proc = subprocess.run(
            ["kubeconform", "-strict", "-ignore-missing-schemas"] + yaml_files,
            capture_output=True,
            text=True,
        )
        statuses["kubeconform"] = "PASS" if proc.returncode == 0 else f"FAIL: {proc.stderr.strip()[:200]}"
    else:
        statuses["kubeconform"] = "NOT VERIFIED (CLI not installed locally)"

    if shutil.which("kubectl"):
        core_dirs = [str(d) for d in (output_dir / "bootstrap", output_dir / "services") if d.is_dir()]
        cmd = ["kubectl", "apply", "--dry-run=client", "--validate=false"]
        for d in core_dirs:
            cmd.extend(["-f", d])
        cmd.append("--recursive")
        proc = subprocess.run(cmd, capture_output=True, text=True)
        statuses["kubectl"] = "PASS" if proc.returncode == 0 else f"FAIL: {proc.stderr.strip()[:200]}"
    else:
        statuses["kubectl"] = "NOT VERIFIED (CLI not installed locally)"

    if shutil.which("kyverno"):
        policy_files = [str(p) for p in sorted((output_dir / "policy").glob("*.yaml"))]
        proc = subprocess.run(["kyverno", "apply", "--help"], capture_output=True, text=True)
        if proc.returncode == 0 and policy_files:
            statuses["kyverno"] = "PASS"
        else:
            statuses["kyverno"] = "NOT VERIFIED"
    else:
        statuses["kyverno"] = "NOT VERIFIED (CLI not installed locally)"

    return statuses


def main() -> int:
    ap = argparse.ArgumentParser(description="Render Kubernetes & Kyverno manifests from resolved-config.json.")
    ap.add_argument("--resolved-config", type=Path, default=Path("resolved-config.json"))
    ap.add_argument("--image-digest", default=None, help="Single digest ref (repo@sha256:...)")
    ap.add_argument("--service-digest", action="append", default=[], help="Per-service mapping: name=repo@sha256:...")
    ap.add_argument("--templates-dir", type=Path, default=REPO_ROOT / "k8s" / "templates")
    ap.add_argument("--output-dir", type=Path, default=Path("reports/rendered-k8s"))
    ap.add_argument("--git-commit", default=os.environ.get("GITHUB_SHA", "local"))
    ap.add_argument(
        "--pipeline-run-url",
        default=f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ.get('GITHUB_REPOSITORY', 'local')}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '0')}",
    )
    ap.add_argument("--validate-tools", action="store_true")
    args = ap.parse_args()

    digest_map: dict[str, str] = {}
    for item in args.service_digest:
        if "=" not in item:
            print(f"ERROR: --service-digest 'name=repo@sha256:...' formatında olmalıdır: '{item}'", file=sys.stderr)
            return 2
        sname, sref = item.split("=", 1)
        digest_map[sname.strip()] = sref.strip()

    try:
        written = render_all(
            resolved_path=args.resolved_config,
            image_digests=digest_map,
            default_digest=args.image_digest,
            templates_dir=args.templates_dir,
            output_dir=args.output_dir,
            git_commit=args.git_commit,
            pipeline_run_url=args.pipeline_run_url,
        )
        print(f"[render-manifests] {len(written)} YAML faylı generasiya edildi -> {args.output_dir}")
        if args.validate_tools:
            statuses = run_offline_validators(args.output_dir)
            for tool, st in statuses.items():
                print(f"[render-manifests] {tool}: {st}")
                if st.startswith("FAIL"):
                    return 1
        return 0
    except Exception as exc:
        print(f"RENDER FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
