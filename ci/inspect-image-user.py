#!/usr/bin/env python3
"""
inspect-image-user.py — Konteyner USER (UID/GID) yoxlama və normallaşdırma aləti.

Final Dockerfile mərhələsindən (`--dockerfile`) və ya Docker image metadata-dan
(`--image`) konfiqurasiya edilmiş `USER` dəyərini oxuyur və rəqəmsal, non-root
UID (`UID > 0`) olduğunu təsdiqləyir.

Fail-closed qaydaları:
  - `USER` təyin edilməyibsə -> FAIL
  - `USER root`, `USER 0`, `0:0` -> FAIL
  - Simvolik/qeyri-rəqəmsal ad (məs. `USER appuser`, `USER node`) -> FAIL
    (Kubernetes Pod Security Standards `runAsNonRoot` kubelet-də simvolik
    adları doğrulaya bilmir və `CreateContainerConfigError` yaradır)

Exit codes:
  0 → Etibarlı rəqəmsal non-root UID (stdout-a JSON və ya UID:GID yazır)
  1 → Validasiya pozuntusu (root, boş, qeyri-rəqəmsal)
  2 → Fayl/image oxunmadı və ya sistem xətası
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

REMEDIATION = (
    "Dockerfile-ın sonuncu FROM mərhələsinə rəqəmsal non-root istifadəçi əlavə edin, "
    "məsələn: `USER 65532:65532` (və ya `USER 10001:10001`)."
)


def parse_numeric_user(raw_user: str, source: str) -> tuple[int, int]:
    """`uid` və ya `uid:gid` sətrini yoxlayır; yalnız rəqəmsal UID > 0 qəbul edilir."""
    val = (raw_user or "").strip()
    if not val:
        raise ValueError(f"{source}: USER təyin edilməyib (default root sayılır). {REMEDIATION}")

    if ":" in val:
        uid_str, gid_str = val.split(":", 1)
    else:
        uid_str, gid_str = val, val

    uid_str = uid_str.strip()
    gid_str = gid_str.strip()

    if uid_str.lower() == "root" or uid_str == "0":
        raise ValueError(f"{source}: root istifadəçi ('{val}') QADAĞANDIR. {REMEDIATION}")

    if not re.fullmatch(r"\d+", uid_str):
        raise ValueError(
            f"{source}: qeyri-rəqəmsal USER '{val}' qəbul edilmir (K8s runAsNonRoot ilə uyğun deyil). {REMEDIATION}"
        )

    uid = int(uid_str)
    if uid <= 0:
        raise ValueError(f"{source}: UID > 0 olmalıdır (alınan: {uid}). {REMEDIATION}")

    if not re.fullmatch(r"\d+", gid_str):
        raise ValueError(
            f"{source}: qeyri-rəqəmsal GID '{gid_str}' ('{val}') qəbul edilmir. {REMEDIATION}"
        )

    gid = int(gid_str)
    if gid <= 0:
        raise ValueError(f"{source}: GID > 0 olmalıdır (alınan: {gid}). {REMEDIATION}")

    return uid, gid


def inspect_dockerfile_user(dockerfile_path: Path) -> tuple[int, int]:
    if not dockerfile_path.is_file():
        raise FileNotFoundError(f"Dockerfile tapılmadı: '{dockerfile_path}'")

    # Sətir davamlarını birləşdir, şərhləri at
    lines: list[str] = []
    buf = ""
    for raw_line in dockerfile_path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = raw_line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            lines.append(buf.strip())
            buf = ""
    if buf.strip():
        lines.append(buf.strip())

    last_user = ""
    seen_from = False
    for line in lines:
        if re.match(r"^FROM\s+", line, flags=re.IGNORECASE):
            seen_from = True
            last_user = ""
            continue
        m_user = re.match(r"^USER\s+(.+)$", line, flags=re.IGNORECASE)
        if m_user:
            if not seen_from:
                raise ValueError(f"{dockerfile_path}: FROM təlimatından əvvəl USER istifadə olunub.")
            last_user = m_user.group(1).strip()

    if not seen_from:
        raise ValueError(f"{dockerfile_path}: etibarlı FROM təlimatı tapılmadı.")

    return parse_numeric_user(last_user, f"{dockerfile_path} (final stage)")


def inspect_docker_image_user(image_ref: str) -> tuple[int, int]:
    proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Config.User}}", image_ref],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Docker image metadata oxuna bilmədi ('{image_ref}'): {proc.stderr.strip()}"
        )
    return parse_numeric_user(proc.stdout.strip(), f"image '{image_ref}'")


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect and validate numeric non-root container USER.")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--dockerfile", type=Path, help="Dockerfile yolu")
    group.add_argument("--image", help="Docker image reference")
    ap.add_argument("--json", action="store_true", help="JSON formatında çıxış ver")
    args = ap.parse_args()

    try:
        if args.dockerfile:
            uid, gid = inspect_dockerfile_user(args.dockerfile)
        else:
            uid, gid = inspect_docker_image_user(args.image)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"uid": uid, "gid": gid, "non_root": True}))
    else:
        print(f"{uid}:{gid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
