#!/usr/bin/env python3
"""
detect_dast_port.py — DAST hədəf portu üçün konservativ, fail-closed təyinedici.

Prioritet sırası:
  1. Açıq təyin edilmiş port (DAST_APP_PORT, APP_PORT, DAST_PORT və ya --port)
  2. Dockerfile-ın YALNIZ sonuncu `FROM` mərhələsindəki `EXPOSE` direktivi

Qaydalar (fail-closed):
  - `3000` və ya başqa port heç vaxt səssiz fərz edilmir.
  - `/tcp` protokolu dəstəklənir (məs. `8080/tcp` -> `8080`); yalnız `/udp` varsa
    və ya TCP portu tapılmırsa xəta qaytarılır.
  - Sonuncu mərhələdə birdən çox fərqli TCP portu və ya dəyişən (`$PORT`) varsa
    qeyri-müəyyənlik xətası verilir və açıq konfiqurasiya tələb olunur.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path


def _validate_port(raw: str, source: str) -> int:
    s = raw.strip()
    if not re.fullmatch(r"\d+", s):
        raise ValueError(f"Etibarsız port dəyəri '{raw}' ({source}): müsbət tam ədəd olmalıdır.")
    port = int(s)
    if not (1 <= port <= 65535):
        raise ValueError(f"Port diapazondan kənardır: {port} ({source}); 1-65535 arası olmalıdır.")
    return port


def _join_continuations(text: str) -> list[str]:
    """Dockerfile sətir davamlarını (`\\`) birləşdirir, şərhləri atır."""
    lines: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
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
    return lines


def detect_port_from_dockerfile(dockerfile_path: Path) -> int:
    if not dockerfile_path.is_file():
        raise ValueError(
            f"Dockerfile tapılmadı: '{dockerfile_path}'. "
            "Zəhmət olmasa DAST_APP_PORT təyin edin və ya düzgün --dockerfile yolu verin."
        )

    content = dockerfile_path.read_text(encoding="utf-8", errors="replace")
    logical_lines = _join_continuations(content)

    # Hər yeni `FROM` mərhələsində əvvəlki mərhələnin EXPOSE və ARG namizədlərini sıfırlayırıq.
    seen_from = False
    candidate_ports: list[int] = []
    stage_args: dict[str, str] = {}

    for line in logical_lines:
        m_from = re.match(r"^FROM\s+", line, flags=re.IGNORECASE)
        if m_from:
            seen_from = True
            candidate_ports = []
            stage_args = {}
            continue

        m_arg = re.match(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", line, flags=re.IGNORECASE)
        if m_arg and seen_from:
            arg_name = m_arg.group(1)
            arg_val = (m_arg.group(2) or "").strip().strip("'\"")
            if arg_val:
                stage_args[arg_name] = arg_val
            continue

        m_expose = re.match(r"^EXPOSE\s+(.+)$", line, flags=re.IGNORECASE)
        if m_expose:
            if not seen_from:
                raise ValueError("Dockerfile-da `FROM` təlimatından əvvəl `EXPOSE` istifadə olunub.")
            port_specs = m_expose.group(1).split()
            for spec in port_specs:
                resolved_spec = spec
                if "$" in resolved_spec:
                    # Statik ARG əvəzləməsini yoxla: $VAR və ya ${VAR}
                    def _sub_arg(match: re.Match[str]) -> str:
                        var_name = match.group(1) or match.group(2)
                        if var_name not in stage_args:
                            raise ValueError(
                                f"Dockerfile EXPOSE dəyişən ehtiva edir ('{spec}') və statik ARG dəyəri tapılmadı. "
                                "Açıq şəkildə DAST_APP_PORT / service.port təyin edin."
                            )
                        return stage_args[var_name]

                    resolved_spec = re.sub(
                        r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                        _sub_arg,
                        resolved_spec,
                    )
                    if "$" in resolved_spec:
                        raise ValueError(
                            f"Dockerfile EXPOSE dəyişən ehtiva edir ('{spec}') və statik həll edilə bilmir. "
                            "Açıq şəkildə DAST_APP_PORT təyin edin."
                        )
                if "/" in resolved_spec:
                    port_part, proto = resolved_spec.split("/", 1)
                    proto_l = proto.lower()
                    if proto_l == "udp":
                        # HTTP DAST üçün UDP-ni nəzərə almırıq
                        continue
                    if proto_l != "tcp":
                        raise ValueError(f"Dəstəklənməyən EXPOSE protokolu: '{spec}'.")
                else:
                    port_part = resolved_spec

                port = _validate_port(port_part, f"{dockerfile_path} EXPOSE '{spec}'")
                if port not in candidate_ports:
                    candidate_ports.append(port)

    if not candidate_ports:
        raise ValueError(
            f"'{dockerfile_path}' sonuncu mərhələsində heç bir TCP `EXPOSE` portu tapılmadı. "
            "Səssiz fərziyyə (3000) qadağandır — DAST_APP_PORT təyin edin və ya EXPOSE əlavə edin."
        )

    if len(candidate_ports) > 1:
        ports_str = ", ".join(str(p) for p in candidate_ports)
        raise ValueError(
            f"'{dockerfile_path}' sonuncu mərhələsində birdən çox port aşkarlandı ({ports_str}). "
            "Hansı portun DAST hədəfi olduğunu açıq şəkildə DAST_APP_PORT ilə təyin edin."
        )

    return candidate_ports[0]


def resolve_port(explicit_port: str | None, dockerfile_path: Path) -> int:
    if explicit_port is not None and explicit_port.strip() != "":
        return _validate_port(explicit_port, "explicit configuration")

    for env_name in ("DAST_APP_PORT", "APP_PORT", "DAST_PORT"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return _validate_port(val, env_name)

    return detect_port_from_dockerfile(dockerfile_path)


def main() -> int:
    ap = argparse.ArgumentParser(description="DAST tətbiq portunu təyin edir (fail-closed).")
    default_df = Path("application/Dockerfile") if Path("application/Dockerfile").is_file() else Path("app/Dockerfile")
    ap.add_argument("--dockerfile", type=Path, default=default_df)
    ap.add_argument("--port", default=None, help="Açıq port təyinatı")
    args = ap.parse_args()

    try:
        port = resolve_port(args.port, args.dockerfile)
        print(port)
        return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
