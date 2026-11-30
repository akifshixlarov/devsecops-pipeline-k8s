#!/usr/bin/env python3
"""
sync-dependabot.py — Multi-Language Dependabot Synchronization Engine

Synchronizes .github/dependabot.yml with the configured services and application
ecosystems from pipeline.config.yaml (or detected manifests in application/).

Ensures:
  1. github-actions ecosystem tracked for repository root (/)
  2. pip ecosystem tracked for gate scripts (/ci)
  3. Configured/detected package ecosystems tracked for application directory
     (npm, pip, gomod, maven, gradle, nuget, cargo, etc.)
  4. docker ecosystem tracked for application directory if Dockerfile is present
  5. PR noise reduction via groups configuration
  6. Removal of unneeded ecosystems to prevent Dependabot "manifest not found" errors
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML tələb olunur (pip install PyYAML).", file=sys.stderr)
    sys.exit(1)

# Language / alias -> Dependabot package-ecosystem
LANGUAGE_TO_ECOSYSTEM: dict[str, str] = {
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "npm": "npm",
    "python": "pip",
    "py": "pip",
    "pip": "pip",
    "go": "gomod",
    "golang": "gomod",
    "gomod": "gomod",
    "java": "maven",
    "maven": "maven",
    "gradle": "gradle",
    "kotlin": "gradle",
    "csharp": "nuget",
    "dotnet": "nuget",
    "nuget": "nuget",
    "rust": "cargo",
    "cargo": "cargo",
    "ruby": "bundler",
    "bundler": "bundler",
    "php": "composer",
    "composer": "composer",
}

# Manifest filename -> Dependabot package-ecosystem
MANIFEST_TO_ECOSYSTEM: list[tuple[str, str]] = [
    ("package.json", "npm"),
    ("requirements.txt", "pip"),
    ("pyproject.toml", "pip"),
    ("Pipfile", "pip"),
    ("go.mod", "gomod"),
    ("pom.xml", "maven"),
    ("build.gradle", "gradle"),
    ("build.gradle.kts", "gradle"),
    ("Cargo.toml", "cargo"),
    ("packages.lock.json", "nuget"),
    ("Gemfile", "bundler"),
    ("composer.json", "composer"),
]


def map_language_to_ecosystem(lang_or_eco: str) -> str:
    """Maps a language or ecosystem identifier to a valid Dependabot package-ecosystem."""
    normalized = lang_or_eco.strip().lower()
    if normalized in LANGUAGE_TO_ECOSYSTEM:
        return LANGUAGE_TO_ECOSYSTEM[normalized]
    raise ValueError(
        f"Dəstəklənməyən dil / ekosistem: '{lang_or_eco}'. "
        f"Dəstəklənənlər: {sorted(set(LANGUAGE_TO_ECOSYSTEM.keys()))}"
    )


def detect_ecosystems_for_directory(dir_path: Path) -> list[str]:
    """Inspects manifest files in dir_path to detect active package ecosystems."""
    if not dir_path.is_dir():
        return []

    ecosystems: list[str] = []
    for manifest_name, eco in MANIFEST_TO_ECOSYSTEM:
        if (dir_path / manifest_name).is_file():
            if eco not in ecosystems:
                ecosystems.append(eco)

    # Check for *.csproj -> nuget
    if "nuget" not in ecosystems and list(dir_path.glob("*.csproj")):
        ecosystems.append("nuget")

    return ecosystems


def generate_dependabot_data(
    repo_root: Path,
    config: dict[str, Any] | None = None,
    explicit_lang: str | None = None,
    explicit_app_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Builds the Dependabot dictionary structure based on repository structure
    and pipeline.config.yaml.
    """
    updates: list[dict[str, Any]] = []

    # 1. GitHub Actions in root (/)
    updates.append({
        "package-ecosystem": "github-actions",
        "directory": "/",
        "schedule": {
            "interval": "weekly",
            "day": "monday",
        },
        "open-pull-requests-limit": 5,
        "labels": ["dependencies", "security", "ci"],
        "commit-message": {
            "prefix": "ci(deps)",
        },
        "groups": {
            "actions": {
                "patterns": ["*"],
            },
        },
    })

    # 2. Gate scripts Python dependencies in /ci
    ci_dir = repo_root / "ci"
    if ci_dir.is_dir() and (ci_dir / "requirements.txt").is_file():
        updates.append({
            "package-ecosystem": "pip",
            "directory": "/ci",
            "schedule": {
                "interval": "monthly",
            },
            "open-pull-requests-limit": 5,
            "labels": ["dependencies", "security", "ci"],
            "commit-message": {
                "prefix": "ci(deps)",
            },
            "groups": {
                "ci-dependencies": {
                    "patterns": ["*"],
                },
            },
        })

    # 3. Application Services
    services: list[dict[str, Any]] = []
    if config and isinstance(config.get("services"), list) and config["services"]:
        services = config["services"]
    else:
        # Fallback single application
        app_path = explicit_app_dir or (repo_root / "application")
        try:
            rel_path = app_path.relative_to(repo_root).as_posix()
        except ValueError:
            rel_path = "application"
        services = [{
            "name": "app",
            "path": rel_path,
            "dockerfile": f"{rel_path}/Dockerfile",
        }]

    # Global config fallback
    cfg_global_lang = (config.get("language") or config.get("ecosystem")) if config else None

    for svc in services:
        svc_rel = svc.get("path", "application").strip().lstrip("/")
        svc_dir = explicit_app_dir if explicit_app_dir else (repo_root / svc_rel)
        dep_dir = f"/{svc_rel}" if svc_rel else "/"

        # Determine language/ecosystem
        svc_lang = svc.get("language") or svc.get("ecosystem") or explicit_lang or cfg_global_lang
        ecosystems: list[str] = []

        if svc_lang:
            ecosystems.append(map_language_to_ecosystem(str(svc_lang)))
        else:
            # Auto-detect from files in svc_dir
            detected = detect_ecosystems_for_directory(svc_dir)
            if detected:
                ecosystems.extend(detected)
            else:
                # Default fallback if nothing detected
                ecosystems.append("npm")

        # Add package ecosystems for this service
        for eco in ecosystems:
            if eco == "npm":
                eco_entry: dict[str, Any] = {
                    "package-ecosystem": eco,
                    "directory": dep_dir,
                    "schedule": {
                        "interval": "weekly",
                        "day": "monday",
                    },
                    "open-pull-requests-limit": 10,
                    "labels": ["dependencies", "security"],
                    "commit-message": {
                        "prefix": "fix(deps)",
                    },
                    "groups": {
                        "dev-dependencies": {
                            "dependency-type": "development",
                        },
                        "production-dependencies": {
                            "dependency-type": "production",
                        },
                    },
                }
            else:
                eco_entry = {
                    "package-ecosystem": eco,
                    "directory": dep_dir,
                    "schedule": {
                        "interval": "weekly",
                        "day": "monday",
                    },
                    "open-pull-requests-limit": 10,
                    "labels": ["dependencies", "security"],
                    "commit-message": {
                        "prefix": "fix(deps)",
                    },
                    "groups": {
                        "dependencies": {
                            "patterns": ["*"],
                        },
                    },
                }
            updates.append(eco_entry)

        # Check Dockerfile
        df_path_str = svc.get("dockerfile") or f"{svc_rel}/Dockerfile"
        df_path = repo_root / df_path_str
        if df_path.is_file() or (svc_dir / "Dockerfile").is_file():
            updates.append({
                "package-ecosystem": "docker",
                "directory": dep_dir,
                "schedule": {
                    "interval": "weekly",
                    "day": "monday",
                },
                "open-pull-requests-limit": 5,
                "labels": ["dependencies", "security", "docker"],
                "commit-message": {
                    "prefix": "fix(deps)",
                },
                "groups": {
                    "docker-images": {
                        "patterns": ["*"],
                    },
                },
            })

    return {
        "version": 2,
        "updates": updates,
    }


def render_dependabot_yaml(data: dict[str, Any]) -> str:
    """Renders Dependabot data to YAML with informative header comments."""
    header = (
        "# ─────────────────────────────────────────────────────────────────────────────\n"
        "# .github/dependabot.yml — Multi-Language Automated Dependency Security\n"
        "#\n"
        "# Automatically managed and synchronized via:\n"
        "#   make init  (or: python3 ci/sync-dependabot.py)\n"
        "#\n"
        "# Ecosystem Configuration:\n"
        "#   - github-actions in /       : Tracks GitHub Action SHA-pinned workflows\n"
        "#   - pip in /ci                : Tracks CI/CD security gate script dependencies\n"
        "#   - active language in /app*  : Configured dynamically per pipeline.config.yaml\n"
        "#   - docker in /app*           : Tracks container base image tags if Dockerfile present\n"
        "#   - groups                    : PR noise reduction by grouping related updates\n"
        "# ─────────────────────────────────────────────────────────────────────────────\n"
    )
    body = yaml.dump(data, sort_keys=False, default_flow_style=False)
    return header + body


def sync_dependabot(
    config_path: Path,
    dependabot_path: Path,
    repo_root: Path,
    explicit_lang: str | None = None,
    explicit_app_dir: Path | None = None,
    dry_run: bool = False,
) -> tuple[bool, str]:
    """
    Synchronizes .github/dependabot.yml file.
    Returns (changed: bool, rendered_content: str).
    """
    config: dict[str, Any] | None = None
    if config_path.is_file():
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f)
                if isinstance(loaded, dict):
                    config = loaded
        except Exception as e:
            print(f"WARNING: '{config_path}' oxunarkən xəta: {e}", file=sys.stderr)

    data = generate_dependabot_data(
        repo_root=repo_root,
        config=config,
        explicit_lang=explicit_lang,
        explicit_app_dir=explicit_app_dir,
    )
    rendered = render_dependabot_yaml(data)

    current_content = ""
    if dependabot_path.is_file():
        current_content = dependabot_path.read_text(encoding="utf-8")

    # Compare parsed YAML equivalence or text
    changed = True
    if current_content:
        try:
            current_parsed = yaml.safe_load(current_content)
            if current_parsed == data:
                changed = False
        except Exception:
            changed = True

    if not dry_run and (changed or not dependabot_path.is_file()):
        dependabot_path.parent.mkdir(parents=True, exist_ok=True)
        dependabot_path.write_text(rendered, encoding="utf-8")

    return changed, rendered


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Multi-Language Dependabot Synchronization Engine"
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("pipeline.config.yaml"),
        help="Path to pipeline.config.yaml",
    )
    parser.add_argument(
        "--dependabot",
        type=Path,
        default=Path(".github/dependabot.yml"),
        help="Path to .github/dependabot.yml",
    )
    parser.add_argument(
        "--app-dir",
        type=Path,
        default=None,
        help="Optional override for application directory",
    )
    parser.add_argument(
        "--language",
        type=str,
        default=None,
        help="Optional explicit language/ecosystem override (e.g., python, node, go, java, rust)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print rendered YAML without writing to disk",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify if .github/dependabot.yml is in sync (exits non-zero if out of sync)",
    )

    args = parser.parse_args()
    repo_root = Path(".").resolve()

    changed, rendered = sync_dependabot(
        config_path=args.config,
        dependabot_path=args.dependabot,
        repo_root=repo_root,
        explicit_lang=args.language,
        explicit_app_dir=args.app_dir,
        dry_run=args.dry_run or args.check,
    )

    if args.check:
        if changed:
            print(f"FAIL: '{args.dependabot}' sinxronizasiya edilməyib. 'make init' icra edin.")
            return 1
        print(f"PASS: '{args.dependabot}' tam sinxron vəziyyətdədir.")
        return 0

    if args.dry_run:
        print(rendered)
        return 0

    if changed:
        print(f"✓ '{args.dependabot}' konfiqurasiyası uğurla yeniləndi.")
    else:
        print(f"✓ '{args.dependabot}' artıq aktualdır.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
