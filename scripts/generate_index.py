#!/usr/bin/env python3
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from denbox_v3.common import HOME, REGISTRY_PATH, atomic_write_text, load_registry, registry_sha256  # noqa: E402

OUTPUT_YAML = HOME / "Projects" / "projects.yaml"
OUTPUT_MD = HOME / "DENBOX.md"


def run(argv: list[str], cwd: Path | None = None) -> tuple[int, str]:
    try:
        completed = subprocess.run(argv, cwd=cwd, text=True, capture_output=True)
    except FileNotFoundError:
        return 127, ""
    return completed.returncode, completed.stdout.strip()


def git_state(path: Path) -> dict[str, object]:
    if not (path / ".git").exists():
        return {"available": False}
    _, branch = run(["git", "branch", "--show-current"], path)
    _, head = run(["git", "rev-parse", "--short=10", "HEAD"], path)
    _, status = run(["git", "status", "--porcelain=v1", "--branch"], path)
    lines = status.splitlines()
    ordinary = [line for line in lines if not line.startswith("##")]
    return {
        "available": True,
        "branch": branch or "(detached)",
        "head": head,
        "dirty": len(ordinary),
        "status_header": lines[0] if lines and lines[0].startswith("##") else None,
    }


def service(name: str) -> str:
    code, value = run(["systemctl", "is-active", name])
    return value or ("inactive" if code else "unknown")


def service_enabled(name: str) -> str:
    code, value = run(["systemctl", "is-enabled", name])
    return value or ("disabled" if code else "unknown")


def capability(name: str) -> bool:
    return shutil.which(name) is not None


def main() -> int:
    registry = load_registry()
    source_hash = registry_sha256()
    generated = datetime.now(UTC).isoformat()

    yaml_header = (
        "# GENERATED FILE — DO NOT EDIT DIRECTLY\n"
        f"# Source: {REGISTRY_PATH}\n"
        f"# Source SHA-256: {source_hash}\n"
        f"# Generated: {generated}\n\n"
    )
    atomic_write_text(
        OUTPUT_YAML,
        yaml_header + yaml.safe_dump(registry, sort_keys=False, allow_unicode=True),
        0o640,
    )

    lines = [
        "# Denbox",
        "",
        f"Generated: `{generated}`  ",
        f"Registry: `{REGISTRY_PATH}`  ",
        f"Registry SHA-256: `{source_hash}`",
        "",
        "## Operating model",
        "",
        "`/home/owner` is the canonical computer. Persistent owner terminals are the universal fallback; structured tools add hashes, locks, media, durable jobs, and audited administration.",
        "",
        "## Active projects",
        "",
    ]

    for slug, project in sorted(
        registry["projects"].items(), key=lambda item: (item[1].get("priority", 99), item[0])
    ):
        lines += [f"### {project.get('name', slug)}", "", f"- Slug: `{slug}`", f"- Path: `{project['path']}`", f"- Status: `{project.get('status', 'unknown')}`"]
        if project.get("summary"):
            lines.append(f"- Purpose: {project['summary']}")
        repositories = project.get("repositories") or {}
        for repo_name, repository in repositories.items():
            state = git_state(Path(repository["path"]))
            if state["available"]:
                lines.append(
                    f"- Repo `{repo_name}`: `{state['branch']}` at `{state['head']}`; dirty paths: `{state['dirty']}`"
                )
            else:
                lines.append(f"- Repo `{repo_name}`: unavailable at `{repository['path']}`")
        authority = project.get("authority") or []
        if authority:
            lines.append("- Read first: " + ", ".join(f"`{item}`" for item in authority[:5]))
        lines.append("")

    lines += [
        "## Capabilities",
        "",
        f"- OpenAI Secure MCP Tunnel: `{service('denbox-v3-openai-tunnel.service')}`",
        f"- Denbox v3 boot target: `{service('denbox-v3-alpha.target')}`; boot: `{service_enabled('denbox-v3-alpha.target')}`",
        f"- Denbox v3 owner: `{service('denbox-v3-owner.service')}`",
        f"- Denbox v3 gateway: `{service('denbox-v3-gateway.service')}`",
        f"- Audited maintenance daemon: `{service('denbox-admin-broker.service')}`",
        f"- Persistent terminal (`tmux`): `{'available' if capability('tmux') else 'missing'}`",
        f"- Browser (`dev-browser`): `{'available' if capability('dev-browser') else 'missing'}`",
        f"- Pencil: `{'available' if capability('pencil') else 'missing'}`",
        f"- Codex: `{'available' if capability('codex') else 'missing'}`",
        f"- Secure MCP Tunnel client: `{'available' if capability('tunnel-client') else 'not installed/configured'}`",
        "",
        "## Backup classification",
        "",
        "- Provider VM backup: **unverified from Denbox**",
        "- Retained pre-migration snapshot: **not recorded**",
        f"- Local Denbox control-plane timer: `{service('denbox-v3-control-plane-backup.timer')}`",
        "- Git remote coverage: inspect per repository; it does not include dirty, ignored, or untracked state",
        "",
        "## Approval boundaries",
        "",
        "Local reads, edits, builds, tests, commits, screenshots, browser inspection, Pencil work, agents, and reversible local operations are routine. Remote pushes/merges, public deployment, DNS/provider/database changes, payments, external sends, credential or identity changes, irreversible deletion, and production actions remain explicitly approved.",
        "",
        "## Recovery",
        "",
        "Denbox v3 uses the OpenAI Secure MCP Tunnel as its only ChatGPT transport; legacy v2 is retired. Workspace migration is separate from v3 development.",
        "",
    ]
    atomic_write_text(OUTPUT_MD, "\n".join(lines), 0o640)
    print(json.dumps({"registry_sha256": source_hash, "projects": len(registry["projects"]), "yaml": str(OUTPUT_YAML), "markdown": str(OUTPUT_MD)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
