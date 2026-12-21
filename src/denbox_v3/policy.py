"""Trusted workstation policy, privacy classification, and approval modes.

The optional root-owned policy file (``/etc/denbox/policy.yaml`` or the
``DENBOX_POLICY_PATH`` test override) is the trusted T0 layer. Absent policy
reproduces the historical workstation behavior. Caller-supplied privacy hints
can only raise classification; policy floors and path classification always
win. Approval modes are ``guardrail`` (caller assertion recorded, not enforced),
``grant`` (broker-backed ``maintenance_apply`` forwards a ``grant_id`` the root
broker verifies and consumes; owner-executed actions fail closed), and ``deny``.
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any, Callable

try:
    from .common import DenboxError, HOME, is_secret_like
except ImportError:  # pragma: no cover - flat-module fallback
    from denbox_v3_common import DenboxError, HOME, is_secret_like  # type: ignore

DEFAULT_POLICY_PATH = Path("/etc/denbox/policy.yaml")
POLICY_PATH_ENV = "DENBOX_POLICY_PATH"
PRIVACY_LEVELS = ("normal", "private", "rights-controlled", "local-only")
PRIVACY_RANK = {level: index for index, level in enumerate(PRIVACY_LEVELS)}
APPROVAL_MODES = ("guardrail", "grant", "deny")
POLICY_MODES = ("workstation", "managed")
# The broker consumes root-minted grants itself for these privileged host
# actions; the owner daemon only forwards an optional grant_id.
BROKER_PRIVILEGED_ACTIONS = (
    "backup_verify",
    "service_action",
    "daemon_reload",
    "package_install",
    "package_upgrade",
    "write_config",
    "release_install",
    "release_rollback",
)
BROKER_BACKED_APPROVAL_ACTIONS = ("maintenance_apply",)
OWNER_APPROVAL_ACTIONS = (
    "git_push",
    "git_github_create",
    "agent_start",
    "export_private",
    "terminal_cleanup",
    "remote_access",
)
APPROVAL_ACTIONS = (*BROKER_BACKED_APPROVAL_ACTIONS, *OWNER_APPROVAL_ACTIONS)
REGISTRY_APPROVAL_ACTION_MAP = {
    "remote_push": "git_push",
    "service_install": "maintenance_apply",
    "transport_switch": "maintenance_apply",
    "deploy": "maintenance_apply",
    "provider_or_database_change": "maintenance_apply",
}
REGISTRY_APPROVAL_VALUE_MODES = {
    "routine": "guardrail",
    "explicit": "grant",
    "guardrail": "guardrail",
    "grant": "grant",
    "deny": "deny",
}
GRANT_ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}"
SHELL_BOUNDARY = {
    "enforcement": "structured_tools_only",
    "shell_runs_as_owner": True,
    "local_only_enforced_for_shell": False,
    "secret_paths_enforced_for_shell": False,
    "inherits_owner_service_groups": True,
    "can_drop_supplementary_groups_without_cap_setgid": False,
    "same_uid_shells_can_reach_broker_socket": True,
    "broker_socket_group": "denbox-broker",
    "broker_socket_group_is_authorization": False,
    "broker_privileged_default": "root-minted-grant",
    "broker_read_only_reachable_by_owner_children": True,
    "note": (
        "shell_exec, terminals, jobs, browser scripts, and structured Git diff/log output run "
        "with owner access; workstation privacy, secret-path, and local-only policy is enforced "
        "only by structured file, preview, export, and design tools. Children inherit the owner "
        "service's supplementary groups (including denbox-broker in the example units) and share "
        "the owner UID; owner.py cannot clear supplementary groups without CAP_SETGID, so "
        "same-UID shells can connect to the root broker socket and pass its root/owner UID peer "
        "check. Socket group membership is reachability, not authorization: privileged mutations "
        "require independent root-owned policy or root-minted grants (absent policy requires "
        "grants by default, and the host owner may explicitly opt in to broader allow), while "
        "read-only broker diagnostics remain reachable. No capability or environment-secret "
        "token is added to distinguish the daemon from same-UID shells."
    ),
}

_LOCK = threading.RLock()
_POLICY_CACHE: tuple[tuple[Any, ...], dict[str, Any]] | None = None


def _builtin_policy_payload() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "mode": "workstation",
        "approval_modes": {},
        "privacy": {
            "default": "normal",
            "projects": {},
            "local_only_paths": [],
            "secret_paths_extra": [],
        },
    }


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _builtin_snapshot(path: Path, *, env_override: bool) -> dict[str, Any]:
    payload = _builtin_policy_payload()
    return {
        **payload,
        "sha256": _canonical_sha256(payload),
        "source": "builtin-defaults",
        "path": str(path),
        "trusted_root_owned": None,
    }


def _validate_string_list(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise DenboxError(f"policy privacy {label} must be a list of patterns")
    patterns: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 4096 or "\0" in item:
            raise DenboxError(f"policy privacy {label} contains an invalid pattern")
        patterns.append(item)
    return patterns


def _validate_policy_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise DenboxError("workstation policy must be a mapping")
    unknown = sorted(set(payload) - {"schema_version", "mode", "approval_modes", "privacy"})
    if unknown:
        raise DenboxError(f"workstation policy contains unknown keys: {', '.join(unknown)}")
    if payload.get("schema_version") != 1:
        raise DenboxError("workstation policy schema_version must be 1")
    mode = payload.get("mode", "workstation")
    if mode not in POLICY_MODES:
        raise DenboxError("workstation policy mode must be workstation or managed")
    approval_modes = payload.get("approval_modes") or {}
    if not isinstance(approval_modes, dict):
        raise DenboxError("workstation policy approval_modes must be a mapping")
    normalized_modes: dict[str, str] = {}
    for action, value in approval_modes.items():
        if action not in APPROVAL_ACTIONS:
            raise DenboxError(f"workstation policy contains unknown approval action: {action}")
        if value not in APPROVAL_MODES:
            raise DenboxError(
                f"workstation policy approval mode for {action} must be guardrail, grant, or deny"
            )
        normalized_modes[action] = value
    privacy_raw = payload.get("privacy") or {}
    if not isinstance(privacy_raw, dict):
        raise DenboxError("workstation policy privacy must be a mapping")
    unknown_privacy = sorted(
        set(privacy_raw) - {"default", "projects", "local_only_paths", "secret_paths_extra"}
    )
    if unknown_privacy:
        raise DenboxError(
            f"workstation policy privacy contains unknown keys: {', '.join(unknown_privacy)}"
        )
    default_level = privacy_raw.get("default", "normal")
    if default_level not in PRIVACY_LEVELS:
        raise DenboxError("workstation policy privacy.default must be a valid privacy level")
    projects_raw = privacy_raw.get("projects") or {}
    if not isinstance(projects_raw, dict):
        raise DenboxError("workstation policy privacy.projects must be a mapping")
    projects: dict[str, dict[str, Any]] = {}
    for slug, project_policy in projects_raw.items():
        if not isinstance(slug, str) or not slug or len(slug) > 64:
            raise DenboxError("workstation policy privacy project slug is invalid")
        if not isinstance(project_policy, dict):
            raise DenboxError(f"workstation policy privacy project {slug} must be a mapping")
        unknown_project = sorted(set(project_policy) - {"privacy_floor", "local_only_paths"})
        if unknown_project:
            raise DenboxError(
                f"workstation policy privacy project {slug} contains unknown keys: "
                + ", ".join(unknown_project)
            )
        floor = project_policy.get("privacy_floor", "normal")
        if floor not in PRIVACY_LEVELS:
            raise DenboxError(f"workstation policy privacy floor for {slug} is invalid")
        projects[slug] = {
            "privacy_floor": floor,
            "local_only_paths": _validate_string_list(
                project_policy.get("local_only_paths"), f"projects.{slug}.local_only_paths"
            ),
        }
    return {
        "schema_version": 1,
        "mode": mode,
        "approval_modes": normalized_modes,
        "privacy": {
            "default": default_level,
            "projects": projects,
            "local_only_paths": _validate_string_list(
                privacy_raw.get("local_only_paths"), "local_only_paths"
            ),
            "secret_paths_extra": _validate_string_list(
                privacy_raw.get("secret_paths_extra"), "secret_paths_extra"
            ),
        },
    }


def _active_policy_path() -> tuple[Path, bool]:
    override = os.environ.get(POLICY_PATH_ENV)
    if override:
        return Path(override), True
    return DEFAULT_POLICY_PATH, False


def load_policy() -> dict[str, Any]:
    """Load, validate, and hash the workstation policy (stat-keyed reload)."""
    global _POLICY_CACHE
    path, env_override = _active_policy_path()
    try:
        info = path.lstat()
    except FileNotFoundError:
        snapshot = _builtin_snapshot(path, env_override=env_override)
        return copy.deepcopy(snapshot)
    except OSError as error:
        raise DenboxError(f"workstation policy could not be inspected: {type(error).__name__}") from error
    if path.is_symlink():
        raise DenboxError("workstation policy may not be a symlink")
    key = (
        str(path),
        info.st_mtime_ns,
        info.st_size,
        getattr(info, "st_ino", 0),
        info.st_uid,
        info.st_mode,
        env_override,
    )
    with _LOCK:
        if _POLICY_CACHE is not None and _POLICY_CACHE[0] == key:
            return copy.deepcopy(_POLICY_CACHE[1])
    if not env_override and (info.st_uid != 0 or info.st_mode & 0o022):
        raise DenboxError(
            "workstation policy must be root-owned and not group- or world-writable"
        )
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise DenboxError(f"workstation policy could not be read: {type(error).__name__}") from error
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise DenboxError("workstation policy must be UTF-8 text") from error
    try:
        import yaml
    except ModuleNotFoundError as error:
        raise DenboxError("PyYAML is required to load the workstation policy") from error
    try:
        parsed = yaml.safe_load(text)
    except Exception as error:
        raise DenboxError(f"workstation policy is not valid YAML: {type(error).__name__}") from error
    validated = _validate_policy_payload(parsed)
    snapshot = {
        **validated,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "source": "policy-file",
        "path": str(path),
        "trusted_root_owned": (info.st_uid == 0 and not (info.st_mode & 0o022))
        if not env_override
        else True,
    }
    with _LOCK:
        _POLICY_CACHE = (key, snapshot)
    return copy.deepcopy(snapshot)


def find_project(path: Path | str, registry: dict[str, Any] | None) -> str | None:
    if not isinstance(registry, dict):
        return None
    candidate = Path(path).resolve(strict=False)
    matches: list[tuple[int, str]] = []
    for slug, project in (registry.get("projects") or {}).items():
        if not isinstance(project, dict) or not isinstance(project.get("path"), str):
            continue
        base = Path(project["path"]).resolve(strict=False)
        if candidate == base or candidate.is_relative_to(base):
            matches.append((len(base.parts), slug))
    return max(matches)[1] if matches else None


def _expand_pattern(pattern: str) -> str:
    if pattern == "~" or pattern.startswith("~/"):
        return _absolute(HOME) + pattern[1:]
    return pattern


def _pattern_matches(pattern: str, absolute: str, relatives: list[str]) -> bool:
    expanded = _expand_pattern(pattern)
    patterns = [expanded]
    if expanded.endswith("/**"):
        patterns.append(expanded[:-3])
    candidate_strings = [absolute, *relatives]
    if "/" not in expanded:
        candidate_strings.append(os.path.basename(absolute))
    return any(
        fnmatch.fnmatchcase(candidate, candidate_pattern)
        for candidate_pattern in patterns
        for candidate in candidate_strings
    )


def _absolute(path: Path | str) -> str:
    return str(Path(path).resolve(strict=False))


def _relative_strings(path_text: str, bases: list[str]) -> list[str]:
    relatives: list[str] = []
    for base in bases:
        try:
            relative = os.path.relpath(path_text, base)
        except ValueError:
            continue
        if relative == ".." or relative.startswith(f"..{os.sep}"):
            continue
        relatives.append(relative.replace(os.sep, "/"))
    return relatives


def _project_base(registry: dict[str, Any] | None, slug: str | None) -> str | None:
    if not isinstance(registry, dict) or slug is None:
        return None
    project = (registry.get("projects") or {}).get(slug)
    if isinstance(project, dict) and isinstance(project.get("path"), str):
        return str(Path(project["path"]).resolve(strict=False))
    return None


def restricted_matcher(
    *,
    policy: dict[str, Any] | None = None,
    registry: dict[str, Any] | None = None,
) -> Callable[[Path | str], bool]:
    """Return a fast matcher for policy secret/local-only patterns."""
    snapshot = policy or load_policy()
    privacy = snapshot["privacy"]
    if privacy["default"] == "local-only":
        return lambda _path: True
    home_abs = _absolute(HOME)
    entries: list[tuple[str, list[str]]] = []
    global_patterns = [*privacy["secret_paths_extra"], *privacy["local_only_paths"]]
    if isinstance(registry, dict):
        for slug, project in (registry.get("projects") or {}).items():
            if not isinstance(project, dict):
                continue
            project_policy = privacy["projects"].get(slug) or {}
            project_patterns = list(project_policy.get("local_only_paths") or [])
            forced_local = project_policy.get("privacy_floor") == "local-only"
            if forced_local:
                project_patterns.append("**")
            if not project_patterns:
                continue
            base = str(Path(project["path"]).resolve(strict=False)) if isinstance(project.get("path"), str) else None
            if base is not None:
                entries.append((base, project_patterns))
    if not global_patterns and not entries:
        return lambda _path: False

    def matches(path: Path | str) -> bool:
        absolute = _absolute(path)
        if global_patterns:
            relatives = _relative_strings(absolute, [home_abs])
            for pattern in global_patterns:
                if _pattern_matches(pattern, absolute, relatives):
                    return True
        for base, patterns in entries:
            if absolute == base or absolute.startswith(base + os.sep):
                relatives = [os.path.relpath(absolute, base).replace(os.sep, "/")]
                for pattern in patterns:
                    if _pattern_matches(pattern, absolute, relatives):
                        return True
        return False

    return matches


def is_secret_path(path: Path | str, *, policy: dict[str, Any] | None = None) -> bool:
    snapshot = policy or load_policy()
    try:
        if is_secret_like(Path(path)):
            return True
    except OSError:
        pass
    patterns = snapshot["privacy"]["secret_paths_extra"]
    if not patterns:
        return False
    absolute = _absolute(path)
    relatives = _relative_strings(absolute, [_absolute(HOME)])
    return any(_pattern_matches(pattern, absolute, relatives) for pattern in patterns)


def is_local_only_path(
    path: Path | str,
    *,
    project: str | None = None,
    registry: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
) -> bool:
    snapshot = policy or load_policy()
    absolute = _absolute(path)
    home_base = _absolute(HOME)
    relatives = _relative_strings(absolute, [home_base])
    if snapshot["privacy"]["default"] == "local-only":
        return True
    for pattern in snapshot["privacy"]["local_only_paths"]:
        if _pattern_matches(pattern, absolute, relatives):
            return True
    slug = project if project is not None else find_project(path, registry)
    if slug is None:
        return False
    project_policy = snapshot["privacy"]["projects"].get(slug) or {}
    if project_policy.get("privacy_floor") == "local-only":
        return True
    base = _project_base(registry, slug)
    project_relatives: list[str] = []
    if base is not None and (absolute == base or absolute.startswith(base + os.sep)):
        project_relatives = [os.path.relpath(absolute, base).replace(os.sep, "/")]
    elif base is None:
        project_relatives = relatives
    for pattern in project_policy.get("local_only_paths") or []:
        if _pattern_matches(pattern, absolute, project_relatives):
            return True
    return False


def _policy_floor(path: Path | str, *, project: str | None, registry: dict[str, Any] | None, policy: dict[str, Any]) -> tuple[str, str | None]:
    privacy = policy["privacy"]
    slug = project if project is not None else find_project(path, registry)
    floor = privacy["default"]
    if slug is not None:
        project_policy = privacy["projects"].get(slug) or {}
        candidate = project_policy.get("privacy_floor", "normal")
        if PRIVACY_RANK[candidate] > PRIVACY_RANK[floor]:
            floor = candidate
    if is_local_only_path(path, project=slug, registry=registry, policy=policy):
        floor = "local-only"
    return floor, slug


def classify_path(
    path: Path | str,
    *,
    project: str | None = None,
    registry: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    snapshot = policy or load_policy()
    secret = is_secret_path(path, policy=snapshot)
    floor, slug = _policy_floor(path, project=project, registry=registry, policy=snapshot)
    return {
        "privacy": floor,
        "floor": floor,
        "source": "policy" if PRIVACY_RANK[floor] > PRIVACY_RANK["normal"] else "default",
        "secret": secret,
        "local_only": floor == "local-only",
        "project": slug,
    }


def validate_privacy_hint(value: Any) -> str | None:
    if value is None:
        return None
    if value not in PRIVACY_LEVELS:
        raise DenboxError("privacy must be one of normal, private, rights-controlled, or local-only")
    return value


def effective_privacy(
    path: Path | str,
    requested: str | None = None,
    *,
    project: str | None = None,
    registry: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Return ``(effective_privacy, privacy_source)``.

    Caller hints may tighten classification but can never lower a policy floor
    or local-only path classification.
    """
    snapshot = policy or load_policy()
    hint = validate_privacy_hint(requested)
    floor, _slug = _policy_floor(path, project=project, registry=registry, policy=snapshot)
    requested_level = hint or "normal"
    if PRIVACY_RANK[requested_level] > PRIVACY_RANK[floor]:
        return requested_level, "caller"
    if PRIVACY_RANK[floor] > PRIVACY_RANK["normal"]:
        return floor, "policy"
    return "normal", "default" if hint is None else "caller"


def registry_approval_rules(registry: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize owner registry approval hints (advisory T1)."""
    defaults: dict[str, Any] = {}
    projects: dict[str, Any] = {}
    errors: list[str] = []
    if not isinstance(registry, dict):
        return {"defaults": defaults, "projects": projects, "errors": errors}

    def normalize(scope: str, raw: Any) -> dict[str, Any]:
        normalized: dict[str, Any] = {}
        if raw is None:
            return normalized
        if not isinstance(raw, dict):
            errors.append(f"{scope} approvals must be a mapping")
            return normalized
        for key, value in raw.items():
            mapped_action = REGISTRY_APPROVAL_ACTION_MAP.get(key)
            mapped_mode = REGISTRY_APPROVAL_VALUE_MODES.get(value) if isinstance(value, str) else None
            valid = mapped_mode is not None
            if not valid:
                errors.append(f"{scope} approval {key} has an invalid value")
            normalized[str(key)] = {
                "raw": value,
                "mapped_action": mapped_action,
                "mapped_mode": mapped_mode,
                "valid": valid,
            }
        return normalized

    defaults = normalize("registry defaults", registry.get("approval_defaults"))
    for slug, project in (registry.get("projects") or {}).items():
        if not isinstance(project, dict):
            continue
        rules = normalize(f"project {slug}", project.get("approvals"))
        if rules:
            projects[slug] = rules
    return {"defaults": defaults, "projects": projects, "errors": errors}


def approval_mode(
    action: str,
    *,
    project: str | None = None,
    registry: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
) -> str:
    if action not in APPROVAL_ACTIONS:
        raise DenboxError(f"unknown policy approval action: {action}")
    snapshot = policy or load_policy()
    configured = snapshot["approval_modes"].get(action)
    if configured is not None:
        return configured
    if snapshot["mode"] != "managed":
        return "guardrail"
    rules = registry_approval_rules(registry)
    for scope in (
        rules["projects"].get(project or "", {}),
        rules["defaults"],
    ):
        matches = [
            item
            for item in scope.values()
            if item.get("mapped_action") == action
        ]
        if matches:
            if any(not item.get("valid") or not item.get("mapped_mode") for item in matches):
                return "deny"
            modes = {item["mapped_mode"] for item in matches}
            for restrictive in ("deny", "grant", "guardrail"):
                if restrictive in modes:
                    return restrictive
            return "deny"
    return "grant" if action in BROKER_BACKED_APPROVAL_ACTIONS else "deny"


def public_snapshot(
    registry: dict[str, Any] | None = None,
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    snapshot = policy or load_policy()
    rules = registry_approval_rules(registry)
    privacy = snapshot["privacy"]
    return {
        "schema_version": snapshot["schema_version"],
        "mode": snapshot["mode"],
        "source": snapshot["source"],
        "path": snapshot["path"],
        "sha256": snapshot["sha256"],
        "trusted_root_owned": snapshot.get("trusted_root_owned"),
        "privacy": {
            "default": privacy["default"],
            "projects": copy.deepcopy(privacy["projects"]),
            "local_only_path_count": len(privacy["local_only_paths"]),
            "secret_paths_extra_count": len(privacy["secret_paths_extra"]),
        },
        "approval_modes": {
            action: approval_mode(action, registry=registry, policy=snapshot)
            for action in APPROVAL_ACTIONS
        },
        "registry_approval_rules": rules,
        "shell_boundary": dict(SHELL_BOUNDARY),
        "grants": {
            "broker_privileged_actions": list(BROKER_PRIVILEGED_ACTIONS),
            "broker_backed_owner_actions": list(BROKER_BACKED_APPROVAL_ACTIONS),
            "owner_forwarded_fields": ["grant_id"],
            "grant_store": "root-minted broker grant files (denbox.broker-grant.v1); consumed by the root broker",
            "owner_verified": False,
            "broker_interface": {
                "privileged_request_actions": ["maintenance_apply", "maintenance_inspect(backup_verify)"],
                "grant_consumed_by": "root-broker",
                "caller_boolean_is_owner_verification": False,
            },
            "owner_side_grant_mode": (
                "fail_closed: broker consumes grants only for privileged host actions; "
                "owner-executed gated actions support guardrail or deny"
            ),
            "mcp_mint_tool": None,
            "broker_default_policy": (
                "absent /etc/denbox/broker-policy.yaml requires a root-minted grant for "
                "privileged actions; the host owner may explicitly opt in to allow in that "
                "root-owned policy file"
            ),
            "socket_group_is_authorization": False,
        },
    }


def validate_grant_id(value: Any, *, action: str | None = None) -> str:
    if not isinstance(value, str) or not value:
        label = f" for {action}" if action else ""
        raise DenboxError(
            f"a root-minted grant_id is required{label} under the active workstation policy"
        )
    if len(value) > 80 or not all(
        character.isalnum() or character in "._-" for character in value
    ) or not value[0].isalnum():
        raise DenboxError("grant_id must contain only letters, digits, dot, underscore, or hyphen")
    return value


def valid_approval_record(record: Any, action: str) -> bool:
    return (
        isinstance(record, dict)
        and record.get("action") == action
        and record.get("mode") in APPROVAL_MODES
        and isinstance(record.get("basis"), str)
    )
