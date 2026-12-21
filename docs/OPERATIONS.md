# Denbox v3 operations guide

Denbox v3 is the versioned control plane for an owner's AI workstation.

```text
ChatGPT
  ↓ OpenAI Secure MCP Tunnel
loopback MCP gateway (127.0.0.1:8775)
  ↓ Unix socket
owner daemon
  ↓
/home/owner (projects, terminals, jobs, state)
```

The OpenAI Secure MCP Tunnel is the supported transport. The gateway has no
login of its own and listens only on loopback; do not expose it or add another
remote path.

## Scope of this edition

**Alpha source reference, not a first-host installer.** This repository shows
how Denbox is built and how a verified release is meant to run. It does not
create accounts, groups, proxies, sockets, tunnel credentials, or a verified
release. Do not enable the example `systemd/` units after running
`scripts/install.sh`. The Linux host suite and Desktop Commander smokes passed
on a disposable Ubuntu 24.04 host for this release line; live systemd
installation/enabling, the release-builder/install-proof flow, and live tunnel
provisioning remain unverified (`3.0.0-alpha.24`).

The repository contains the gateway, owner daemon, root maintenance broker,
tmux host launcher, service units, bootstrap and smoke scripts, and tests.
Browser (`dev-browser`/Chrome), `rich_read` (Desktop Commander), delegated
agents (Codex, OpenCodex, Oracle) and Pencil require external tools that are
not shipped here.

## Host prerequisites

The example units and scripts assume:

| Requirement | Expected value / notes |
|---|---|
| OS and init | Dedicated Linux host with systemd; no first-host provisioning script is provided |
| Python | 3.12 (`pyproject.toml` allows 3.11+, checks here used 3.12.16) |
| Base tools | `tmux`, `git`, ripgrep (`/usr/bin/rg` is invoked directly for structured content search), a POSIX shell and standard GNU utilities |
| Accounts | `owner` with home `/home/owner`; `chatgpt` service account |
| Groups | `chatgpt-mcp-access` for the owner/gateway/tmux/tunnel/release boundary; `denbox-broker` for broker socket reachability only (owner service has `SupplementaryGroups=denbox-broker`; gateway, tmux and tunnel do not) |
| Broker Python | `/usr/bin/python3` with PyYAML (`python3-yaml`) only when broker policy is YAML; JSON broker policy works with the standard library, and a YAML policy without PyYAML fails closed with a clear error |
| Release paths | `/opt/denbox-v3/current` -> `/opt/denbox-v3/releases/<commit>`; staging under `/var/lib/denbox-v3-release-staging` |
| Network | Egress proxy at `127.77.77.1:8888` used by the unit templates; outbound HTTPS to OpenAI; no inbound internet |
| Tunnel | Platform `tunnel_id`, runtime API key, workspace association, `tunnel-client` binary, profile, encrypted credential (below) |
| Optional tools | Validated root-owned Node.js `>=22.12.0` (`v22.23.4` tested) on a safe system PATH for Desktop Commander; Chrome for browser automation; Codex/OpenCodex/Oracle/Pencil CLIs |

The units hardcode `owner`, `chatgpt`, `/home/owner`, `/opt/denbox-v3`, the
socket paths and the proxy address.

`scripts/install.sh DESTDIR` is a non-privileged deterministic staging helper
for installed-layout acceptance. It rejects an empty, relative or root-resolving
`DESTDIR` (including `/` and symlinks resolving to `/`) and refuses a
non-directory target before creating anything. It never writes outside that
canonical staging directory, invokes `sudo`, or invokes `systemctl`; it does
not create accounts, groups or releases. It stages a runtime tree under
`$DESTDIR/opt/denbox-v3/runtime` that mirrors the release layout: every
`src/denbox_v3/*.py` module (including `broker_peer.py`, `broker_policy.py`,
`policy.py`, `audit_log.py`, `operation_store.py` and the other runtime
modules), the UI HTML, `LICENSE`, `THIRD_PARTY_NOTICES.md`, docs, config,
examples, tests, Python and Node lockfiles, scripts and systemd units. It also
stages host-layout copies of the mapped launchers under
`$DESTDIR/usr/local/bin` and mapped units under
`$DESTDIR/etc/systemd/system`. Do not enable those staged units: the launchers
require a verified release selected by `/opt/denbox-v3/current`, and
`denbox-admin-broker.service` executes
`/opt/denbox-v3/current/src/denbox_v3/admin_broker.py`. Do not bypass release
checks by linking `runtime`.

`scripts/bootstrap.sh` selects Python `>=3.11`, creates `.venv`, and installs
the hash-locked requirements without upgrading pip. `requirements.in` lists
the direct pins; `requirements.txt` is the hash-locked universal resolution
(cryptography 51.0.1 on Linux, with a documented 48.0.1 compatibility pin for
macOS x86_64 that retains three disclosed advisories because newer cryptography
releases publish arm64-only macOS wheels). `pyproject.toml` plus `MANIFEST.in`
build an sdist and wheel:
runtime UI resources, docs, registry example, integration templates and helper
scripts install under `share/denbox` and are resolved from there when the
package is installed outside a source checkout. Direct Desktop Commander and
Oracle dependency graphs are locked in `integrations/desktop-commander/` (0.3.7
with reviewed lockfile overrides for `unzipper`, `uuid` and nested `glob`) and
`integrations/oracle/` (0.18.0).

`scripts/install-user-runtime.sh` manages the optional ChatGPT Pro Chrome
service. It requires a verified release at `/opt/denbox-v3/current`, execution
as the configured `owner` account (home derived from `DENBOX_OWNER_HOME` or the
account database) with an available `systemctl --user` bus, Chrome at
`/opt/google/chrome/chrome`, and a mounted user runtime directory. It preserves
the previous wrapper, user units and enable/active states, enables only the
idle timer, and restores that exact state if installation fails; the receipt
contains an executable rollback command. It is not a general-purpose installer.

## Verify locally

Follow the [README quickstart](../README.md#quickstart-inspect-the-gateway-locally).
It needs only Python 3.12 and network access to the package index. The demo
starts no services and contacts no tunnel.

`scripts/bootstrap.sh`, then `scripts/verify.sh`, runs the source checks on a
provisioned host: Python compilation of every runtime module, shell syntax,
the test suite, dependency lock/config-hash/Oracle checks, an inline MCP
catalog/preview smoke, and `systemd-analyze verify` when available.
`scripts/verify-acceptance.sh` adds the Desktop Commander smokes and staged
installation checks. Those checks passed on a disposable Ubuntu 24.04 host at
the baseline source snapshot: `scripts/verify.sh` and
`scripts/verify-acceptance.sh` exited 0, 365 tests passed twice,
`systemd-analyze verify` passed all 11 rewritten units, and Desktop Commander
smokes passed 10/10. The dependency-remediation follow-up requires the same
Linux gate rerun before release. Live systemd installation/enabling,
release-builder/install-proof execution and live tunnel provisioning remain
unverified.

## Components

| Path | Runs as | Role |
|---|---|---|
| `src/denbox_v3/gateway.py` | `chatgpt` | 27-tool MCP catalog on `127.0.0.1:8775/mcp`; validates input, shapes results. No project state, no provider credentials. |
| `src/denbox_v3/owner.py` | `owner` | Projects, files, Git, terminals, jobs, browser, agents, receipts, leases, workstation policy enforcement |
| `src/denbox_v3/policy.py` | `owner` | Optional root-owned workstation privacy and approval policy |
| `src/denbox_v3/admin_broker.py` | root | Typed maintenance: service control, packages, `write_config`, release install/rollback, backups, logs, firewall inspection, audited requests |
| `src/denbox_v3/broker_policy.py`, `broker_peer.py` | root | Root policy/grant authorization and Unix-socket peer credential checks for the broker |
| `src/denbox_v3/desktop_commander.py` | `owner` | Optional pinned local `rich_read` adapter |
| `scripts/denbox-v3-tmux-host` | `owner` | Separate tmux server for persistent terminals and jobs |
| `scripts/build-release.py`, `scripts/run-release-proof.py` | `owner` | Exact-release builder and commit-bound proof writer |
| `systemd/` | root | Example units, target and timer |
| `config/projects.yaml` | | Project registry; `approval_defaults`/`approvals` are read only in `managed` policy mode as advisory fail-closed rules |

Canonical files also include `scripts/bootstrap.sh` (Python runtime),
`scripts/bootstrap-desktop-commander.sh` and `scripts/desktop-commander-local`
(optional rich reads), `scripts/bootstrap-oracle.sh`, `scripts/verify.sh`
(source and unit checks), `scripts/verify-acceptance.sh` (Desktop Commander and
staged-layout acceptance floor), `scripts/smoke-*.py` (live and source smokes),
release launchers (`denbox-v3-owner-launcher`, `denbox-v3-gateway-launcher`),
backup helpers and `docs/ARCHITECTURE.md`, `docs/DESKTOP_COMMANDER_LOCAL.md`,
`docs/AUTOREVIEW.md`, `docs/SKILL_DISCOVERY.md`.

Generated views (`/home/owner/DENBOX.md` and
`/home/owner/Projects/projects.yaml`) are outputs of
`scripts/generate_index.py`; do not edit them as authorities.

## Tunnel provisioning (outside this repository)

Arrange these on the Platform and Linux host before enabling the example
tunnel unit; the repository creates none of them.

1. **Tunnel and runtime key.** Create a tunnel in Platform tunnel settings and
   a runtime API key whose principal has Tunnels **Read** + **Use**. Creating
   or editing tunnels needs **Read** + **Manage**; keep any admin API key
   separate from the long-lived daemon key.
2. **Workspace association.** Associate the tunnel with the target ChatGPT
   workspace, not only a Platform organization. A personal Platform
   organization does not appear automatically in every workspace.
3. **Client binary and network.** Install `tunnel-client` from Platform tunnel
   settings or the latest release at
   `/home/owner/.local/bin/tunnel-client`. It needs outbound HTTPS to
   `api.openai.com:443` (`mtls.api.openai.com:443` when control-plane mTLS is
   configured) and local reachability to `127.0.0.1:8775`. The example unit
   routes through the egress proxy at `127.77.77.1:8888` and allows only
   loopback plus that proxy address (`IPAddressDeny=any` with allow-lists).
   Do not expose the gateway with an inbound listener.
4. **Profile.** Create the named profile the unit expects:
   ```sh
   tunnel-client profiles samples list
   tunnel-client profiles add denbox-v3-openai \
     --sample sample_mcp_remote_no_auth \
     --tunnel-id <tunnel_id> \
     --mcp-server-url http://127.0.0.1:8775/mcp
   tunnel-client doctor --profile denbox-v3-openai --explain
   ```
   The unit sets `XDG_CONFIG_HOME=/home/owner/.config`, so profile lookup
   resolves `/home/owner/.config/tunnel-client/denbox-v3-openai.yaml`. Keep the
   runtime key out of the profile.
5. **Encrypted credential.** Provision the encrypted systemd credential
   `denbox-v3-openai-control-plane-api-key` with host systemd credential tools
   outside this repository. The unit loads it with `LoadCredentialEncrypted=`
   and passes it to the client as a `file:` reference. Never place a literal
   key in the unit, profile or repository.
6. **Startup gate and client.** The unit waits up to 30 seconds for the
   loopback gateway via `denbox-v3-wait-gateway` before starting the client
   with `tunnel-client run --profile denbox-v3-openai`. Keep the client running
   and healthy; the example unit restarts it on failure.
7. **ChatGPT.** In ChatGPT on the web, open **Plugins → Add custom MCP
   server**, choose **Connection: Tunnel**, select the associated tunnel,
   configure authentication, and create the plugin. Workspace permissions and
   Lockdown still apply.

The tunnel carries whatever a tool returns — directory listings, file
contents, command output, screenshots and logs — to the ChatGPT client.

## Host identities, service trust and same-UID reachability

The example units expect these identities, which this repository does not
create:

- **Maintenance broker:** `User=root`, `Group=denbox-broker`, runtime directory
  `/run/denbox-admin-broker` mode `0750`, socket `0660 root:denbox-broker`.
- **Owner service:** `User=owner`, `Group=chatgpt-mcp-access`,
  `SupplementaryGroups=denbox-broker`.
- **Gateway, tmux host and tunnel:** `chatgpt` or `owner` with primary group
  `chatgpt-mcp-access` only; they do not receive `denbox-broker`.

**Same-UID reachability is real and is not hidden.** Supplementary groups are
preserved across `execve`. Owner-service children (`shell_exec`, terminals,
jobs, browser scripts, Desktop Commander) inherit `denbox-broker`; dropping it
would require `CAP_SETGID`/`setgroups`, which this design deliberately does not
add. Unit `User=owner` processes and same-UID shells also pass the broker's
owner-UID peer check. Because no elevated capability or environment-secret
token is added to distinguish the daemon from same-UID shells, any same-UID
owner process that can reach the socket can:

- invoke read-only broker diagnostics (`overview`, `release_status`,
  `firewall`, `services`, `service_status`, `logs`, `audit_tail`);
- submit privileged requests (`backup_verify`, `service_action`,
  `daemon_reload`, `package_install`, `package_upgrade`, `write_config`,
  `release_install`, `release_rollback`), which are denied unless a root-owned
  policy allows them or a valid root-minted grant is presented.

The socket group is therefore **reachability, not authorization**. The trust
anchor is root-owned broker policy and root-minted grants; caller booleans and
inherited group membership are never authority.

- **Gateway.** Runs as `chatgpt`, binds loopback only and connects to the owner
  daemon's Unix socket. It does not join `denbox-broker` and does not connect to
  the maintenance broker.
- **Owner.** Runs as `owner` with the account's ordinary filesystem authority.
  An unrestricted owner shell can read anything `owner` can read. Structured
  tools apply the optional root-owned workstation policy; shell, Git diff/log,
  browser and Desktop Commander commands are not filtered by structured
  privacy, secret-path or local-only rules. `design_edit` requires non-secret
  input, output and preview paths inside the registered project, and blocks
  local-only inline design previews. State lives under
  `~/.local/state/denbox-v3` (operations, leases, agent approvals, logs,
  adapter homes). Writer leases are coordination, not access control, and
  owner-owned state and approval files can be edited by an owner-account shell.
- **Maintenance broker.** Runs as root on `/run/denbox-admin-broker/admin.sock`.
  It verifies Unix peer credentials (`SO_PEERCRED` on Linux, `getpeereid` on
  BSD/macOS, Darwin `LOCAL_PEERCRED` fallback) and accepts only root uid `0`
  and the configured owner uid. Identity or credential lookup failures fail
  closed. See the authorization, audit and configuration sections below for
  privileged-action requirements and `write_config` boundaries.
- **Systemd hardening.** The gateway, owner, tmux host and tunnel units use
  `ProtectSystem=strict` and `NoNewPrivileges=yes` with memory and task limits.
  Only the gateway, tunnel and broker units set `IPAddressDeny=any` with
  loopback/proxy allow-lists; owner and tmux egress depends on firewall and
  proxy configuration. The broker uses `ProtectSystem=false` and
  `ProtectHome=yes` and has no `NoNewPrivileges` setting. `DENBOX_PROXY` is
  advisory; a command can ignore it. No unit gains `CAP_SETGID` or other
  elevated capabilities.
- **Tmux and jobs.** Terminals and jobs run under the separate tmux service so
  they survive owner and gateway restarts. Short `shell_exec` calls clean up
  descendants on completion; use terminals or jobs for work that must stay
  alive. Temporary services require an expiry.

## Root broker policy, grants, audit, and retry semantics

### Policy

`/etc/denbox/broker-policy.yaml` (or `.json`) is the root-owned broker policy.
It must be a regular non-symlink file owned by uid 0, not group- or
world-writable, at most 256 KiB, with strict schema. **The example broker unit
runs `/usr/bin/python3` and does not assume PyYAML:** JSON text works with the
standard library on either extension, while YAML syntax requires PyYAML for
that interpreter (for example the host `python3-yaml` package). Without that
dependency a YAML-formatted policy fails closed with a clear "PyYAML is
unavailable" policy error; use JSON text or install the parser. JSON example:

```json
{
  "schema_version": 1,
  "default_mode": "grant",
  "actions": {"package_upgrade": "deny", "service_action": "allow"},
  "write_config": {
    "roots": ["/etc/systemd/system", "/etc/tinyproxy"],
    "modes": [420, 416, 384, 493]
  }
}
```

(The numeric modes are `0644`, `0640`, `0600`, `0755`; YAML accepts `0644`
style values when parsed with PyYAML.) The schema is:

- `schema_version: 1` (required);
- `default_mode`: `allow`, `grant` or `deny`; defaults to **`grant`** when
  omitted;
- `actions`: optional per-action override mapping for the privileged actions
  `backup_verify`, `service_action`, `daemon_reload`, `package_install`,
  `package_upgrade`, `write_config`, `release_install`, `release_rollback`, each
  `allow`, `grant` or `deny`;
- `write_config`: optional `roots` (1-32 normalized absolute directories) and
  `modes` (non-empty subset of `0644`, `0640`, `0600`, `0755`).

Unknown keys, actions or modes reject the whole policy. **Absent policy is not
allow-all:** the built-in default mode is `grant`, so privileged mutations
require a root-minted grant. A trusted host owner explicitly opts into broader
access by writing `default_mode: allow` or per-action `allow` in the root-owned
file, and can narrow with `deny`. A present but invalid/untrusted policy fails
closed for privileged actions while read-only diagnostics still work. Caller
booleans such as `approved` are never read as authority. `DENBOX_BROKER_POLICY`
is an administrative/test override; the example service unit does not set it.

`write_config` defaults to `/etc/systemd/system` and `/etc/tinyproxy` (the
previous `/etc/cron.d`, `/opt/denbox-v3` and `/usr/local/bin` roots are gone
unless a root policy explicitly adds them). Hard-coded denied paths (shadow,
gshadow, sudoers, ssh, root, home, cloudflared) always win. Paths must be
normalized absolute paths strictly beneath a configured root, with no symlink
in any existing component or at the target; existing files require
`expected_sha256` and are backed up under root-only `/var/backups/denbox-owner`;
content is redacted in audit records.

### Root-minted grants

`/var/lib/denbox/grants` must be a real `root:root` directory with mode `0700`.
Grant files are `<grant_id>.json`, regular non-symlink files owned by uid 0
with no group/other permissions (`0600`), at most 64 KiB, schema
`denbox.broker-grant.v1`:

- required: `schema`, `grant_id` (letters, digits, `.`, `_`, `-`, up to 80),
  `action` (one privileged action);
- optional `constraints`: exact-JSON match on fields `service`, `verb`,
  `packages`, `path`, `commit`, `target_commit`, `expected_current`,
  `running_build`; each constrained field must be present in the request;
- optional `issued_at`, tz-aware `expires_at`; `max_uses` (default 1, bounded
  10,000); `used` (default 0); optional `used_at`.

Grants are minted only out of band as root through
`denbox_v3.broker_policy.mint_grant` (it refuses overwrite and creates a `0600`
file in the `0700` directory). No MCP tool or broker action mints a grant. No
owner-side CLI wrapper is shipped in this edition; a root administrator can
mint one with the installed release, for example:

```sh
PYTHONPATH=/opt/denbox-v3/current/src /usr/bin/python3 -c \
  'from denbox_v3.broker_policy import mint_grant; print(mint_grant({"grant_id": "cfg-20261221-1", "action": "write_config", "constraints": {"path": "/etc/systemd/system/example.service"}, "expires_at": "2026-12-21T23:59:59Z"}))'
```

A `deny` policy refuses even with a valid grant; `allow` ignores a stray
`grant_id`. Grant consumption runs under an exclusive `flock` on
`<grants>/.lock`, checks action, constraints, expiry and remaining uses, then
writes `used`/`used_at` via atomic temp+replace with file and directory fsync
**before** action execution.

**Retry semantics.** A grant use is not restored if the action fails, raises,
or its post-action audit write fails; a failed privileged attempt therefore
requires a fresh root-minted grant. On the owner side, operation idempotency
keys remain bound to the first exact request including failed attempts; a
same-key replay returns the stored receipt without re-executing, so a genuine
retry after failure needs both a fresh root grant and a fresh idempotency key,
after inspecting target state. The broker opens the audit stream before
consuming a grant, so an unavailable audit log refuses the action without
burning the grant.

### Audit

Every request reaching broker dispatch appends exactly one JSONL record to
`/var/log/denbox-owner-admin.jsonl` (administrative/test override
`DENBOX_ADMIN_AUDIT`): timestamp, action, redacted request (config `content`
replaced by `content_bytes` and `content_sha256`), result summary, `ok`, peer
`{uid,gid,pid}`, and `authorization` `{decision,mode,policy_sha256,grant_id,reason}`.
Rejections before dispatch (missing/invalid peer identity, unauthorized uid,
empty/oversized request, invalid JSON or non-object) are also audited with
peer identity. The log rotates to `<audit>.1` at 8 MiB; `audit_tail` uses a
bounded reverse reader (16 MiB default tail window, discarding any partial
leading record). Privileged actions fail closed if the audit stream is
unavailable or symlinked; if the post-action record cannot be written, the
response is `AUDIT_WRITE_FAILED` and the action may already have happened.
Read-only and rejection audit writes are best effort so diagnostics still work
when log storage fails.

The broker `overview` response (reachable through `maintenance_inspect` with
`operation: "overview"`) includes a `broker_policy` summary with source,
status, error, SHA-256, default and per-action modes, write roots and modes.
`computer_overview` reports the owner policy snapshot and grants interface
details; the owner never verifies, mints or consumes a grant.

## Owner workstation policy, privacy and approvals

`/etc/denbox/policy.yaml` is the optional root-owned workstation policy. The
default path must be a real non-symlink file owned by uid 0, not group- or
world-writable. `DENBOX_POLICY_PATH` is an administrative/test override; the
example owner unit does not set it. Invalid or untrusted policy fails closed
for structured policy and approval checks. Without a policy file, built-in
workstation defaults preserve broad owner capabilities: `mode: workstation`,
all approval modes `guardrail`, privacy `default: normal`, and no local-only
extra paths.

```yaml
schema_version: 1
mode: workstation            # or managed
approval_modes:              # guardrail | grant | deny per action
  export_private: guardrail
  maintenance_apply: guardrail
  git_push: deny
privacy:
  default: normal            # normal | private | rights-controlled | local-only
  projects:
    demo:
      privacy_floor: private
      local_only_paths:
        - "drafts/**"
  local_only_paths:
    - "~/private/**"
  secret_paths_extra:
    - "**/*.kdbx"
```

Unknown keys/actions/levels reject the policy. `privacy` on MCP calls is an
optional caller hint that defaults to `normal` and can only raise
classification; effective privacy is computed server-side and policy floors,
project floors, global/project `local_only_paths` globs and
`secret_paths_extra` always win. Local-only material is refused by structured
`files_inspect` reads (`read`, `rich_read`), artifact export/preview, inline
browser screenshots and inline design previews, and filtered from structured
listings, filename/content search and design listings. Metadata-only artifact
requests return metadata without exporting content. Edits within local-only
paths remain allowed. Structured secret-like paths are rejected; `design_edit`
requires non-secret input, output and preview paths confined to the registered
project, and computes preview privacy from input/output/preview.

Enforcement is structured-tools-only. `shell_exec`, terminals, durable jobs,
browser scripts, Desktop Commander and structured Git diff/log output run as
the owner account with owner access and are not filtered by these privacy,
secret-path or local-only rules; `shell_exec` and `computer_overview` report
this boundary. Children inherit the owner service's supplementary groups,
including `denbox-broker` in the example units, and can reach the broker socket
as described above.

Approval modes:

- In default `workstation` mode, unconfigured actions are `guardrail`:
  caller-supplied `approved`, `approved_export` and similar flags are recorded
  as caller assertions (`basis: caller_assertion`, `owner_verified: false`,
  `enforced: false`), never verified owner consent.
- `deny` fails closed for the gated action.
- `managed` mode validates `approval_defaults`/`approvals` in
  `config/projects.yaml`; invalid or conflicting rules fail closed with the
  most restrictive mode winning. With no matching rule, `maintenance_apply`
  defaults to `grant` and other owner actions default to `deny`.
- `grant` for broker-backed `maintenance_apply` requires a valid-form
  `grant_id`; the owner records it and forwards it to the root broker, which
  validates and consumes the grant itself. `grant_id` is also forwarded for
  `maintenance_inspect` with `operation: "backup_verify"` only; stray grant ids
  on other read-only inspect operations are dropped.
- `grant` for owner-executed gated actions (`export_private`, `git_push`,
  `git_github_create`, `agent_start`, `terminal_cleanup`, `remote_access`)
  fails closed: the root broker consumes grants only for privileged host
  actions, so those actions support `guardrail` or `deny`. The owner daemon
  never verifies, mints or consumes a grant, and no MCP tool can mint one.

Delegated agents may be run only when the owner asks for one. Agent preparation
creates a 30-minute single-use `approval_id`; `agent_start` checks it plus
`approved=true` and the configured policy mode, and records hashes in durable
receipts. The same caller can prepare and start, and an owner-account shell can
edit owner-owned approval files, so guardrail mode is a recorded assertion, not
host-enforced human consent. External runner binaries are not shipped;
`read-only`, `workspace-write` and `host` (Codex `danger-full-access`) are
recorded in receipts with requested versus effective sandbox. Oracle runs are
browser-only and read-only under a pinned Node 24 runtime and dedicated
profile.

## Operation receipts, durability and retry semantics

Owner mutations other than `operation_status` create an ahead-of-time operation
receipt: metadata is written atomically with file and directory fsync and a
caller-chosen idempotency key plus request digest is recorded before the action
runs. Event records are useful history but not authoritative; event fsync is
opt-in through `DENBOX_V3_EVENT_FSYNC` to reduce write amplification while
receipt metadata remains fsynced. A derived summary index (base snapshot plus
journal) speeds `operation_status list` and operation health; metadata files
remain authoritative, and the owner rebuilds the index from metadata at every
startup after reconciling interrupted receipts. Each list or health read
rescans operation directory entries and reads metadata only for new
directories, so coarse filesystem timestamp granularity cannot hide a fresh
receipt.

On owner restart, receipts left `accepted` or `running` are reconciled to
`failed` with `recovery_required: true` and an instruction to inspect target
state before retrying. A same-key retry with the same request replays the
stored receipt and does not re-execute, even when the original failed; a
same-key request with different arguments is rejected. Use a fresh
idempotency key after a failure you intend to retry. Completed and failed
terminal receipts (and their idempotency keys) are pruned after a bounded
horizon: defaults are 30 days or 2,000 terminal entries (`DENBOX_V3_OPERATION_RETENTION_DAYS`,
`DENBOX_V3_OPERATION_RETENTION_MAX`), checked at most hourly after operations.
In-flight and `recovery_required` receipts are never pruned. Pruning deletes
the matching idempotency index entries, so an old key reused after pruning is
treated as new; do not rely on replay beyond the retention horizon.

Service, package and exact-release `maintenance_apply` calls start a durable
job and return its job ID; poll `job_status`/`operation_log` result for the
outcome. The owner operation receipt records the job start, while the worker
writes its own fsynced result receipt. The root broker's grant and audit
semantics govern the privileged attempt; inspect state before retrying a
failed or interrupted attempt.

## Exact releases and known gaps

The active services are meant to run from `/opt/denbox-v3/current`, an atomic
link to a verified release under `/opt/denbox-v3/releases/<commit>`. A release
is built only from a clean commit with two distinct passing verification and
acceptance proof jobs, a complete manifest and install receipt; rollback is
typed. Exact-release service and job environments set
`PYTHONDONTWRITEBYTECODE=1` so workers cannot write into the manifested tree.

In this edition (`3.0.0-alpha.24`):

- On a disposable Ubuntu 24.04 host, the Linux host suite (365 tests, passed
  twice), `scripts/verify.sh`, `scripts/verify-acceptance.sh`,
  `systemd-analyze verify` (all 11 rewritten units) and Desktop Commander
  smokes (10/10) passed for the baseline release source snapshot. The
  dependency-remediation follow-up changes the Desktop Commander lockfile
  overrides, notices/docs and packaging assertions; the same Linux gate must be
  rerun at that commit before release. Live systemd
  installation/enabling, executing the release-builder/proof/install flow, and
  live `tunnel-client`/Platform/ChatGPT provisioning remain unverified; treat
  live deployment as unverified until checked on a disposable Linux host.
- `scripts/verify.sh`, packaging tests and staged-layout checks verify all
  runtime modules and the broker contract, but host acceptance remains the
  gate above.
- No live `tunnel-client`, Platform tunnel, encrypted credential or ChatGPT
  plugin provisioning is exercised here; commands follow the captured client
  documentation.
- Desktop Commander rich reads are optional and require a validated root-owned
  Node.js `>=22.12.0` on a safe system PATH; `health()` reports
  `node_available`/`node_executable` and the wrapper requires the adapter to
  pass the validated executable. Its 0.3.7 lockfile audit on 2026-12-21
  originally reported 10 advisories (0 critical, 4 high, 6 moderate); reviewed
  overrides pin `unzipper` 0.12.5, `uuid` 11.1.1 and nested `glob` 15.0.9,
  clearing 8 findings including `exceljs`, `unzipper`, `archiver`,
  `archiver-utils`, `zip-stream`, `rimraf` and `glob`. Two high findings remain:
  `zod` 3.25.76 (GHSA-mrhx-c7xc-m3w5, fixed only in `zod>=4.6.6`) and the
  direct package propagated through `zod`. Forcing `zod` 4.6.7 was tested and
  rejected because it empties Desktop Commander's MCP tool input schemas; the
  read-only adapter exposes only `read_file` and bounds rich-read arguments.
  See [DESKTOP_COMMANDER_LOCAL.md](DESKTOP_COMMANDER_LOCAL.md).
- macOS x86_64 uses the documented cryptography 48.0.1 compatibility pin,
  which retains three advisories fixed in 49.0.0/50.0.0+ because newer
  cryptography releases publish arm64-only macOS wheels; the Linux target pin
  is 51.0.1 and is clean. The optional Oracle 0.18.0 lockfile had 0 advisories
  at the 2026-12-21 snapshot but declares Node `>=24`; runtime compatibility
  beyond `--version` is untested.
- Root broker policy and grants have no shipped CLI wrapper; root administrators
  edit `/etc/denbox/broker-policy.yaml` and mint grants through
  `broker_policy.mint_grant`. No first-host installer, account/group creation,
  tunnel profile creation or secret provisioning is provided.
- `config/projects.yaml` approval entries are only evaluated in `managed`
  owner policy mode; they remain advisory metadata otherwise.

## Approval boundaries

Local implementation and testing are routine. The following require separate
explicit owner approval: GitHub repository creation, remote push, public
deployment, DNS/provider/database changes, credential or identity changes,
irreversible deletion, production actions, and any change to the Secure MCP
Tunnel transport. In this edition, host maintenance through the broker is
independently authorized by root-owned policy or root-minted grants, while
owner-executed gated actions enforce policy `deny`, fail closed on `grant`, or
record caller assertions in `guardrail` mode; caller-supplied booleans are not
verified out-of-band consent. See above.
