# Denbox

A Linux workstation an AI assistant can actually use as a computer.

Denbox runs a small MCP gateway on a Linux host and connects it to ChatGPT
over OpenAI's Secure MCP Tunnel. A chat works inside one place: registered
projects, persistent `tmux` terminals, durable jobs, file and Git tools,
browser inspection, frozen previews, and host health. Terminals and jobs live
under a separate host service so work can outlive a dropped chat; mutations
write receipts that a later conversation can recover.

**Alpha source reference, not a first-host installer.** This repository shows
how Denbox is built. It does not create accounts, groups, proxies, sockets,
tunnel credentials, or a verified release. Do not enable the example `systemd/`
units after running `scripts/install.sh`; the launchers require a verified
release selected by `/opt/denbox-v3/current`.

## Quickstart: inspect the gateway locally

From a macOS or Linux checkout with Python 3.12:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary cryptography -r requirements.txt
PYTHONPATH=src python -m denbox_v3.demo
PYTHONPATH=src:tests python -m unittest test_gateway test_adapter_home
```

Expect 27 tools, 8 resources and 41 passing tests. The demo runs the MCP
catalog in process: it starts no services, executes no commands, needs no
login, and does not contact ChatGPT or a tunnel.

`requirements.in` lists the direct Python pins; `requirements.txt` is the
hash-locked resolution (cryptography 51.0.1 on Linux, with a disclosed 48.0.1
fallback only for macOS x86_64 where newer wheels are unavailable and that
fallback retains three advisories fixed in 49.0.0/50.0.0+). `scripts/bootstrap.sh`
installs from the same file without upgrading pip. Optional Node integrations
are pinned separately in `integrations/desktop-commander/package-lock.json`
and `integrations/oracle/package-lock.json`.

## What is in this repository

- **MCP gateway and owner daemon.** The gateway publishes the 27-tool catalog
  on loopback; the owner daemon handles projects, files, Git, terminals, jobs,
  browser automation, optional design and agent surfaces, and host health.
- **Persistent terminals and durable jobs.** A separate tmux host service keeps
  sessions alive across gateway and owner restarts. Jobs support dependencies,
  duplicate-launch detection, bounded logs and completion-time artifact hashes.
- **Structured edits with receipts.** Existing files require `expected_sha256`,
  mutations use caller-chosen idempotency keys and write ahead-of-time operation
  receipts, and writer leases coordinate chats working in the same project.
- **Optional integrations, not installed here.** Browser inspection needs
  Playwright/`dev-browser` and Chrome; `rich_read` needs Node.js `>=22.12.0`
  from a validated root-owned system PATH plus the pinned Desktop Commander
  dependency; delegated agents need Codex, OpenCodex or Oracle (Oracle requires
  Node `>=24`); design tools need Pencil (`pen.dev`). None is installed by this
  repository.
- **Typed maintenance broker and workstation policy.** A root-owned daemon
  exposes service, package, configuration, backup and exact-release operations,
  checks peer credentials, audits every request and rejection, and authorizes
  privileged mutations from root-owned policy or root-minted grants. An optional
  root-owned `/etc/denbox/policy.yaml` controls structured privacy floors,
  local-only paths and approval modes.

The full design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Host
prerequisites, policy and grant administration, tunnel provisioning and
operational limits are in [docs/OPERATIONS.md](docs/OPERATIONS.md). Optional
integrations are covered in
[docs/DESKTOP_COMMANDER_LOCAL.md](docs/DESKTOP_COMMANDER_LOCAL.md),
[docs/AUTOREVIEW.md](docs/AUTOREVIEW.md) and
[docs/SKILL_DISCOVERY.md](docs/SKILL_DISCOVERY.md).

## Host prerequisites

The example units and scripts assume a dedicated Linux host; they are not
provisioned by this repository:

- Linux with systemd, Python 3.12, `tmux`, `git` and ripgrep (`/usr/bin/rg`
  is invoked directly for structured content search; if it is missing, that
  operation fails);
- an `owner` account with home `/home/owner`, a `chatgpt` account, a
  `chatgpt-mcp-access` group for the owner/gateway/tmux/tunnel/release
  boundary, and a `denbox-broker` group for broker socket reachability (the
  owner service receives `SupplementaryGroups=denbox-broker`; gateway, tmux
  and tunnel do not);
- `/usr/bin/python3` for the broker units; PyYAML for that interpreter (for
  example the `python3-yaml` package) is needed only for YAML-formatted broker
  policy. JSON policy uses the standard library, and without PyYAML a YAML
  policy fails closed clearly;
- an egress proxy at `127.77.77.1:8888` matching the unit templates, or edited
  units for your network;
- optional: validated root-owned Node.js `>=22.12.0` (`v22.23.4` tested) on a
  safe system PATH for Desktop Commander; Chrome for browser automation; and
  external Codex, OpenCodex, Oracle or Pencil CLIs;
- tunnel setup arranged outside this repository: a Platform `tunnel_id`, a
  runtime API key with tunnel **Read** + **Use**, workspace association,
  `tunnel-client`, a profile, and the encrypted systemd credential. The
  [Secure MCP Tunnel guide](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)
  and `docs/OPERATIONS.md` describe the expected files.

The example units hardcode `owner`, `chatgpt`, `/home/owner`, `/opt/denbox-v3`
and the proxy address. `scripts/install.sh DESTDIR` is a non-privileged staging
helper only: it stages a runtime tree under `$DESTDIR/opt/denbox-v3/runtime`
plus host-layout copies, does not create accounts/groups/releases, and does not
run `sudo` or `systemctl`. The staged layout is not a runnable install.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DENBOX_OWNER_USER` | `owner` | Account that runs the owner daemon |
| `DENBOX_OWNER_HOME` | `/home/$DENBOX_OWNER_USER` | Canonical home; structured tools stay beneath it |
| `DENBOX_GATEWAY_USER` | `chatgpt` | Account allowed to talk to the owner socket |
| `DENBOX_REPO_ROOT` | `$HOME/Projects/active/Denbox` | This checkout |
| `DENBOX_REGISTRY` | `$DENBOX_REPO_ROOT/config/projects.yaml` | Project registry |
| `DENBOX_V3_STATE_ROOT` | `$HOME/.local/state/denbox-v3` | Durable state |
| `DENBOX_PROXY` | `http://127.77.77.1:8888` | Egress proxy for owner commands |

Policy and broker paths have fixed root-owned defaults: `/etc/denbox/policy.yaml`,
`/etc/denbox/broker-policy.yaml` and `/var/lib/denbox/grants`. The
`DENBOX_POLICY_PATH`, `DENBOX_BROKER_POLICY` and `DENBOX_BROKER_GRANTS_DIR`
overrides are for administrative or test setups, not service units.

## Security and trust boundary

Denbox is designed for one trusted owner on one Linux workstation. Read
[docs/OPERATIONS.md](docs/OPERATIONS.md) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before enabling anything.

- **Tunnel-only transport.** The gateway listens on `127.0.0.1:8775` and has no
  login of its own; anyone who can reach loopback can call its tools. Never
  expose it. The Secure MCP Tunnel is the only documented remote path, and the
  tunnel carries directory listings, file contents, command output, screenshots
  and logs to the ChatGPT client.
- **Owner shell authority.** The owner daemon runs with the `owner` account's
  shell privileges. Structured privacy floors, secret-path and local-only
  filters cover structured file, preview, export and design tools (and filtered
  listings/searches); they do not cover shell, terminals, jobs, browser
  scripts, Desktop Commander or structured Git diff/log output.
- **Approvals are caller assertions by default.** `approved`, `privacy` and
  similar MCP arguments are recorded guardrail inputs, not verified human
  consent. Root-owned `/etc/denbox/policy.yaml` can enforce privacy floors and
  `guardrail`, `grant` or `deny` approval modes; invalid policy fails closed.
- **Root broker.** The broker verifies peer credentials (root and owner UIDs)
  and audits requests and rejections. Same-UID owner children can reach the
  socket; group membership is reachability, not authorization. Privileged
  actions require root-owned policy or root-minted grants; without a policy
  file, the default requires a grant for every privileged action. Grants are
  minted out of band as root, consumed durably before execution, and not
  restored after failure.
- **Desktop Commander.** The optional read-only adapter uses a committed,
  hash-validated template with `allowedDirectories` rooted at the owner home
  and its committed `blockedCommands` list, with telemetry and hosted relay
  disabled. It is a guardrail, not an OS sandbox, and runs as the owner account
  with a validated root-owned Node.js `>=22.12.0` executable. Its pinned 0.3.7
  lockfile uses reviewed overrides for `unzipper`, `uuid` and nested `glob`,
  leaving one documented high-severity `zod` advisory that cannot be fixed
  without an upstream compatible release; see
  [docs/DESKTOP_COMMANDER_LOCAL.md](docs/DESKTOP_COMMANDER_LOCAL.md).
- **systemd templates.** The units apply `ProtectSystem=strict`,
  `NoNewPrivileges=yes`, memory/task limits and, on gateway/tunnel/broker only,
  `IPAddressDeny=any`; owner and tmux rely on your firewall. The broker
  deliberately runs with `ProtectSystem=false` and `ProtectHome=yes` to perform
  privileged host operations. Review all units before installing.

## Status and verification

Alpha (`3.0.0-alpha.24`), built for one machine and one person. The Linux host
suite and Desktop Commander smokes passed on a disposable Ubuntu 24.04 host:
all 365 tests passed twice, `scripts/verify.sh` and
`scripts/verify-acceptance.sh` exited 0, `systemd-analyze verify` passed all 11
rewritten units, and fresh-process Desktop Commander DOCX smoke passed 10/10.
The dependency-remediation follow-up updates the Desktop Commander lockfile
overrides, notices/docs and packaging assertions; the same Linux gate must be
rerun at that commit before release. Live systemd installation/enabling, the
release-builder/install-proof flow and live `tunnel-client`/Platform/ChatGPT
provisioning remain unverified.

The portable quickstart above is the supported first run. The host-specific
suite needs an isolated Linux machine with Python 3.12, `tmux`, an `owner`
login, a `chatgpt` account and both groups. It expects a checkout at
`/home/owner/Projects/active/Denbox` with the example registry:

```sh
PYTHONPATH=src DENBOX_V3_STATE_ROOT=$(mktemp -d) .venv/bin/python -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
