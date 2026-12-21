# Desktop Commander Local Adapter

Status: accepted optional local-only capability module for Denbox v3

Pinned dependency: `@wonderwhy-er/desktop-commander@0.3.7` (upgraded from 0.2.47 on 2026-12-21; transitive zip-parser, UUID and glob advisories remediated with reviewed lockfile overrides on 2026-12-21)

## Decision

Denbox adopts only the open-source **local** Desktop Commander `read_file`
implementation for explicit rich-document and image inspection. It does not use
Desktop Commander's hosted relay, device OAuth, Supabase call/result storage,
Remote Device process, terminal/process manager, mutation/configuration tools,
onboarding, or telemetry.

The authoritative architecture remains:

```text
ChatGPT transport
  -> Denbox v3 gateway
  -> owner daemon
  -> /home/owner
```

Denbox continues to own terminals, durable jobs, ordinary files, Git, browser
automation, Pencil, Codex agents, administration, project orientation, backup,
and external-action boundaries.

## Public capability

No new MCP tool is added. The existing read-only `files_inspect` tool supports:

```text
operation = rich_read
```

The owner daemon validates and resolves the local path before invoking the
adapter. The accepted suffixes are:

```text
.pdf .docx .xlsx .xlsm
.png .jpg .jpeg .gif .webp .bmp
```

Ordinary text and arbitrary binary reads remain on Denbox's smaller native file
reader. Legacy `.xls` is intentionally not promised because the upstream
handler uses ExcelJS's XLSX parser.

Accepted optional parameters are:

- `start` — non-negative upstream row/line offset;
- `length` — 1 through 5,000;
- `sheet` and `range` — bounded spreadsheet selectors;
- `timeout` — 1 through 600 seconds.

URL reads and arbitrary upstream options are not exposed. No Desktop Commander
shell, process, file-write, configuration, feedback, prompt, or remote-device
tool is reachable through the Denbox gateway.

## Host prerequisite: Node.js

Desktop Commander 0.3.7 declares Node.js `>=22.12.0`; Linux acceptance used
`v22.23.4`. The adapter requires a validated `node` executable in one of its
root-owned, non-group/other-writable system PATH directories
(`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`,
`/bin`). Install Node.js system-wide there; a per-user install under
`/home/owner` is rejected by validation.

`desktop_commander.health()` reports `node_available` and `node_executable`, and
the adapter wrapper requires the validated executable to be supplied as
`DENBOX_DESKTOP_COMMANDER_NODE`. On macOS, `/usr/bin/node` is normally absent
and Homebrew paths may be user-owned, so the Desktop Commander stdio and
installed-layout smokes are **Linux-host acceptance checks**; the portable
Python quickstart does not require Node.js.

## Process and state isolation

Every rich read receives a new private `0700` HOME below:

```text
/home/owner/.local/state/denbox-v3/desktop-commander/call-*
```

The call HOME contains private XDG config/state/cache/runtime, temp, npm-cache,
and Desktop Commander configuration directories. It is deleted when the call
ends. Stale call homes older than one hour are removed on the next call.

The child receives a minimal allowlisted environment, not the owner's ambient shell
environment. It does not inherit provider credentials, `NODE_OPTIONS`, user XDG
paths, shell history, SSH agent state, or arbitrary dotfile settings. The child
uses:

- only validated root-owned system executable directories on `PATH`;
- a validated root-owned `node` executable passed as
  `DENBOX_DESKTOP_COMMANDER_NODE`;
- `HISTFILE=/dev/null`;
- call-local XDG, temp, and npm paths;
- `DESKTOP_COMMANDER_DISABLE_TELEMETRY=1` (the upstream hard kill-switch);
- onboarding disabled in both config and CLI;
- a closed loopback HTTP/HTTPS proxy;
- `NO_PROXY` limited to localhost.

`DC_REMOTE_DEVICE` is not set. The wrapper refuses to launch unless the owner
adapter supplies an explicit disposable HOME and validated Node path. No
connection is made to `mcp.desktopcommander.app` or Supabase. Desktop Commander
0.3.7 also attempts background feature-flag retrieval and a Chrome availability
check after MCP initialization, as 0.2.47 did; both are constrained by the
forced closed loopback proxy (`NODE_USE_ENV_PROXY=1`) and produce no successful
external fetch in the reviewed environment.

Calls are serialized with a cross-process lock, and the caller's timeout covers
both lock contention and the local stdio MCP operation. Desktop Commander is
not a persistent daemon and is not part of Denbox's transport or critical
startup path.

Desktop Commander 0.3.7 starts lazy document-package preload after MCP
`initialize`; a first `read_file` can therefore receive the explicit upstream
error `Desktop Commander is still loading its DOCX support ... Try again in a
few seconds.` (or the equivalent PDF/Excel message). The adapter handles only
that explicit error response by retrying the same read-only `read_file` call
in the same live stdio process, bounded to 100 attempts with 50 ms between
attempts (about 5 seconds of waiting). It never launches a new process for the
retry, never retries ordinary errors, and never replays a mutating tool call;
if preload is still pending after the bounded window, the last explicit error
response is returned unchanged. Tests cover success after loading, bounded
exhaustion, non-loading errors, and refusal to retry non-read tools.

## Configuration authority

One committed template is authoritative:

```text
integrations/desktop-commander/config.json
```

Both bootstrap and every call validate the entire committed template by hash and
exact JSON content. Missing, extra, or drifted fields are rejected. The
reviewed template includes:

- `allowedDirectories: ["/home/owner"]` in the committed template; the adapter
  substitutes the effective owner HOME at call time;
- `blockedCommands` exactly as committed;
- `telemetryEnabled: false`;
- `fileWriteLineLimit: 1000` and `fileReadLineLimit: 5000`;
- onboarding disabled, with `sawOnboardingPage: true`;
- `/bin/bash` as the configured shell;
- exact version `0.3.7`.

An invalid or missing template marks the optional adapter degraded; it does not
prevent the Denbox owner or gateway from starting.

## Output and logging bounds

Denbox normalizes the upstream response before it reaches the gateway:

- text is capped at 12 MiB;
- only the first eligible image, up to 8 MiB decoded, is inlined;
- image SHA-256 and byte metadata remain in structured output;
- upstream structured content is omitted rather than trusted or duplicated;
- the normalized adapter response is capped at 24 MiB;
- the owner-to-gateway Unix reader remains bounded at 32 MiB;
- image base64 appears only in MCP `ImageContent`, not in text or
  `structuredContent`.

Upstream tool-call history, arguments, result history, feature flags, caches,
and configuration live only in the disposable call HOME and are deleted after
the call. Adapter stderr is the only durable adapter log surface; Denbox writes
one private `0600` log per call below
`/home/owner/.local/state/denbox-v3/desktop-commander/logs/`. Logs are trimmed to
64 KiB after normal completion. If the owner process is interrupted mid-call, a
larger partial log may remain until the next stale-prune pass.

## Bootstrap and installed-tree proof

The exact dependency graph is committed in:

```text
integrations/desktop-commander/package.json
integrations/desktop-commander/package-lock.json
```

For a source checkout on a Linux host with a validated system Node.js:

```bash
./scripts/bootstrap-desktop-commander.sh
./scripts/smoke-desktop-commander.py
```

The bootstrap uses `npm ci --ignore-scripts --no-audit --no-fund`, verifies the
exact package and safe config, and never enrolls a remote device.

The installer stages the package files, safe config, wrapper, bootstrap, and
smoke script inside the installed layout. Prove that separate path with:

```bash
./scripts/smoke-installed-desktop-commander.sh
```

That staged smoke verifies the copied layout and bootstrap inside the staged
tree, then imports the staged Python modules through the source checkout virtual
environment. It does not claim that this repository's installer produces a
standalone staged Python runtime.

Reproduce the entire unit, stdio, staged-layout, and public MCP evidence chain
with:

```bash
./scripts/verify-acceptance.sh
```

Bootstrapping a source checkout does not claim to populate a future `/opt`
runtime; the audited installer must run the bootstrap copied inside that
installed tree.

## Dependency boundary

The lockfile was upgraded from 0.2.47 to 0.3.7 after source review of the
published package tarball, a regenerated lockfile audit, and behavioral stdio
smokes. Review notes for 0.3.7:

- config path remains `~/.claude-server-commander/config.json`, `--no-onboarding`
  remains supported, and the reviewed config fields remain compatible;
- the package exposes more tools upstream, but Denbox continues to expose only
  `read_file` through the owner adapter;
- the npm postinstall script was not executed; `npm ci --ignore-scripts` was
  used and `read_file` PNG/DOCX calls succeeded under Node 22.23.4 with a
  disposable HOME, closed loopback proxy and the committed config fields.

`npm audit --omit=dev --package-lock-only` at acceptance and 2026-12-21
remediation:

- **0.2.47 (historical):** 59 vulnerabilities — 2 critical (`cross-spawn`,
  `proxy-addr`), 45 high, 12 moderate.
- **0.3.7 (2026-12-21, fresh lockfile):** 10 vulnerabilities — 0 critical, 4
  high, 6 moderate:
  - high: `exceljs` and `unzipper` (Zip Slip arbitrary file write; the write
    path is not exposed by the read-only adapter), `zod <4.6.6` (memory
    exhaustion while validating oversized constrained collections; the owner
    validates and bounds rich-read arguments), and the direct
    `@wonderwhy-er/desktop-commander` package flagged through those transitive
    dependencies;
  - moderate: `archiver`, `archiver-utils`, `glob`, `rimraf`, `uuid`,
    `zip-stream`.
- **0.3.7 with reviewed overrides (2026-12-21): 2 vulnerabilities — 0 critical,
  2 high, 0 moderate.** `package.json` overrides pin `unzipper` 0.12.5 (fixes
  GHSA-2756-j7rr-9464 and removes the `fstream`/`rimraf` chain), `uuid` 11.1.1
  (fixes GHSA-w5hq-g745-h8pq), and nested `glob` 15.0.9 under `archiver-utils`
  2.1.0 and `zip-stream` 4.1.1's `archiver-utils` 3.0.4 (fixes
  GHSA-c6wh-w8c3-cv3g and clears `archiver`, `archiver-utils`, `glob` and
  `zip-stream`). The direct `glob` dependency remains 14.0.9, above the
  advisory's `<=14.0.5` range. The remaining findings are `zod` 3.25.76
  (GHSA-mrhx-c7xc-m3w5, fixed only in `zod>=4.6.6`) and the direct
  `@wonderwhy-er/desktop-commander` package propagated through `zod`.
  - `zod` 3.25.76 is the fixed upstream 3.x line's end: no patched 3.x release
    exists, Desktop Commander 0.3.7 is the latest stable package (0.3.8-alpha
    and 0.3.9-alpha still declare `zod ^3.24.1`), and forcing `zod` 4.6.7 was
    tested and rejected: Desktop Commander's `zod-to-json-schema` conversion
    then emitted empty schemas for all tools, and MCP `list_tools` failed
    schema validation because `inputSchema.type` was missing.
  - The residual stays mitigated by the read-only `read_file`-only adapter
    surface and the owner's validated, bounded rich-read arguments. Revisit
    when upstream ships a zod 4-compatible release; do not silence the
    advisory or force an incompatible major.
  - Local compatibility evidence for the overrides under Node 22.23.4:
    `npm ci --ignore-scripts`, `npm ls`, `read_file` PNG/DOCX/XLSX calls with
    all 25 tool schemas intact, ExcelJS XLSX write/read roundtrip, and an
    `archiver` directory zip plus `unzipper.Open.file` smoke passed. The Linux
    acceptance gate must be rerun at the updated commit before release.

The adapter remains explicit, optional, local-only, proxy-constrained for
proxy-aware HTTP(S), and outside the critical path. It is not an OS-level
network sandbox and must not be invoked automatically on hostile documents.
Version changes and lockfile overrides require source review, behavioral
smokes, a new lockfile audit, and an updated acceptance receipt; `npm audit fix`
is not an accepted upgrade procedure.

## Rollback

1. Remove `rich_read` from `files_inspect` and owner dispatch.
2. Remove the adapter module, package files, config, wrapper, and smoke scripts.
3. Remove ignored adapter `node_modules` and private adapter state.
4. Restart only the v3 owner and gateway.

Core Denbox files, tmux sessions, jobs, browser, Pencil, Codex, Git and
existing host services remain unaffected.
