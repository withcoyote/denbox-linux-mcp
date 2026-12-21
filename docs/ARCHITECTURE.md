# Denbox v3 Architecture

Status: reference architecture, not a deployment receipt

Updated: 2026-12-21

This document describes the target design and the current alpha
(`3.0.0-alpha.24`). Where this edition falls short, the limitation is stated in
place; see [OPERATIONS.md](OPERATIONS.md) for prerequisites and known gaps.

## Decision

Denbox v3 presents one logical computer to ChatGPT:

- `/home/owner` is the canonical home.
- `/home/owner/Projects` is the canonical project hierarchy.
- Persistent terminals are the universal fallback for normal workstation work.
- Structured tools remain where they improve safety, media handling,
  recoverability, observability, or credential isolation.
- The `chatgpt` Linux identity is a low-privilege network gateway and does
  not own a repository, worktree, design, or artifact hierarchy.

The desired working model is:

```text
ChatGPT
  │ OpenAI Secure MCP Tunnel
  ▼
low-privilege MCP gateway
  │ Unix socket
  ▼
owner daemon
  │                 │
  ▼                 ▼ Unix socket
/home/owner    root maintenance broker
```

The owner daemon reaches a separate root maintenance daemon for typed host
administration. Review its trust limits below before enabling it.

## Goals

Denbox must let ChatGPT efficiently:

1. orient to the machine and active projects in one call;
2. inspect, search, read, write, move, preview, and recover project files;
3. use normal persistent Bash sessions as the owner;
4. run durable builds, tests, servers, exports, and audits;
5. use Git and isolated worktrees without duplicated canonical clones;
6. inspect and operate local websites through the existing Playwright browser;
7. create, edit, inspect, and export project-local Pencil files;
8. perform direct ChatGPT AutoReview and optionally start explicitly approved
   native Codex or OpenCodex agents with durable logs and results;
9. use authenticated provider operations without printing durable credentials;
10. perform routine host maintenance through typed, audited operations;
11. survive MCP disconnects and gateway restarts without losing work;
12. keep active project work operational during control-plane updates.

## Non-goals

- The public MCP parser does not run as root.
- The public MCP parser does not need direct ownership of the owner's files.
- Denbox v3 does not remove ChatGPT product-level confirmations or safety
  behavior.
- The first release preserves existing host services and pre-existing state.
- Secure MCP Tunnel is the documented transport. The gateway stays loopback-only
  and this edition documents no alternate remote connection.
- Provider backups are not assumed healthy until independently verified.

## Security and identity model

### Gateway

The gateway runs as the existing low-privilege `chatgpt` service identity. It:

- serves MCP over loopback;
- publishes a small versioned tool catalog;
- validates inputs;
- communicates with the owner daemon through a group-restricted Unix socket;
- returns structured text, image, and file results;
- owns no canonical project state and receives no durable provider credentials.

### Owner daemon

The owner daemon runs as `owner`. It:

- resolves projects through the registry;
- performs normal filesystem and shell work;
- manages `tmux` terminals;
- runs durable jobs;
- invokes Git, dev-browser, Pencil, and Codex;
- writes durable state beneath `~/.local/state/denbox-v3`;
- enforces the optional root-owned workstation policy for structured file,
  preview, export and design tools;
- returns bounded results through its Unix socket.

The owner daemon shares the owner UID and shell authority with any owner
terminal, job or shell it starts. Structured privacy and secret-path rules do
not apply to those shells, Desktop Commander, browser scripts, or structured
Git diff/log output. Children also inherit the owner service's supplementary
groups, including `denbox-broker` in the example units; `owner.py` cannot drop
them without `CAP_SETGID`, and this edition adds neither that capability nor an
environment-secret broker token. Same-UID owner processes can therefore reach
the broker socket and pass its owner-UID peer check; see the maintenance daemon
section and [OPERATIONS.md](OPERATIONS.md).

The owner daemon is the workstation execution layer. A command started through
it has the same ordinary filesystem authority as the owner.

### Maintenance daemon

The maintenance daemon runs as root and exposes typed operations only. Normal
root work remains:

- system inspection and logs;
- package installation and upgrade;
- root-owned configuration installation;
- service control;
- installation and rollback of exact tested Denbox commits;
- backup and recovery verification.

A temporary audited root terminal may be added later only if typed operations
prove materially insufficient. It is not required for Phase 1.

The broker runs as `root` with primary group `denbox-broker`; its socket sits
in a `0750` runtime directory and is `0660 root:denbox-broker`. Peer credentials
are checked (`SO_PEERCRED` on Linux, `getpeereid` on BSD/macOS, Darwin
`LOCAL_PEERCRED` fallback), and only root uid `0` and the configured owner uid
are accepted; unavailable or invalid credentials fail closed. The gateway, tmux
and tunnel units do not join `denbox-broker`. The owner service receives
`SupplementaryGroups=denbox-broker` for socket reachability, but owner children
inherit that group and share the owner UID, so group membership is reachability
rather than authorization. No `CAP_SETGID` or environment-secret token is
added; read-only broker diagnostics remain reachable by same-UID owner
processes.

Every broker request and pre-dispatch rejection is audited as JSONL with peer
identity, authorization decision, policy hash, grant id and redacted request
content. Privileged actions (`backup_verify`, `service_action`, `daemon_reload`,
`package_install`, `package_upgrade`, `write_config`, `release_install`,
`release_rollback`) require independent authorization from a root-owned policy
file (`/etc/denbox/broker-policy.yaml`, optional `default_mode`/`actions` of
`allow`, `grant` or `deny`) and/or root-minted single-use or bounded-use grants
in `/var/lib/denbox/grants` (`0700 root:root`, grant files `0600`). **Without a
root policy file the built-in default is `grant`, so privileged mutations
require a root-minted grant.** A trusted host owner explicitly opts into
broader access by writing `allow` in the root-owned policy file; caller
booleans such as `approved` are never authority. Grants are minted only out of
band as root (`broker_policy.mint_grant`), are consumed and durably recorded
(file and directory fsync under an exclusive lock) before the action executes,
and are not restored on failure, so a retry needs a fresh grant. Privileged
actions fail closed without an available audit stream; the audit stream is
opened before a grant is consumed. `write_config` defaults to
`/etc/systemd/system` and `/etc/tinyproxy` with safe modes
`0644`/`0640`/`0600`/`0755`, rejects symlink components and denied paths, and
requires `expected_sha256` for existing files. See
[OPERATIONS.md](OPERATIONS.md) for policy/grant schemas and audit details.

### Credential truth

The current owner shell can access files readable by the owner. Therefore, until
high-impact credentials move behind root-owned system credentials or narrow
brokers, Denbox documentation must not claim complete credential isolation from
an unrestricted owner shell.

Structured file tools should still refuse accidental reads of obvious secret
files. High-impact credentials should migrate in this order:

1. GitHub write credentials;
2. Cloudflare, DNS, and deployment credentials;
3. email or external-send credentials;
4. production and billing credentials;
5. lower-impact research and design credentials.

## Canonical filesystem

```text
/home/owner/
├── DENBOX.md                         generated machine map
├── Projects/
│   ├── projects.yaml                 generated compatibility registry view
│   ├── active/                       canonical active projects
│   │   └── Denbox/                   this versioned control plane
│   ├── worktrees/                    future canonical isolated worktrees
│   ├── experiments/
│   ├── scratch/
│   ├── archive/
│   ├── artifacts/
│   └── templates/
├── Documents/
└── tmp/
```

`config/projects.yaml` in this repository is the versioned source. The two
machine-level files are generated views and must identify their source hash.

`/home/chatgpt` becomes service implementation detail after migration. It is not
removed until every repository, local commit, dirty patch, ignored artifact,
design checkpoint, and review result has been classified and recovered.

## API contract

The user-facing catalog has twenty-seven tools grouped into compact conceptual
families. Read-only and mutating behavior remain separated where a category has
materially different safety semantics.

1. `computer_overview`
2. `project_open`
3. `writer_lease`
4. `files_inspect`
5. `files_mutate`
6. `artifact_present`
7. `preview_open`
8. `preview_card_open`
9. `terminal_start`
10. `terminal_control`
11. `shell_exec`
12. `job_status`
13. `job_control`
14. `operation_status`
15. `git_inspect`
16. `git_change`
17. `browser_inspect`
18. `browser_act`
19. `design_inspect`
20. `design_edit`
21. `agent_catalog`
22. `agent_prepare`
23. `agent_start`
24. `agent_inspect`
25. `agent_cancel`
26. `maintenance_inspect`
27. `maintenance_apply`

The implementation may add backward-compatible optional fields. A breaking
change requires a major API version and a separately registered app during
migration.

`computer_overview` reports:

- Denbox API version;
- schema generation;
- exact build commit;
- tool-catalog hash;
- registry source hash;
- current transport and compatibility mode;
- owner workstation policy snapshot (mode, source, trust, SHA-256,
  approval modes, privacy summary, registry approval rule validation and
  shell boundary) plus a grants summary stating that grants are root-minted
  broker files, no MCP mint tool exists, and the owner never verifies or
  consumes them;
- owner, maintenance, browser, Pencil, and agent health; the broker
  `overview` response (via `maintenance_inspect`) includes the broker policy
  summary and host health;
- Codex agent mode defaults, effective sandbox mapping, and current host
  recommendation;
- active projects and concise Git state;
- active terminals and jobs;
- backup classes and whether each is verified;
- degraded capabilities and remediation hints.

## Concurrency and recovery

### Structured file mutations

- Existing files require `expected_sha256`.
- Writes are atomic.
- A private backup is made before replacement.
- Symlinks are not followed across approved roots.
- Project-level advisory locks serialize structured mutation operations.

Expected hashes prevent two chats that read the same old file from silently
last-writer-wins overwriting one another.

A durable `writer_lease` coordinates longer work across conversations. A lease
covers one exact registered Git worktree, expires after a bounded interval, and
must be renewed for continued work. Mutating file, shell, terminal, job, Git,
Pencil, and writer-agent operations reject a conflicting active lease. Two
writers can work in the same project only from separate worktrees.

Lease acquisition requires a project and a caller-chosen holder. Renewal and
release require the lease ID and the exact holder recorded during acquisition.
The published schema keeps `operation`, `project`, `repository`, `cwd`, `holder`,
and `lease_id` visible to clients; runtime validation explains which fields each
operation requires. `repository` is always a registry key, while `cwd` is the
exact canonical checkout or linked worktree.

Writer leases, structured Git inspection and mutation, and Oracle file binding
share one registered-Git-context resolver. It canonicalizes the effective path,
requires its `git rev-parse --git-common-dir` result to match exactly one
registered repository, and returns the registered checkout, effective worktree,
and common directory. A lease for one checkout never authorizes another.

`computer_overview` and `project_open` also report
`DIRTY_CANONICAL_WITHOUT_WRITER_LEASE` when a registered canonical checkout
contains tracked or untracked work but no active lease covers that exact
checkout. The warning never resets, stages, or relocates the work; it tells the
next writer to inspect and preserve it before mutation.

### Repository mutations

Structured Git mutation takes an exclusive repository lock for the operation.
Worktree-safe operations such as commit resolve and return an `effective_path`,
then enforce the writer lease against that exact worktree. Repository-wide
operations stay anchored to the registered checkout and reject a different
linked path. The structured surface supports `fetch`, `branch_create`,
`commit`, `worktree_create`, `worktree_remove`, `github_create` and `push`.
In this edition recovery proof is implemented for structured worktree removal:
the result includes the durable backup ref, pinned commit, removed path, exact
`git worktree add --detach` argument vector, and shell-escaped recreation
command. Rebase, history rewrite, branch merge, reset and cleanup run through
the shell without a structured recovery receipt; establish your own rollback
path before using them. The unrestricted terminal remains available, but
structured operations provide safer defaults and receipts.

## Terminals and jobs

### Terminals

Persistent terminals are backed by `tmux`, not by in-memory PTYs owned by the
MCP process. They survive:

- ChatGPT conversation changes;
- connector reconnects;
- gateway restarts;
- owner-daemon restarts.

The `tmux` server runs in its own `denbox-v3-tmux.service` unit with the
explicit socket `/run/denbox-v3-tmux/tmux.sock`, so owner restarts use normal
cgroup shutdown while persistent terminals and jobs remain in the separate
tmux-host service.

Each terminal has:

- stable ID and human-readable name;
- project/cwd association;
- creation time;
- durable transcript path with a 16 MiB cap;
- running and exit state;
- a `shell` or `service` kind and a short purpose;
- optional temporary/remote-access classification, TTL, and enforced expiry;
- age, idle time, and stale-candidate metadata;
- close and signal operations.

Terminal transcripts preserve their initial segment and latest tail when they
compact. The compaction receipt records the pre-compaction byte count and
SHA-256 so retained output remains bounded without falsely claiming the whole
historical transcript is still inline.

Temporary, one-time, login, Jump, VNC, preview, review, and similar retained
services require a bounded TTL. The command runs beneath GNU `timeout`, which
sends TERM and then KILL after a short grace period. Every `x11vnc` command is
classified as temporary remote access regardless of whether the caller labels
the terminal as a shell or service. Passwordless `x11vnc` bound beyond loopback
requires `ttl_seconds` between 60 and 14,400 plus an explicit approved
`tailnet-acl` policy for that exact launch. Tests never stop existing terminals
automatically.

Closed shell records can be removed only by an explicit cleanup request naming
the exact terminal IDs. Cleanup never stops a running terminal and never
removes a service terminal.

Running shells that have been idle for twelve hours and idle services whose
name or purpose identifies them as preview, review, loopback, static, or
AutoReview surfaces receive a non-destructive `cleanup_recommended` result
with an exact reason and next action. Denbox does not stop them automatically.

Terminal receipts reconcile their recorded writer lease as `active`,
`released`, `expired`, or `missing`. A running preview-style service whose
lease is no longer active becomes a cleanup recommendation even when its log is
still changing. This identifies abandoned or superseded previews without
stopping them automatically.

`computer_overview.process_inventory` also compares every process in the tmux host
cgroup with actual tmux pane roots and their descendants. The host script, tmux
server, keeper, and bounded maintenance sleep are explicit expected processes. Any
other survivor is reported as `UNTRACKED_TMUX_PROCESS` with a safe command summary,
age, RSS, and cgroup; detection never stops it automatically. Remote-debugging
Chrome processes receive the parallel `UNTRACKED_BROWSER_PROCESS` warning unless
they belong to the managed ChatGPT Pro browser or `dev-browser`.

### Jobs

Jobs are for non-interactive work that must be recoverable later. Examples:
Codex agents, test suites, builds, capture batches, Pencil exports, audits, and
local servers.

Each job has:

- stable ID;
- project and working directory;
- exact command;
- created, started, and completed timestamps;
- durable stdout/stderr;
- exit code or cancellation state;
- artifact paths and hashes where applicable;
- restart-independent status.

Jobs may declare successful prerequisite job IDs instead of polling files or
sleeping. Denbox rejects duplicate active launches, overlapping writer jobs,
more than four active jobs for one project, and more than two active agents.
Declared artifacts are preflighted before launch and must resolve inside the
job working directory. A rejected path returns the allowed root and a safe
relative-path example. At completion, the runner records whether each declared
artifact existed, its size, and its SHA-256 when no larger than 64 MiB. That
completion-time proof remains separate from the file's current existence.
Retained stdout and stderr are capped at 8 MiB each; a truncation receipt keeps
the original byte size and SHA-256.

Each job records its writer-lease context at launch. A job that names a project
but starts outside a currently leased worktree remains possible, but its public
receipt identifies the active project lease and recommends reconciliation.

Small stderr streams receive a structural classification. The exact known
Node `UNDICI-EHPA` experimental proxy notice is reported as an informational
warning without being removed from the durable stderr log. Mixed or unknown
stderr remains visibly unclassified and cannot be mistaken for a clean result.

Public job and terminal status is bounded independently from the durable
on-disk record. `computer_overview` returns active jobs and terminals only,
with total and historical counts. History calls are cursor-paginated with a
default page of 20 and a maximum page of 100. Public status records replace
full command arguments and agent prompts with an executable name, argument
count, byte count, and SHA-256 identity. `get` and `log` responses use the same
redacted envelope.

The live schemas require an explicit operation for `job_status` and
`agent_inspect`. For compatibility with a stale cached schema, a request that
contains a job ID but omits the operation is interpreted as `get`; a request
that contains neither fails closed instead of returning the complete history.
The former mixed `agent_control` route remains hidden and callable only for
cached clients. Refreshed clients receive read-only `agent_inspect` and the
separate destructive `agent_cancel` tool.

The MCP Tasks extension may be advertised after client support is proven. The
normal job tools remain the compatibility surface.

## Durable operation observability

Every owner-daemon request except `operation_status` receives a write-ahead
operation receipt before its handler executes. Receipt metadata is written
atomically with file and directory fsync before the handler runs; event records
are non-authoritative history whose fsync is opt-in via
`DENBOX_V3_EVENT_FSYNC`. The receipt records a generated operation ID, action,
timestamps, request hash, redacted request summary, state, and durable
metadata/event paths beneath `~/.local/state/denbox-v3/operations`. A derived
summary index (base snapshot plus compacted journal) accelerates list and
health reads; metadata stays authoritative, each read rescans operation
directory entries so timestamp collisions cannot hide a new receipt, and the
owner rebuilds the index from metadata at startup after reconciling interrupted
receipts.

Mutating tools accept an optional caller-chosen `idempotency_key`. A retry with
the same key and exact request replays the stored receipt without executing the
mutation again, including failed attempts. A different request using an
existing key fails closed. A fresh conversation can recover the authoritative
operation state by operation ID or idempotency key even when the original
ChatGPT conversation suppresses or loses its tool result.

The key remains bound to its first exact request when that request fails. If a
caller corrects an argument or wants to retry after a failure, it must use a
fresh key. This preserves the failed receipt and prevents one key from silently
changing meaning. Terminal receipts and their idempotency keys are pruned after
a bounded retention horizon (default 30 days or 2,000 terminal entries,
configurable through `DENBOX_V3_OPERATION_RETENTION_DAYS` and
`DENBOX_V3_OPERATION_RETENTION_MAX`). In-flight and `recovery_required` receipts
are never pruned; pruning removes the matching idempotency index entries, so an
old key reused after pruning is treated as new.

`operation_status` provides bounded list, get, and event-log reads. Operation
metadata never stores file bodies, terminal input, browser scripts, agent
prompts, or full command arguments. It stores byte counts and hashes for those
fields. Completed job and terminal launch operations link to reconciled live
job or terminal state.

The operation journal does not replace jobs. An operation proves that a job was
accepted and started; the linked durable job remains the authority for its
eventual exit code, logs, result, and cancellation state.

`computer_overview` includes a compact twelve-hour operation-health summary.
It separates expected safety refusals and preflight failures from execution,
infrastructure, and interrupted failures. It also counts nonterminal receipts
that have made no progress for ten minutes. This avoids treating a correct
writer-lease or privacy refusal as a Denbox service crash. The rollup is
cached in the owner process for at most five minutes because its stuck-operation
threshold is ten minutes; each response reports its sample time and cache age.

Large text fields are segmented only in the human-readable MCP text
projection when one field exceeds 64 KiB. Each segment set includes its byte
count, SHA-256, reconstruction instruction, and ranged-read guidance. The
structured result remains exact. This prevents one unbroken line from breaking
the client result channel.

Host health also reports system memory, swap, memory pressure, owner/tmux
service cgroup usage and limits, per-service `memory.events` counters and deltas,
aggregate Denbox service use relative to host RAM, restart counts, and a
root-broker-verified twelve-hour OOM-event count. On an example 8 GiB host, the
owner service uses a 5 GiB soft `MemoryHigh` boundary and a 6 GiB hard
`MemoryMax`; the persistent tmux host remains separately capped at 4 GiB.
Raising those limits does not authorize descendants of a completed short
command to remain alive.

`maintenance_inspect` can read filtered service logs with `pattern` and `since`.
The initial request returns a bounded recent tail. A request that supplies the last
delivered journal cursor switches to forward mode and returns the earliest unseen
records in order; its `next_cursor` is always the last record actually delivered, so
a burst larger than the page cannot skip earlier entries. Empty matches are valid
results, while genuine journal failures return `JOURNAL_QUERY_FAILED`. The same
read-only broker inspects UFW/nftables/listeners and recomputes local backup
verification without changing host state.

If a client disconnects after the owner has computed a response, the owner
quietly closes that socket instead of emitting an unhandled
`ConnectionResetError`. The durable operation or job receipt remains the
recovery authority. When the owner daemon
starts, any old accepted or running receipt from the prior process is sealed as
`InterruptedOperation` with `recovery_required=true`; it is never left
permanently running or falsely reported as completed.

Long Pencil edits, typed service actions, and Debian package operations use that
durable-job path. A service-restart tool call therefore receives its job receipt
before the worker restarts the owner daemon.
Their MCP calls return a job ID instead of holding the connector request open.
Private prompts and action payloads are passed through a mode-0600 transient
stdin file, excluded from public command metadata, and removed when the runner
exits. The durable result keeps hashes and bounded status but excludes inline
preview bytes and raw Pencil command details.

## Artifact presentation

`preview_open` is the default route for screenshots, images, and visual
review. It returns one checksum-labelled frozen image as standard MCP image
content and does not attach an MCP App resource. A normal preview therefore does
not call `resources/read`, does not depend on a cached widget URI, and remains
useful in clients that do not render MCP Apps. A caller should invoke it once for
each requested snapshot.

`preview_card_open` is the optional interactive route. Use it only when the owner
explicitly asks for an interactive card, fullscreen, or card controls. It attaches
Preview v3 at `ui://denbox/preview/v3.html`, keeps the standard inline image as a
fallback, and puts the exact image bytes in private widget metadata. The two tools
share input and output schemas but have deliberately separate rendering contracts.

`artifact_present` is the explicit export bridge from a Denbox file to the
ChatGPT conversation. Use it only when the owner asks to download, save, export, or
attach a file. The caller must choose `delivery` explicitly; omission returns
metadata only and points back to `preview_open`. It does not create a public
URL or start a file server.

`privacy` is an optional caller hint: `normal`, `private`, `rights-controlled`
or `local-only`, defaulting to `normal`. Effective privacy is computed
server-side from the hint, the optional root-owned `/etc/denbox/policy.yaml`
floors/project floors, and path classification; the hint can only raise
classification. Policy floors, global or project `local_only_paths` globs and
`secret_paths_extra` always win, and invalid or untrusted policy fails closed
for structured checks. Local-only material is blocked from structured file
reads and rich reads, artifact export/preview, inline browser screenshots and
inline design previews, and filtered from listings, filename/content search and
design listings; metadata-only artifact requests return metadata without
exporting content, and edits inside local-only paths remain allowed.
`design_edit` accepts only non-secret input, output and preview paths inside
the registered project and computes preview privacy across all three. In
`guardrail` approval mode, private or rights-controlled structured transfer
requires caller-supplied `approved_export=true`, recorded as a caller assertion
(`owner_verified: false`, `enforced: false`); policy `deny` fails closed and
policy `grant` for owner-executed actions fails closed because the root broker
consumes grants only for privileged host actions. Structured Git diff/log
output, shell, browser scripts, terminals, jobs and Desktop Commander are not
filtered by these structured privacy rules.
Transferable files are capped at 5 MiB and include MIME type, byte size, and
SHA-256. ChatGPT may offer the embedded file for download or Library storage;
Denbox cannot observe, force, or deduplicate a client-side Library save. If
ChatGPT materialization fails after Denbox reports completion, the caller must
not automatically repeat the export. It should report the client-side failure
and retain the Denbox source path and SHA-256 for a deliberate retry.

Both preview routes return `denbox.preview-delivery.v2`. The inline receipt says
`delivery_mode=inline-image`, `resource_read_required=false`, and
`host_mount_status=not_applicable`. The card receipt says
`delivery_mode=interactive-card`, identifies the v3 resource, and deliberately
reports `host_mount_status=not_observable_from_denbox`: tool completion proves the
inline fallback and private widget payload were prepared, not that the client
mounted the card. Structured content never duplicates base64 image bytes.

The card displays a visible waiting, received, or missing-private-payload state.
`Review image` is enabled only after the exact private image and SHA-256 arrive and
sends a read-only visual-review request to the current ChatGPT conversation. It does
not launch Codex or another model. `Expand` declares inline and fullscreen support
during MCP Apps initialization, checks the host's available display modes, and
reports when fullscreen is unavailable. The widget has no external domains, nested
iframe, automatic Library upload, or mutating tool access. Preview v1, v2, and v3
remain registered so older chats can still read their original resources. Every
`resources/read` attempt emits a bounded `DENBOX_RESOURCE_READ` gateway event with
the requested URI, active release identity, source, hash, expected render tool, and a
typed failure code. Historical v1/v2 reads are labelled separately, and every event
states that the default inline preview has no resource dependency.

## Browser

Denbox already has a persistent `dev-browser` daemon using Playwright and
Chrome. v3 wraps it rather than replacing it. A separate ChatGPT Pro Codex browser
keeps its existing authenticated profile but is managed as an on-demand user service.
The wrapper starts it only for commands that need browser automation, reads Chrome's
`DevToolsActivePort`, passes that ephemeral loopback port to the plugin, serializes
active use with a lock, and records start/finish receipts. Its user-runtime installer
snapshots the existing wrapper, unit bytes, modes, symlink targets, and unit
enable/active states; a failed install restores them automatically, and every
successful receipt carries an exact rollback argument vector. The browser has a six-hour
hard runtime, 1.5 GiB soft memory boundary, 2.5 GiB hard limit, and a timer that stops
it after fifteen minutes without a caller. It is not enabled at boot and no fixed
port 9222 remains. Authentication is reported only as `profile_present_unverified`
until a live approved browser action proves it.

Browser tools provide:

- daemon and profile health;
- named pages;
- navigation;
- AI DOM snapshots;
- normal Playwright actions;
- console and page-error collection;
- desktop/mobile viewport control;
- screenshots returned directly as image content;
- project-local capture export.

`browser_act` binds the selected named page before executing the caller script.
Ordinary scripts can therefore use `page` directly without hidden setup code.

Browser scripts run inside the external dev-browser daemon on a Chrome
profile; that runtime is not bundled or provisioned by this repository and
Denbox does not provide an OS-level browser sandbox. Before a script or
inspection opens an explicit loopback URL, Denbox checks that the host and port
accept a connection. Failures distinguish missing previews, unsupported Node modules,
capture timeouts, closed sessions, missing or ambiguous targets, and unknown
browser errors. Each safe receipt includes the selected profile, page, stage,
and an error hash rather than a raw Playwright stack. External form submissions,
messages, purchases, or other consequential actions remain separately approved.

## Pencil

Pencil is the optional design integration; its CLI and runtime are external
and not shipped here. Canonical `.pen` files live inside their projects. Direct
Pencil operation requires:

- proxy-aware authentication with `NODE_USE_ENV_PROXY=1`;
- project-local input and output;
- create/edit/checkpoint/export;
- desktop and mobile preview generation;
- receipt and hash verification;
- visual inspection of exports.

Failed durable Pencil jobs return a safe error code, failed stage,
`state_changed`, exit/timeout facts, and stderr size/hash. Raw Pencil stderr,
prompts, and private source paths are not copied into the public result receipt.

## AutoReview and delegated agents

AutoReview is normally performed by the current ChatGPT conversation. It reads
the exact diff, runs focused checks, inspects browser behavior and screenshots,
verifies findings, and repairs only confirmed in-scope defects. It does not
silently use Codex or another model.

Delegation uses five separate tools:

1. `agent_catalog` queries the installed OpenCodex CLI for its current version,
   health, configured providers, sanitized account state, and live model IDs,
   or reports the installed Oracle browser-runner capability. OpenCodex model
   names are never hard-coded. Oracle's `select` strategy verifies its explicit
   requested alias against the live ChatGPT picker at launch. Its explicitly
   chosen `current` strategy preserves the active picker state and does not
   claim an exact model identity.
2. `agent_prepare` stores one exact project, cwd, runner, model, optional
   live-catalog-validated reasoning effort, sandbox, role, and prompt hash. It
   launches nothing and returns a 30-minute approval ID. Oracle preparations
   also bind every supplied file by exact path, byte size, and SHA-256.
3. `agent_start` consumes that ID once. The tool checks `approved=true` plus
   the unexpired, single-use `approval_id`, and applies the configured
   workstation policy approval mode: `guardrail` records caller assertions
   (`owner_verified: false`, `enforced: false`), `deny` fails closed, and
   `grant` for this owner-executed action fails closed because the root broker
   consumes grants only for privileged host actions. The caller that prepared
   the plan can also start it, and an owner-account shell can edit approval
   files, so guardrail mode is not verified out-of-band owner consent.
4. `agent_inspect` lists and reads agent state, logs, and results without
   changing the job.
5. `agent_cancel` is the separate destructive stop action for one named agent
   job.

The supported runner kinds are native Codex, OpenCodex, and Oracle browser.
Codex jobs receive a private, config-free `CODEX_HOME` with only a link to the
existing authentication file and the safe local skill directory. They do not
inherit unrelated MCP servers or plugin configuration. The OpenCodex path
injects only the current loopback proxy provider and the approved reasoning
effort for that launch.

Oracle is browser-only and read-only. It runs Oracle 0.18.0 under a pinned Node
24 runtime and uses one dedicated persistent ChatGPT profile. The common effort
values map to Oracle as low/light, medium/standard, high/extended,
xhigh/extra-high, and max/heavy (the Pro tier). The approval records the exact
model alias, selection strategy, effort, and file hashes. Start rechecks every
file before sending. A changed file requires a new approval. Oracle never falls
back to API mode. Two coordinated tabs are permitted; the normal two-agent
global limit prevents a larger concurrent set.

All agent prompts travel through a mode-0600 transient stdin file rather than
the public command metadata. Delegated agents are instructed not to launch
nested agents.

Prepared launches expose three sandbox values:

- `read-only` — normal inspection and review;
- `workspace-write` — normal implementation in a project or worktree;
- `host` — explicit full-computer mode mapped to Codex
  `-s danger-full-access`.

The tmux service permits the namespaces and `AF_NETLINK` access required by
bubblewrap for Codex sandboxing, while the public gateway remains restricted.

Use `workspace-write` for explicitly delegated implementation inside a registered project
or isolated worktree. Use `host` only when the task legitimately needs the
whole computer as the owner account or a tool cannot operate inside Codex sandboxing. A durable
agent receipt stores both the requested Denbox sandbox value and the effective
Codex sandbox value used for the launch.

A smoke test may launch an agent only with a separately prepared and approved
ID. Normal control-plane verification checks the live catalog without spending
model tokens or starting a model.

## Git and GitHub

Project registry entries replace hardcoded repository lists. Local Git work is
normal owner-shell work. Credentialed remote operations use either a broker or
a provider CLI whose credentials have been migrated to a protected execution
path.

Remote push, pull-request merge, default-branch update, force push, public
release, and deployment remain explicit external actions.

An unregistered local repository can be added to the project registry without
creating an external repository. `git_change(operation="github_create")` can
create and attach an exact GitHub owner/name/visibility when the caller passes
`approved=true`. It does not push; push remains a second `approved` action.
Workstation policy applies to both `git_github_create` and `git_push`: `deny`
fails closed, `grant` fails closed for these owner-executed actions because the
root broker consumes grants only for privileged host actions, and `guardrail`
records the caller flag as an assertion rather than verified owner consent.
Get the owner's explicit approval before calling them.

## Exact release installation and rollback

The active control plane executes from `/opt/denbox-v3/current`, an atomic symlink to
`/opt/denbox-v3/releases/<exact-commit>`. Release jobs stage into the shared,
systemd-owned `/var/lib/denbox-v3-release-staging`; they never use service-private
`/tmp` or `/var/tmp`. The staging commit directory and installed release root are
non-recursively normalized to group `chatgpt-mcp-access` and mode `0750`; release
verification fails closed before activation when that traversal boundary is wrong.
Owner, gateway, broker, and tmux job environments set `PYTHONDONTWRITEBYTECODE=1`,
and the Python launchers repeat that guard, so startup
and durable workers cannot add `__pycache__` entries to the manifested tree. It never
imports live code or MCP App
resources from a mutable checkout. A release builder requires a clean source HEAD and
records two distinct passing verification and acceptance jobs before staging tracked
source, the tested Python environment, and pinned Desktop Commander dependencies.
Each job must have produced one completion-time hashed `denbox.release-proof.v1`
artifact naming the same clean, stable commit. The builder copies those receipts into
`release-evidence/`, includes them in the manifest, and the root broker verifies the
embedded proof, evidence hash, exact source path, and commit again.
Its manifest covers every path, type, mode, size, SHA-256, and symlink. Relative
symlinks must remain lexically inside the release and resolve either within it or to
an allowlisted system runtime; arbitrary absolute links fail closed.

`maintenance_apply(operation=release_install)` and rollback enqueue durable
maintenance jobs before filesystem copying begins. The owner binds its immutable
running-build SHA into each release worker environment and records it in job metadata,
so the tmux-hosted worker cannot fall back to mutable canonical-checkout state. The job
worker then independently re-verifies staging,
copies it into the immutable release store, preserves every host launcher and unit it
will replace, atomically updates `current`, daemon-reloads systemd, and writes
`/var/lib/denbox-v3/install-receipt.json`. The receipt includes current and previous
commits, manifest and metadata hashes, installed-file hashes, backup paths, services
to restart, and one exact typed rollback request.

For later releases, rollback selects a previously verified release directory. The
first migration has a distinct bootstrap rollback: it requires a clean canonical
checkout inside the recorded two-commit chain, restores every pre-migration host file
by hash and mode, resets only to the recorded previous commit, removes the release
pointer, and writes a new rollback receipt. Neither path restarts services implicitly;
the caller restarts only the receipt's listed units and verifies live identity before
claiming success. `computer_overview.release` reports whether the immutable release,
process-bound runtime identity, and install receipt agree.

## Transport

The documented transport is the OpenAI Secure MCP Tunnel. The gateway stays
loopback-only on `127.0.0.1:8775/mcp` and this edition documents no alternate
remote connection.

```text
ChatGPT → Secure MCP Tunnel → tunnel client → loopback v3 gateway → owner daemon → root maintenance broker (typed)
```

Before enabling the example tunnel unit, arrange outside this repository:

- a Platform `tunnel_id` and a runtime API key whose principal has Tunnels
  **Read** + **Use** (creating or editing tunnels needs **Read** + **Manage**;
  keep any admin key separate and never use it for the long-lived daemon);
- the tunnel associated with the target ChatGPT workspace, not only a Platform
  organization;
- `tunnel-client` at `/home/owner/.local/bin/tunnel-client` with outbound HTTPS
  to `api.openai.com:443` (`mtls.api.openai.com:443` when control-plane mTLS is
  configured) and local reachability to the loopback gateway; no inbound
  listener is needed;
- the `denbox-v3-openai` profile under `$XDG_CONFIG_HOME/tunnel-client`
  (`/home/owner/.config/tunnel-client` in the unit) binding channel `main` to
  `http://127.0.0.1:8775/mcp`, plus the encrypted systemd credential
  `denbox-v3-openai-control-plane-api-key` loaded with
  `LoadCredentialEncrypted=`;
- a running, healthy `tunnel-client run --profile denbox-v3-openai` process.

The tunnel is outbound-only and does not provide tool schemas, durable state,
project layout, or product-plan permissions; it carries whatever a tool returns
to ChatGPT. The example unit routes through the configured egress proxy and
waits for loopback gateway readiness before starting the client, which prevents
an initial connection-refused race from becoming stale readiness state.
Stateless client cleanup may send `DELETE /mcp`; the gateway treats that as a
successful no-content cleanup request instead of generating a misleading 405
warning.

## Backups

`computer_overview` reports backup classes separately:

1. Provider VM backup — unverified until checked through a
   provider-authorized path.
2. retained pre-migration snapshot — absent until deliberately created.
3. local Denbox control-plane backup — a daily root timer produces an all-ref
   bundle of the committed Denbox repository, selected unit definitions, the
   current exact-release install receipt, and a checksum ledger. Production is reported separately
   from verification. A read-only root-broker operation rehashes the bundle and
   ledger, validates every ledger entry, runs `git bundle verify` inside an
   ephemeral bare repository, compares the backup head with the exact build
   captured once when the owner process starts, and records `verified_at`. The
   process-bound identity does not change if the checkout advances without an
   owner restart. The broker retains
   `ProtectHome=yes`; backup verification does not expose the owner's home directory.
   It excludes
   credentials and project data, never deletes old backups automatically, and
   reports `not_installed` rather than `inactive` when the timer does not exist.
4. Git remote coverage — per repository and branch, not a substitute for dirty
   or ignored local state.

No migration begins on a generic green “backed up” claim.

## Migration phases

### Phase 1 — foundation and truth

- create this versioned repository;
- establish registry and generated machine map;
- define and hash the v3 tool contract;
- add tests and rollback;
- create side-by-side owner and gateway services;
- document current credential reality;
- preserve existing host state and evidence until its cleanup record is verified;
- keep the Secure MCP Tunnel configuration reproducible and rollback-ready.

### Phase 2 — SSH-like workstation operation

- make the owner the default execution identity;
- establish tmux-backed terminals;
- establish disk-backed jobs;
- recover across gateway restarts;
- begin high-impact credential migration.

### Phase 3 — file, project, and Git ergonomics

- paginated discovery;
- stat, MIME, ranged reads, structured search, image/PDF previews;
- registry-driven repositories and worktrees;
- expected hashes, locks, and recovery proof.

### Phase 4 — browser, Pencil, and agents

- first-class wrappers around current capabilities;
- inline screenshots and verified exports;
- clean Codex runner;
- retain fallbacks until acceptance.

### Phase 5 — administration and credentials

- complete credential brokerage;
- exact-commit control-plane installer;
- typed maintenance and rollback;
- temporary audited root sessions only if still justified.

### Phase 6 — state migration

- verify external recovery;
- inventory legacy service state fully;
- preserve local-only and dirty state;
- move canonical worktrees, designs, reviews, and artifacts;
- retire duplicate clones and compatibility tools;
- preserve `chatgpt` only as gateway identity.

Workspace migration remains a separate acceptance-controlled project.

## Acceptance floor

Denbox v3 is not ready for a stable release claim until it demonstrates:

1. fresh-session orientation in one call;
2. structured discovery of an unknown file;
3. expected-hash replacement conflict detection;
4. safe image and PDF preview;
5. persistent terminal survival across gateway restart;
6. durable job recovery from another conversation;
7. local site start, DOM inspection, console review, and desktop/mobile capture;
8. project-local Pencil edit and verified export;
9. live dynamic model-catalog proof plus a separately approved delegated-agent smoke when requested;
10. registry-driven Git/worktree operation;
11. exact-release install and tested rollback receipts;
12. no loss or mutation of pre-existing host services or state;
13. tested rollback of the Secure MCP Tunnel configuration; no alternate
    remote transport is documented.

## External implementation references

Denbox v3 does not adopt another general-agent platform, but it records tested
patterns from adjacent open-source and hosted systems.

### Remote Desktop Commander — local rich-file adapter and interaction benchmark

Remote Desktop Commander remains the closest deployed ChatGPT interaction
model, but Denbox adopts only a pinned **local stdio MCP adapter** for explicit
rich-file reads. The adapter is not the transport and does not replace Denbox's
owner daemon. The accepted surface is exposed as
`files_inspect(operation="rich_read")` and currently proxies only Desktop
Commander's `read_file` tool for PDFs, DOCX, XLSX/XLSM, and common images.
Ordinary text and arbitrary binary reads remain native Denbox operations.

The adapter runs on demand with a new private HOME per call, a minimal
allowlisted child environment, telemetry and onboarding disabled, proxy-aware
HTTP(S) pointed at a closed loopback proxy, and `/home/owner` as its allowed
file root. If Desktop Commander 0.3.7 returns its explicit post-initialize
"still loading its DOCX/PDF/Excel support" response, the adapter retries only
the read-only `read_file` call in the same live stdio process within a bounded
window and never starts a new process to replay another tool. This is not an
OS-level egress sandbox; the security boundary is the
narrow `read_file` surface plus the reviewed child environment. Its package,
safe configuration, and lockfile are versioned; `node_modules` is ignored. The hosted relay,
Supabase call/result queue, device OAuth, remote-device process, mutable config,
file mutation, and process/session tools are deliberately not adopted.

Denbox still borrows these interaction patterns:

- one durable device identity and explicit health/ping state;
- start/read/send/list/terminate process semantics;
- cursor-based search sessions with start, page, and stop operations;
- recent tool activity and usage/diagnostic receipts;
- clean reconnect behavior where stopping the gateway does not erase work.

Denbox keeps the OpenAI Secure MCP Tunnel transport and its own tmux-backed
terminals, disk-backed jobs, browser, Pencil, Codex, Git, and administration
layers. The
adapter's nontrivial document dependency graph is an explicit reason it remains
optional rather than becoming Denbox's core.

### SSH MCP projects — terminal policy references

SSH MCP implementations validate persistent-shell, PTY, timeout, output-limit,
background-execution, signaling, allowlist, and privileged-operation patterns.
They are not Denbox's transport because the owner daemon already runs on the
local VM and a second SSH hop adds no value. Borrowed rules are:

- stable named sessions;
- bounded output with byte cursors;
- explicit process signaling;
- separate ordinary and privileged execution paths;
- durable session logs;
- command descriptions and audit metadata.

No single reviewed SSH repository is adopted wholesale; feature claims differ
substantially between implementations and versions.

### Kilntainers and AIO Sandbox — future disposable workers

Kilntainers and AIO Sandbox demonstrate useful ephemeral-worker lifecycle and a
unified browser/shell/file environment. They are optional Phase 5+ capabilities,
not the canonical computer. A future `sandbox` family may support:

- create from an allowlisted image or template;
- run an isolated command or agent;
- expose a bounded preview;
- export selected artifacts with hashes;
- destroy automatically;
- keep host credentials out of the worker.

No sandbox runtime is installed during the v3 foundation phase. The current VM
has no Docker or Podman and only four CPUs/eight GiB RAM, so local parallel
containers require a separate capacity and threat-model decision.

### Moltis and OpenAgent — feature references, not replacements

Persistent personal-agent runtimes solve a different problem: they replace the
ChatGPT conversation and model surface. Denbox preserves ChatGPT as the primary
intelligence. Useful borrowed mechanisms are limited to:

- live capability inventory and health;
- automatic checkpoints before mutation;
- durable session and job records;
- secret redaction/vault patterns;
- lifecycle hooks and circuit breakers;
- metrics and structured diagnostics.

### Adoption status

Already implemented from these references:

- named interactive sessions, background jobs, byte-cursor output, signaling,
  limits, and durable transcripts;
- a separate tmux-host lifecycle so owner and gateway restarts do not erase
  sessions;
- read-versus-mutate MCP annotations, expected hashes, recovery receipts, and
  privileged administration separated from the ordinary owner shell;
- live capability health, tool-catalog hashing, project orientation, and
  inline browser/design images;
- the pinned local Desktop Commander `rich_read` adapter for PDF, DOCX,
  XLSX/XLSM, and common image inspection.

Deferred rather than omitted:

- device naming and multi-machine routing;
- cursor-managed long-running file searches;
- append-only recent-tool activity and usage metrics;
- rolling command quotas/circuit breakers for unattended loops;
- disposable sandbox backends.

These are post-alpha enhancements, not reasons to replace the working owner
daemon or introduce SSH between two processes on the same VM.

### Decision

The external research strengthens the existing architecture. It does not justify
replacing Denbox, using SSH as the primary transport, or installing a broad
personal-agent runtime. A narrow local Desktop Commander adapter is accepted for
rich-file reads; its hosted relay and process layer are not. SSH projects inform
terminal semantics, and sandbox projects remain an optional future worker
backend.

### Accepted local adapter hardening

The accepted adapter creates a new private HOME for every call. Its child receives
a minimal allowlisted environment: XDG config/state/cache/runtime, temp, npm
cache, and history are call-local; `PATH` is limited to validated root-owned
system executable directories; a validated root-owned Node.js executable
(`>=22.12.0`) is passed explicitly as `DENBOX_DESKTOP_COMMANDER_NODE`; and
ambient account and injection variables are absent. The pinned package is
0.3.7, whose remediated lockfile retains one documented residual `zod` advisory
pending an upstream compatible release. Telemetry and onboarding are disabled, and proxy-aware HTTP(S) is
forced to a closed loopback proxy; this does not claim OS-level egress
isolation. Calls are serialized with a crash-safe cross-process lock whose wait
is included in the caller's timeout, and each call uses a fresh stdio
subprocess. The call HOME is deleted after completion. Private per-call stderr
logs are trimmed to 64 KiB after normal completion; an interrupted call may
leave a larger residue until the next stale-prune pass.

Denbox validates the entire committed safe configuration template by hash and
exact JSON content at bootstrap and every call, then bounds adapter text, inline
image size, and total response size before results cross the 32 MiB owner
socket. It returns one image inline and metadata/hashes for additional PDF
images, omits upstream structured content, and never duplicates base64 into text
or MCP `structuredContent`. The adapter remains optional and cannot block owner
or gateway startup.
