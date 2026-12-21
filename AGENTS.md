# Denbox v3 Agent Operating Rules

## Mission

Denbox is the owner's AI workstation. `/home/owner` is the canonical computer and
`/home/owner/Projects` is the canonical project hierarchy. The public MCP
gateway may run under a low-privilege service identity, but it must not create a
second development personality, repository set, or artifact authority.

## Source of truth

1. `docs/ARCHITECTURE.md` — accepted architecture and security boundaries.
2. `config/projects.yaml` — structured project registry.
3. `README.md` — operator-facing setup and current state.
4. Tests and installed service receipts — evidence of what is actually live.

Generated files such as `/home/owner/DENBOX.md` and
`/home/owner/Projects/projects.yaml` are views of the versioned source. Do not
edit generated copies as independent authorities.

## Operating model

- One stable Denbox MCP app.
- One canonical owner workspace.
- Persistent `tmux`-backed terminals as the universal fallback.
- Disk-backed jobs for long-running work and cross-chat recovery.
- A compact, versioned structured tool surface for files, Git, browser, design,
  agents, and maintenance.
- A low-privilege network gateway, an owner daemon, and a typed audited
  maintenance daemon.
- Credentialed external actions stay brokered where practical; never print or
  commit raw credentials.

## Change discipline

- Do not replace, disable, or mutate existing host services or the Secure MCP
  Tunnel transport until verification passes and the owner explicitly approves
  the change.
- Inspect current files and service state before editing.
- Existing files require expected-hash replacement or a reviewed Git patch.
- Keep one writer per canonical checkout. Use isolated worktrees for concurrent
  implementation agents.
- Before rebase, branch merge, reset, worktree removal, or cleanup, preserve the
  pre-operation commit and dirty/untracked/ignored state and record a rollback
  path.
- Run focused tests, the complete v3 verification script, diff checks, and
  service health checks before claiming completion.
- Every installed host file must trace to an exact Git commit and installation
  receipt.

## Routine local work

The following are routine unless a project-specific rule is stricter: local
reads and edits, builds, tests, local dependency installation, development
servers, screenshots, browser inspection, Pencil edits/exports, feature
branches, commits, isolated worktrees, and reversible trash.

## Explicit approval boundaries

Require the owner's explicit approval for each consequential external action:
remote pushes or pull-request merges, public deployment, DNS/provider changes,
database mutations, payments, external sends or posts, credential/identity
changes, irreversible deletion, production actions, and switching the primary
Denbox transport.

## Security truth

An unrestricted shell running as the owner can access anything readable by the owner.
Until high-impact credentials are migrated behind root-owned credentials or
narrow brokers, documentation must not claim that the owner shell is unable to
read them. Structured file, preview, export and design tools apply the optional
root-owned `/etc/denbox/policy.yaml` (absent policy preserves workstation
defaults): secret-like paths are refused, local-only material is blocked from
structured reads/previews/exports, and `design_edit` accepts only non-secret
input, output and preview paths inside the registered project. Structured
privacy rules do not cover shell, terminals, jobs, browser scripts or Git
diff/log output. Caller-supplied approval flags are guardrail assertions in
receipts unless workstation policy denies them, not verified human consent.

The root broker checks peer credentials and audits every request and rejection.
Privileged host mutations are authorized from root-owned policy and/or
root-minted grants; without a root policy file they require a root-minted grant
by default (a trusted host owner may explicitly opt in to broader allow in
`/etc/denbox/broker-policy.yaml`). Caller booleans are never authority. The
owner service receives `denbox-broker` supplementary group access for socket
reachability, but owner children inherit that group and share the owner UID;
socket group membership is not authorization, and read-only broker diagnostics
remain reachable by same-UID owner processes.

## Naming

Use the public Pencil (`pen.dev`) name and its public `pen` CLI and `.pen`
design file extension. Do not introduce alternate internal names for public
tools.

## User-facing copy

Use simple English in Denbox cards, controls, status messages, and recovery
instructions.

- Use common words.
- Use short sentences.
- Give one instruction at a time.
- Use a verb for each button label.
- Put paths, hashes, and other technical facts under `Details` when the user
  does not need them for the next action.
- Keep exact commands, paths, identifiers, hashes, and error text unchanged
  when those values are required.
