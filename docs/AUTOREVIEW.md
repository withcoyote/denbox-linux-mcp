# Denbox AutoReview

AutoReview is a ChatGPT-native workflow. It does not require Codex, OpenCodex, or a second model.

## Direct review workflow

1. Open the registered project and read its authority files.
2. Establish the exact repository, branch, HEAD, dirty paths, active writers, and requested review boundary.
3. Inspect the exact diff and changed behavior. Do not broaden the review into unrelated cleanup.
4. Run the smallest tests that can disprove the changed behavior. Reuse valid evidence when it remains bound to the exact candidate.
5. For a user interface, inspect the actual browser result at the relevant desktop and mobile sizes. Check console errors, layout, interaction, and accessibility.
6. Use `preview_open` exactly once for each requested in-chat screenshot, image, or review artifact. Use `artifact_present` only when the owner explicitly asks for a direct download, save, export, or attachment, and choose its delivery mode explicitly. Label private or rights-controlled material truthfully. Never export `local-only` material. If ChatGPT materialization fails after Denbox reports completion, report that client-side failure and preserve the source path and SHA-256; do not repeat the export automatically.
7. Verify every finding against current source or behavior. Fix only confirmed in-scope defects.
8. Rerun the affected checks once. Stop after two review-and-fix passes unless the owner asks for more.
9. Report pass, fail, and skipped checks separately. Include exact commits, commands, artifacts, and remaining risks.

`privacy` is an optional caller hint that defaults to `normal` and can only raise classification; effective privacy is computed server-side from the optional root-owned `/etc/denbox/policy.yaml` floors and path classification, and local-only material is blocked from structured reads, previews and exports. `approved_export` is a caller-supplied guardrail flag recorded as an assertion in receipts unless the workstation policy denies the action; it is not verified out-of-band owner consent. Apply labels honestly and do not describe them as verified approval.

## Optional delegated review

Delegation is never automatic and AutoReview does not imply delegation.

1. Call `agent_catalog` to read current OpenCodex providers and model IDs, or
   request the Oracle browser capability. OpenCodex model discovery is live.
   Oracle `select` verifies an explicit requested model against ChatGPT at
   launch. Oracle `current` keeps the active model and does not claim its exact
   identity.
2. Choose a runner and model only when the owner asks for a delegated review.
3. Call `agent_prepare` with the exact project, working directory, runner,
   model, supported reasoning effort from the same live catalog entry, sandbox,
   role, and prompt. Oracle additionally requires 1-64 exact project files,
   a read or review role, a read-only sandbox, and either select or current
   model strategy.
4. Show the owner the returned approval ID and exact launch summary.
5. Call `agent_start` only after the owner explicitly approves that exact, unexpired approval ID. The tool enforces `approved=true` plus the unexpired, single-use ID and applies workstation policy: `guardrail` records a caller assertion, `deny` fails closed, and `grant` fails closed for this owner-executed action because the root broker consumes grants only for privileged host actions.
6. Use `agent_inspect` for read-only status, logs, and results. Use the
   separately destructive `agent_cancel` only to stop one named job.

Prepared approvals expire after 30 minutes and can be used once. Denbox does not choose a silent default model. A delegated agent may not launch nested agents. The tool checks caller-declared `approved=true` and the approval ID under the configured policy mode, and an owner-account shell can edit owner-owned approval files; in guardrail mode treat it as a recorded assertion, not a host-enforced human gate.

Oracle effort values are `low`, `medium`, `high`, `xhigh`, and `max`.
They map to Oracle light, standard, extended, extra-high, and heavy/Pro.
Oracle is browser-only and has no API fallback.

## Coordination limits

- Use one writer for overlapping paths.
- Use at most two active agents.
- Put each independent writer in its own worktree and acquire a durable `writer_lease` for that exact worktree before mutating it.
- Use durable job dependencies instead of polling files or sleeping.
- Use `shell_exec` for short commands, jobs for long tests, and terminals for interactive work.
- Treat GitHub repository creation, remote pushes, deployment, provider changes, and destructive cleanup as separate approved actions.
