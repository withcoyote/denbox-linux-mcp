# Denbox Skill Discovery

Denbox skills are instructions, not executable permissions. Their names and
contents can change independently of the MCP schema, so ChatGPT must discover
them from the live computer.

When the owner names a skill or installed CLI:

1. Search for the exact skill directory and `SKILL.md` under the current
   owner account's skill roots, starting with:
   - `/home/owner/.codex/skills`
   - `/home/owner/.agents/skills`
   - the active project's `.codex/skills` or `.agents/skills` directories
2. Read the complete selected `SKILL.md` before acting.
3. Resolve relative references from that skill directory and read only the
   resources required for the task.
4. Verify that every referenced CLI is installed and query its current help or
   version instead of relying on remembered flags.
5. Follow the current project authority and Denbox approval boundaries even if
   a skill suggests broader action.

For example, a request to use an installed CLI should locate its current
skill, read it, verify the CLI is installed, and then use it through Denbox.
There is no need to copy every Codex skill into the ChatGPT app or freeze a
second skill catalog.

Delegated agents receive only their exact prompt and clean runner
configuration. If a delegated task needs a skill, name its exact live path in
the prepared prompt. Delegation still requires the separate one-time agent
approval workflow and the configured workstation policy mode: `guardrail`
records the caller flag as an assertion, `deny` fails closed, and `grant` fails
closed for this owner-executed action because the root broker consumes grants
only for privileged host actions.
