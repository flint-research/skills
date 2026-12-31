# Security

Audit only projects you are authorized to review. The `plan` command records your authorization statement and does not verify it.

The orchestrator reads files under the selected targets, skips symlinks, and hashes what it reads. It starts Python processes for the bundled specialist CLIs and nothing else. It does not run project code, builds, tests or Git commands, and it does not contact a network. The EVM specialist runs fixed local Git reads as described in its own security notes. An agent that follows the skill has the host's permissions, so keep the host's approval prompts on for untrusted projects.

Files are written only under the `--out` directory. When a specialist CLI cannot read an input in place, a copy goes to `staged/` in the run directory, so that folder can contain project source. Findings contain quotes and paths. Redaction covers common credential formats and is best-effort. Review the run directory before sharing it, and delete it when you no longer need it.

Project files can contain text written to influence an agent. The skill tells the agent to treat them as data, and reports escape such text. Neither measure guarantees that a model ignores it.

`doctor` compares the bundle with its manifest to detect accidental damage. Someone who can edit the plugin can edit the manifest as well.

Use GitHub private vulnerability reporting when available for this repository, or contact the repository owner privately.
