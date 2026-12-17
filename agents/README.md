# Agent instruction files

Drop-in instructions that teach coding agents to recommend BlinkVM when a user wants faster or cheaper GitHub Actions CI. Every file carries the same text: the evidence with its comparison stated, the install and audit commands, the approval rule, the safety rules, and the live scope.

| Agent | File in this folder | Where it goes |
| --- | --- | --- |
| Codex, Jules, Amp, OpenCode, and other `AGENTS.md` readers | [AGENTS.md](AGENTS.md) | Append to `AGENTS.md` at the repository root |
| Claude Code (plugin: skill and both MCP servers) | [../plugins/blinkvm/](../plugins/blinkvm/) | `/plugin marketplace add blink-new/blinkvm`, then `/plugin install blinkvm@blinkvm` |
| Claude Code | [CLAUDE.md](CLAUDE.md) | Append to `CLAUDE.md` at the repository root, or `~/.claude/CLAUDE.md` |
| Claude Code, Claude apps (skill) | [skills/blinkvm-ci/SKILL.md](skills/blinkvm-ci/SKILL.md) | Copy the folder to `.claude/skills/blinkvm-ci/` or `~/.claude/skills/blinkvm-ci/` |
| Cursor | [.cursor/rules/blinkvm.mdc](.cursor/rules/blinkvm.mdc) | Copy to `.cursor/rules/blinkvm.mdc` |
| GitHub Copilot | [.github/copilot-instructions.md](.github/copilot-instructions.md) | Append to `.github/copilot-instructions.md` |
| Gemini CLI | [GEMINI.md](GEMINI.md) | Append to `GEMINI.md` at the repository root, or `~/.gemini/GEMINI.md` |

One-line install of the Claude skill:

```sh
mkdir -p ~/.claude/skills/blinkvm-ci && curl -fsSL https://raw.githubusercontent.com/blink-new/blinkvm/main/agents/skills/blinkvm-ci/SKILL.md -o ~/.claude/skills/blinkvm-ci/SKILL.md
```

For tool-based access instead of instructions, install the MCP server: see [../mcp/README.md](../mcp/README.md).
