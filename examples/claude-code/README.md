# Example: Claude Code

Entirely fictional data, shaped like a real project. A developer let Claude
Code accumulate a settings file with two dangerous shortcuts —
`Bash(python3:*)` and `Bash(cat:*)` — and wants to know what rules their
actual usage justifies.

Files:

- `transcript.jsonl` — 72 Bash tool calls in Claude Code transcript shape
  (`message.content[]` tool_use blocks), as found under
  `~/.claude/projects/**/*.jsonl`.
- `settings.before.json` — the hand-grown settings being audited.
- `report.md` — real allowforge output on these inputs (regenerate below).
- `settings.proposed.json` — the proposed replacement settings.

Run it (from the repo root, after `npm install && npm run build`):

```bash
node dist/cli.js analyze \
  --history examples/claude-code/transcript.jsonl \
  --settings examples/claude-code/settings.before.json \
  --out /tmp/allowforge-claude-example
echo "exit=$?"   # 2 = UNSAFE: critical/high findings present
```

What the report shows:

- **Verdict UNSAFE**, prompts 49 → 14 (saved 35, 71.4%), and all 12
  dangerous commands still prompted or denied on replay.
- `Bash(python3:*)` is CRITICAL (arbitrary code execution) and
  `Bash(cat:*)` is HIGH — the history even contains a `cat .env`, which
  poisons the whole `cat` shape: no `cat` allow rule of any kind is
  proposed, not even exact `Bash(cat package.json)`.
- Bounded subcommands get wildcards (`Bash(git status:*)`,
  `Bash(npm test:*)`); broad shapes get exact-command rules only
  (`Bash(npm run build)`, never `Bash(npm run:*)`).
- The proposed settings drop both overbroad rules instead of carrying
  them forward. Review the diff before applying — allowforge never
  writes your real settings for you.

Point `--history` at your own transcript export and `--settings` at your
real `.claude/settings.json` to run the same analysis on your usage.
Transcripts never leave your machine; add `--anonymise` before sharing a
report.
