# History formats

allowforge auto-detects all of these; malformed entries are skipped, and a
file that yields zero entries is a CLI error (so a wrong path or format
cannot masquerade as a SAFE verdict).

1. Ledger JSONL: `{"command":"git status","decision":"approved","timestamp":"...","tool":"claude-code"}` per line. Decisions: approved/denied/prompted (aliases allow/reject/ask; anything else is `unknown` and still counts toward shape risk).
2. JSON array of the same objects. A malformed array is an error; non-object entries inside a valid array are skipped.
3. TSV: `approved<TAB>git status` per line. A bare line with no tab is treated as a command with unknown decision.
4. Claude Code transcript JSONL: `message.content[]` tool_use blocks named `Bash` (as under `~/.claude/projects/**/*.jsonl`). Decision is recorded as `prompted`.
5. Codex rollout JSONL: `function_call` entries whose name matches shell/exec (e.g. `shell`, `exec_command`), bare or wrapped as `{"type":"response_item","payload":{...}}`. Arguments may be a JSON string or an object; the command is read from `command` (string or argv array) or `cmd`.

Notes:

- Denied entries still poison their shape's risk (a denied `cat .env`
  blocks any `cat` allow rule) but do not count toward rule frequency.
- Commands longer than 8192 characters classify `unknown` and are never
  auto-allowed.
- Timestamps and cwd are carried through where present but never required.
