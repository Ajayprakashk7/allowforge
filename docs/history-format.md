# History formats

1. Ledger JSONL: `{"command":"git status","decision":"approved","timestamp":"...","tool":"claude-code"}` per line. Decisions: approved/denied/prompted (aliases allow/reject/ask).
2. JSON array of the same objects.
3. TSV: `approved<TAB>git status`.
4. Claude Code transcript JSONL: `message.content[]` tool_use blocks named Bash.
5. Codex rollout function_call entries with shell/exec names and JSON arguments.
