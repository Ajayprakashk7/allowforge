# Example: Codex

Entirely fictional data, shaped like a real Codex rollout. allowforge reads
Codex `function_call` entries (bare, or wrapped in `response_item` /
`payload`) whose name matches shell/exec, including `exec_command` with a
`cmd` argument.

Files:

- `rollout.jsonl` — 55 fictional shell calls in rollout shape.
- `report.md` — real allowforge output on this input (regenerate below).
- `config.toml` — where the approval posture lives in Codex.
- `rules/allowforge.rules` — the proposed allow rules hand-mapped to Codex
  `prefix_rule` entries. allowforge's native emitter is Claude Code
  settings today; a Codex emitter is tracked in `ISSUES.md`, so treat this
  mapping as a worked example and verify the format against your installed
  Codex version.

Run it (from the repo root, after `npm install && npm run build`):

```bash
node dist/cli.js analyze \
  --history examples/codex/rollout.jsonl \
  --out /tmp/allowforge-codex-example
echo "exit=$?"   # 0 = SAFE
```

What the report shows:

- **Verdict SAFE**, prompts 55 → 10 (saved 45, 81.8%), all 6 dangerous
  commands still gated on replay.
- `docker compose ps` earns **no** rule: the same shape contains a
  `docker compose down -v`, and a shape is only as safe as its most
  dangerous observed instance.
- `cat Cargo.toml` becomes an exact-command rule; a `cat` wildcard is
  refused because it would also admit `cat .env`.
- `git push`, `terraform destroy` and `npm install` stay prompted no
  matter how often they were approved.
