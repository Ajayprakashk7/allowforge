# Design

Pipeline: parse history -> classify shapes -> synthesise rules -> replay -> audit -> report.

Risk taxonomy (worst wins across compound segments): read < workspace-write < unknown < network < external < credential < irreversible. Only read/workspace-write shapes may be synthesised into allow rules. Group safety is the maximum risk observed for that shape, including denied entries — `cat package.json` cannot launder `cat .env`.

Wildcard discipline: a `Bash(shape:*)` wildcard is only synthesised when the shape itself bounds the risk (bounded subcommands such as `git status`, `npm test`, `cargo build`). Shapes whose wildcard would admit unobserved dangerous argument variants — interpreters, `cat`/`head`/`grep`, `find`, `sed`, `awk`, file-mutating tools, `git branch`/`tag`/`stash`, `npm run`, `docker compose`, `kubectl get`, cloud CLIs, database clients — get exact-command rules only (`Bash(cat Cargo.toml)`, never `Bash(cat:*)`), and only when that exact command repeats. Compound commands never get a prefix rule: no single prefix can bound every segment.

Rule matching mirrors Claude Code `Bash(prefix:*)` semantics with deny > ask > allow precedence, and is deliberately stricter for allow decisions: sudo, env assignments (e.g. `LD_PRELOAD=...`), redirects, command/process substitution (`echo $(rm -rf x)`) and non-system program paths (`./ls`) never match an allow rule. Deny/ask matching stays broad so `Bash(rm:*)` still catches `sudo rm`. Verify how your agent matches compound commands and substitution before applying proposed rules — allowforge's replay model is the stricter one.

Proposed settings drop existing allow rules that audit critical/high; they are never silently carried forward. Emitters for other agents are contributor territory (see ISSUES.md and the hand-mapped Codex example); the internal rule model is agent-neutral.

Robustness: malformed history entries are skipped, never crash the run; scalar JSON lines carry no command; commands over 8192 characters classify `unknown`; config and settings validation fails loudly with the offending field named. Classification is memoised (bounded cache), so large histories with repeated commands stay fast.

Determinism: no network, no clock except accepted-risk expiry (`--as-of`), sorted outputs, input SHA-256 in every report.
