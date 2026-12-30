# allowforge

![allowforge](assets/readme-banner.png)

**Turn your coding-agent approval history into least-privilege permission rules — replay-proven, offline, deterministic.**

Coding agents ask permission for shell commands. Anthropic reports users approve ~97% of prompts, so the prompt becomes theatre — until people disable permissions entirely or hand-write allowlists like `Bash(python3:*)` that silently allow arbitrary code. allowforge answers the question nobody could: *what rules should I have, given what I actually approve — and how many prompts would they save without auto-allowing anything dangerous?*

It is **not** a firewall or proxy. Nothing is intercepted or executed. It is an offline compiler/auditor that emits reviewable config diffs.

## What it does

- **Ingests history**: approval-ledger JSONL/JSON/TSV, Claude Code transcripts (`~/.claude/projects/**/*.jsonl`), Codex rollout function calls.
- **Classifies every command shape** with a shell-aware risk taxonomy: `read`, `workspace-write`, `network`, `external`, `credential`, `irreversible`, `unknown`. Compound commands, pipes, redirects, env prefixes, `sudo`, interpreter `-c` payloads, `curl` upload vs GET, `git push` vs `git status`, `kubectl get` vs `delete`, and more.
- **Synthesises native rules** (`Bash(git status:*)` style allow/ask) only for frequent safe shapes.
- **Hard invariant, tested**: irreversible / external / credential / network / unknown shapes are *never* auto-allowed, no matter how often you approved them. A shape is only as safe as its most dangerous observed instance — `cat package.json` cannot launder `cat .env` into `Bash(cat:*)`.
- **Replay proof**: re-runs your history under current vs proposed rules — prompts saved, and a proof list that every dangerous command still prompts or is denied.
- **Audits existing settings**: overbroad rules (`Bash(python3:*)`, `Bash(gh pr *)`), dead rules, shadowed allow/ask/deny, duplicates.
- **Evidence reports** MD/HTML/JSON with input SHA-256, accepted-risk baseline with expiry (expired suppressions re-fire), anonymiser for sharing, settings diff, CI exit codes (0 SAFE / 1 REVIEW / 2 UNSAFE).

## Quick start (clone-and-run; npm not yet published)

```bash
git clone https://github.com/Ajayprakashk7/allowforge
cd allowforge && npm install && npm run build
node dist/cli.js analyze --history examples/history.jsonl --settings examples/settings.json --out examples/report
```

Real output on the bundled fictional fixture (108 entries):

```
**Verdict: UNSAFE**
- Prompts before: 89 → after: 24 (saved 65, 73%)
- Dangerous commands still prompted/denied: 22/22
- [CRITICAL] AF001 Overbroad allow rule: `Bash(python3:*)` — interpreter rule is equivalent to arbitrary code execution
```

With clean settings the same history verdicts SAFE and still saves 72.3% of prompts.

## Usage

```bash
allowforge analyze --history approvals.jsonl [--settings .claude/settings.json] [--config allowforge.json] [--out report/] [--anonymise] [--json]
allowforge audit   --settings settings.json [--history approvals.jsonl]
allowforge classify "git push --force origin main"
allowforge diff    --from old.json --to new.json
```

Library: `import { classify, synthesise, replay, auditSettings, analyse } from "allowforge"`.

## Safety model

Unknown shapes default to ask, never allow. Proposed settings drop existing critical/high overbroad allow rules. Nothing runs, nothing phones home; transcripts never leave your machine. See [docs/design.md](docs/design.md) and [SECURITY.md](SECURITY.md).

MIT · Node ≥20 · zero runtime dependencies · 45 tests.
