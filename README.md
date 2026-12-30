# allowforge

![allowforge](assets/readme-banner.png)

[![CI](https://github.com/Ajayprakashk7/allowforge/actions/workflows/ci.yml/badge.svg)](https://github.com/Ajayprakashk7/allowforge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)
![Zero runtime dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)

**Turn your coding-agent approval history into least-privilege permission rules — replay-proven, offline, deterministic.**

Coding agents ask permission for shell commands. Anthropic reports users approve ~97% of prompts, so the prompt becomes theatre — until people disable permissions entirely or hand-write allowlists like `Bash(python3:*)` that silently allow arbitrary code. allowforge answers the question nobody could: *what rules should I have, given what I actually approve — and how many prompts would they save without auto-allowing anything dangerous?*

It is **not** a firewall, proxy or sandbox. Nothing is intercepted or executed. It is an offline compiler/auditor that emits reviewable config diffs, with a replay proof over your own history.

## Quick start (< 60 seconds)

Clone-and-run (npm package not yet published):

```bash
git clone https://github.com/Ajayprakashk7/allowforge
cd allowforge && npm ci && npm run build
node dist/cli.js analyze --history examples/history.jsonl --settings examples/settings.json --out examples/report
```

Real output on the bundled fictional fixture (108 entries):

```
**Verdict: UNSAFE**
- Prompts before: 89 → after: 24 (saved 65, 73%)
- Dangerous commands still prompted/denied: 22/22
- [CRITICAL] AF001 Overbroad allow rule: `Bash(python3:*)` — interpreter rule is equivalent to arbitrary code execution
```

With clean settings the same history verdicts **SAFE** and still saves 72.3% of prompts. Classify any single command in one line:

```bash
node dist/cli.js classify "git push --force origin main"   # external, never auto-allow
node dist/cli.js classify "echo \$(rm -rf build)"          # unknown: substitution is never shape-verified
```

Then point it at your own usage — a Claude Code transcript, a Codex rollout, or a simple approval ledger (see [docs/history-format.md](docs/history-format.md)):

```bash
node dist/cli.js analyze --history ~/.claude/projects/<project>/<session>.jsonl \
  --settings .claude/settings.json --out allowforge-report --anonymise
```

Worked, fictional, real-world-shaped examples: [Claude Code](examples/claude-code/README.md) (UNSAFE settings → 71.4% fewer prompts, 12/12 dangerous still gated) and [Codex](examples/codex/README.md) (81.8% saved, 6/6 gated, rules hand-mapped to `prefix_rule` entries).

## What it does

- **Ingests history**: approval-ledger JSONL/JSON/TSV, Claude Code transcripts (`~/.claude/projects/**/*.jsonl`), Codex rollout function calls (including `response_item`-wrapped `exec_command`). Malformed entries are skipped, never crash the run; an empty parse is an error, not a SAFE verdict.
- **Classifies every command shape** with a shell-aware risk taxonomy: `read`, `workspace-write`, `network`, `external`, `credential`, `irreversible`, `unknown`. Compound commands, pipes, redirects, env prefixes, `sudo`, interpreter `-c` payloads, command substitution, `curl` upload vs GET, `git push` vs `git status`, `git branch` vs `git branch -D`, `kubectl get pods` vs `kubectl get secret`, `docker compose ps` vs `down -v`, and more. Flag values don't masquerade as subcommands (`git -C repo status`, `kubectl -n prod get pods`).
- **Synthesises native rules** only for frequent safe shapes — and only as wide as the evidence bounds. Bounded subcommands get wildcards (`Bash(git status:*)`, `Bash(npm test:*)`); shapes whose wildcard would admit unobserved dangerous variants (interpreters, `cat`, `find`, `sed`, `git branch`, `npm run`, `docker compose`, cloud CLIs, DB clients…) get **exact-command rules only** (`Bash(cat package.json)`, never `Bash(cat:*)`). Compound commands get no prefix rule at all.
- **Hard invariant, tested**: irreversible / external / credential / network / unknown shapes are *never* auto-allowed, no matter how often you approved them. A shape is only as safe as its most dangerous observed instance — `cat package.json` cannot launder `cat .env` into an allow rule.
- **Replay proof**: re-runs your history under current vs proposed rules — prompts saved, per-rule savings, and a proof list that every dangerous command still prompts or is denied. Allow matching is strict: `sudo`, env assignments (`LD_PRELOAD=…`), redirects, substitution and `./local-binary` paths never match an allow rule.
- **Audits existing settings**: overbroad rules (`Bash(python3:*)`, `Bash(cat:*)`, `Bash(gh pr *)`, `Read(**)`, `mcp__*`), dead rules, shadowed allow/ask/deny, duplicates. Proposed settings **drop** critical/high overbroad rules instead of carrying them forward.
- **Evidence reports** MD/HTML/JSON with input SHA-256, accepted-risk baseline with expiry (expired suppressions re-fire), anonymiser for sharing (paths, emails, hosts, token shapes), settings diff, CI exit codes (0 SAFE / 1 REVIEW / 2 UNSAFE).

## GitHub Action

Guard committed agent settings in CI so an overbroad rule can't land unnoticed:

```yaml
name: agent-permissions
on: [push, pull_request]
permissions:
  contents: read
jobs:
  allowforge:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Ajayprakashk7/allowforge@v1.1.0
        with:
          settings: .claude/settings.json
          fail-on: unsafe
```

Inputs, outputs, audit-only vs history mode, artifact upload and the accepted-risk burn-down pattern: [docs/github-action.md](docs/github-action.md).

## Usage

```bash
allowforge analyze --history approvals.jsonl [--settings .claude/settings.json] [--config allowforge.json] [--out report/] [--anonymise] [--json] [--as-of YYYY-MM-DD]
allowforge audit   --settings settings.json [--history approvals.jsonl]
allowforge classify "<shell command>"
allowforge diff    --from old.json --to new.json
allowforge --version
```

Config (`allowforge.json`): `minCount` (default 2), `maxRules` (default 60), `anonymise`, and `acceptedRisks: [{id, subject, expires, reason}]` for time-boxed suppressions. Invalid config/settings fail loudly with the offending field named.

Library: `import { classify, synthesise, replay, auditSettings, analyse } from "allowforge"`.

## How it compares

| Approach | Learns from your history | Replay proof before you apply | Audits existing rules | Runtime enforcement | Setup |
|---|---|---|---|---|---|
| Manual allowlist guides / blog posts | No — generic lists | No | No | Via agent settings | Copy-paste, hope the shapes fit your usage |
| Agent built-in prompts / auto-approve modes | Implicitly, opaquely | No | No | Yes, in-agent | Toggle; rules not reviewable as a diff |
| Sandboxing (devcontainer, VM, agent sandbox) | No | No | No | Yes — strongest isolation | Heavier; doesn't reduce prompts inside the sandbox |
| Generic policy engine (e.g. OPA/Rego) | No — you author policy | Only what you write tests for | Only what you encode | If you wire it in | Powerful, but you build the shell taxonomy yourself |
| **allowforge** | **Yes — your transcripts/ledger** | **Yes — prompts saved + dangerous-still-gated, over your history** | **Yes — overbroad/dead/shadowed** | No — emits reviewable config; pair with a sandbox for isolation | Clone, one command, review the diff |

allowforge complements a sandbox rather than replacing one: the sandbox bounds the blast radius, allowforge removes the prompt theatre inside it — with evidence.

## Safety model

Unknown shapes default to ask, never allow. Nothing runs, nothing phones home; transcripts never leave your machine. One honest caveat: prefix-rule semantics belong to your agent. allowforge's replay model is stricter than naive prefix matching (every compound segment must match; substitution/sudo/env/redirect never match an allow) — verify how your agent matches compound commands and substitution before applying proposed rules. See [docs/design.md](docs/design.md) and [SECURITY.md](SECURITY.md). Found a command that classifies safe but isn't? That's a security bug — please report it (fictionalised).

## FAQ

**Does it execute or upload my history?** No. It is fully offline, executes nothing, and has zero runtime dependencies. Reports carry an input SHA-256 so you can prove which history produced them; `--anonymise` scrubs paths, emails, hosts and token shapes before sharing.

**Will it change my settings automatically?** No. It writes `settings.proposed.json` next to the report. You review the diff (`allowforge diff --from .claude/settings.json --to report/settings.proposed.json`) and apply it yourself.

**Why exact-command rules like `Bash(npm run build)` instead of `Bash(npm run:*)`?** Because `npm run:*` also admits `npm run deploy`. Wildcards are only emitted where the subcommand itself bounds the risk; everything else must repeat identically to earn a rule.

**I approved `git push` 50 times. Why no allow rule?** Frequency never overrides risk. External/irreversible/credential/network/unknown shapes stay prompted by design — that is the hard invariant the replay proof checks.

**Why did one `cat .env` block my `cat package.json` rule?** A shape is only as safe as its most dangerous observed instance, including denied entries. Otherwise the benign majority launders the dangerous minority.

**Claude Code or Codex?** History ingestion supports both (plus a generic ledger). The native settings emitter targets Claude Code `Bash(...)` rules today; the [Codex example](examples/codex/README.md) shows the hand-mapping to `prefix_rule` entries, and a Codex emitter is tracked in [ISSUES.md](ISSUES.md).

**A finding is a false positive for my team. Now what?** Add an `acceptedRisks` entry with an expiry date and a reason. It suppresses the finding until expiry, then re-fires — baselines can't silently become permanent.

**Is it on npm?** Not yet — clone-and-run, or use the GitHub Action. Node ≥ 20.

MIT · Node ≥20 · zero runtime dependencies · 76 tests.
