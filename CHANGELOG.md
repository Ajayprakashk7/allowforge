# Changelog

## 1.1.0 — 2026-12-30
Production-hardening release; 76 tests (was 45).

- **GitHub Action**: composite `action.yml` + `scripts/github-action.sh` runner (inputs via env, never shell-interpolated), `fail-on: unsafe|review|never`, verdict/report-dir/prompts-saved outputs, job-summary report, audit-only or history+replay mode. Docs in `docs/github-action.md`; CI self-tests the action.
- **Wildcard discipline (safety fix)**: shapes whose wildcard would admit unobserved dangerous argument variants — interpreters, `cat`/`head`/`grep`/`find`/`sed`/`awk`, file-mutating tools, `git branch`/`tag`/`stash`/`remote`/`checkout`/`restore`, `npm run`, `docker compose`/`inspect`/`logs`, `kubectl get`, cloud CLIs, DB clients — now synthesise exact-command rules only, never e.g. `Bash(node:*)` or `Bash(cat:*)`. Compound commands no longer synthesise unmatchable prefix rules.
- **Strict allow matching (safety fix)**: `sudo`, env assignments, redirects, command/process substitution and non-system program paths (`./ls`) never match an allow rule in replay/decide; deny/ask matching stays broad.
- **Proposed settings (safety fix)**: `emitClaudeSettings` now drops critical/high overbroad rules exactly like `analyse` instead of carrying them forward; redundant ask rules shadowed by deny are omitted.
- **Classifier hardening**: command/process substitution is `unknown`; empty/oversized (>8192 chars) commands are `unknown`; `env`/`printenv` dumps are `credential`; credential-file variants (`.env.local`, `id_ed25519`, `.p12`, `.npmrc`…); `git branch -D`/`tag -d`/`stash drop`/`checkout --` are `irreversible`; flag values no longer masquerade as subcommands (`git -C`, `kubectl -n`, `npm --prefix`, `docker --context`); `kubectl get secret` is `credential`; `docker compose down -v` is `irreversible`; more `curl`/`wget` upload spellings; `terraform plan -destroy`; `npx` is `network`.
- **Robust parsing**: malformed history entries are skipped instead of crashing; scalar JSON lines carry no command; malformed JSON-array history and invalid settings/config fail loudly with the field named; config caps (`minCount` ≤ 1,000,000, `maxRules` ≤ 1000) and strict `acceptedRisks` validation. Codex `response_item`-wrapped `exec_command` (`cmd` argument) ingestion.
- **Audit**: argument-variant wildcards (`Bash(cat:*)`, `Bash(git branch:*)`…) are HIGH; non-Bash overbreadth (`*`, `Read(**)`, `WebFetch(*)`, `mcp__*`) reported as AF007.
- **CLI**: `--version`, unknown commands/flags and missing flag values exit 2, `audit`/`diff` require their files, zero-entry history is an error instead of SAFE, `--as-of` validated.
- **Examples**: fictional real-world-shaped Claude Code and Codex walkthroughs under `examples/claude-code/` and `examples/codex/` with real generated reports.
- **Performance**: bounded memoisation of classification for large histories.
- Anonymiser also covers Windows user paths, `/root/...`, and common token shapes.

## 1.0.0 — 2026-12-30
Initial release: history ingestion (ledger/Claude/Codex), shell risk taxonomy, rule synthesis with hard never-allow invariant, replay proof, settings audit, accepted-risk baseline with expiry, anonymiser, MD/HTML/JSON evidence reports, settings diff, CLI + library, 45 tests.
