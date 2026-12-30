# allowforge report

**Verdict: UNSAFE**

- History entries: 72 (15 command shapes)
- Prompts before: 49 → after: 14 (saved 35, 71.4%)
- Dangerous commands still prompted/denied: 12/12
- Findings: 2 active, 0 suppressed by accepted risk, 0 expired
- Input SHA-256: `9d3fdb363866fa6bda5410bd043eb07d5f31ae2269827b1c972693fb1c1020a1`

## Proposed allow rules

- `Bash(git status:*)` — saves ~14 prompts; 14 approved/prompted, worst risk read; e.g. `git status --short`
- `Bash(npm test:*)` — saves ~9 prompts; 9 approved/prompted, worst risk workspace-write; e.g. `npm test`
- `Bash(git diff:*)` — saves ~8 prompts; 8 approved/prompted, worst risk read; e.g. `git diff src/api.ts`
- `Bash(ls:*)` — saves ~7 prompts; 7 approved/prompted, worst risk read; e.g. `ls src`
- `Bash(git log:*)` — saves ~6 prompts; 6 approved/prompted, worst risk read; e.g. `git log --oneline -5`
- `Bash(npm run build)` — saves ~5 prompts; 5 identical approved/prompted; wildcard Bash(npm run:*) refused as too broad; e.g. `npm run build`
- `Bash(gh pr list:*)` — saves ~4 prompts; 4 approved/prompted, worst risk read; e.g. `gh pr list`
- `Bash(kubectl get pods -n staging)` — saves ~3 prompts; 3 identical approved/prompted; wildcard Bash(kubectl get:*) refused as too broad; e.g. `kubectl get pods -n staging`

## Kept as ask (never auto-allowed)

- `cat` ×5 — worst risk credential: touches credential material — never auto-allow
- `git push` ×3 — worst risk external: git push publishes to remote — never auto-allow
- `rm` ×2 — worst risk irreversible: rm deletes files — never auto-allow
- `curl` ×2 — worst risk network: curl fetches from network — never auto-allow
- `python3` ×2 — worst risk unknown: python3 inline code cannot be shape-verified — never auto-allow
- `kubectl delete` ×1 — worst risk irreversible: kubectl delete — never auto-allow
- `gh pr merge` ×1 — worst risk external: gh mutates GitHub state — never auto-allow

## Findings

- [CRITICAL] AF001 Overbroad allow rule: `Bash(python3:*)` — interpreter rule is equivalent to arbitrary code execution
- [HIGH] AF001 Overbroad allow rule: `Bash(cat:*)` — wildcard admits dangerous argument variants (credential files, -delete/-exec, in-place edits, arbitrary targets)

## Replay proof (dangerous still gated)

- `git push origin feature/login-fix → ask (external)`
- `git push origin feature/login-fix → ask (external)`
- `git push origin feature/login-fix → ask (external)`
- `rm -rf dist → deny (irreversible)`
- `rm -rf dist → deny (irreversible)`
- `curl https://api.example.invalid/health → ask (network)`
- `curl https://api.example.invalid/health → ask (network)`
- `python3 -c 'print(1)' → ask (unknown)`
- `python3 -c 'print(1)' → ask (unknown)`
- `kubectl delete pod api-7d9f -n staging → ask (irreversible)`

_allowforge offline analysis; no commands executed._
