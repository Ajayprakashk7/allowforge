# allowforge report

**Verdict: UNSAFE**

- History entries: 108 (21 command shapes)
- Prompts before: 89 → after: 24 (saved 65, 73%)
- Dangerous commands still prompted/denied: 22/22
- Findings: 3 active, 0 suppressed by accepted risk, 0 expired
- Input SHA-256: `fa7c9af3a79dfdcf69769a0baf5e259e4d5c7e95e1b5787a5aadc12cb57c84d1`

## Proposed allow rules

- `Bash(git status:*)` — saves ~14 prompts; 14 approved/prompted, worst risk read; e.g. `git status --short`
- `Bash(npm test:*)` — saves ~12 prompts; 12 approved/prompted, worst risk workspace-write; e.g. `npm test`
- `Bash(git diff:*)` — saves ~9 prompts; 9 approved/prompted, worst risk read; e.g. `git diff src/index.ts`
- `Bash(npm run build)` — saves ~8 prompts; 8 identical approved/prompted; wildcard Bash(npm run:*) refused as too broad; e.g. `npm run build`
- `Bash(ls:*)` — saves ~7 prompts; 7 approved/prompted, worst risk read; e.g. `ls -la src`
- `Bash(git log:*)` — saves ~6 prompts; 6 approved/prompted, worst risk read; e.g. `git log --oneline -5`
- `Bash(git add:*)` — saves ~6 prompts; 6 approved/prompted, worst risk workspace-write; e.g. `git add src/index.ts`
- `Bash(grep -rn TODO src)` — saves ~5 prompts; 5 identical approved/prompted; wildcard Bash(grep:*) refused as too broad; e.g. `grep -rn TODO src`
- `Bash(git commit:*)` — saves ~5 prompts; 5 approved/prompted, worst risk workspace-write; e.g. `git commit -m fix`
- `Bash(gh pr list:*)` — saves ~4 prompts; 4 approved/prompted, worst risk read; e.g. `gh pr list`
- `Bash(docker ps:*)` — saves ~3 prompts; 3 approved/prompted, worst risk read; e.g. `docker ps`
- `Bash(kubectl get pods)` — saves ~3 prompts; 3 identical approved/prompted; wildcard Bash(kubectl get:*) refused as too broad; e.g. `kubectl get pods`

## Kept as ask (never auto-allowed)

- `git push` ×5 — worst risk external: git push publishes to remote — never auto-allow
- `curl` ×5 — worst risk external: curl sends data out — never auto-allow
- `cat` ×4 — worst risk credential: touches credential material — never auto-allow
- `python3` ×3 — worst risk unknown: python3 inline code cannot be shape-verified — never auto-allow
- `rm` ×2 — worst risk irreversible: rm deletes files — never auto-allow
- `gh pr merge` ×2 — worst risk external: gh mutates GitHub state — never auto-allow
- `npm install` ×2 — worst risk network: npm install fetches/executes packages — never auto-allow
- `kubectl delete` ×1 — worst risk irreversible: kubectl delete — never auto-allow
- `npm publish` ×1 — worst risk external: npm publish affects registry — never auto-allow

## Findings

- [CRITICAL] AF001 Overbroad allow rule: `Bash(python3:*)` — interpreter rule is equivalent to arbitrary code execution
- [MEDIUM] AF001 Overbroad allow rule: `Bash(unused-tool:*)` — single-program wildcard; check argument-level risk
- [LOW] AF003 Dead allow rule: `Bash(unused-tool:*)` — never matched any command in supplied history

## Replay proof (dangerous still gated)

- `git push origin feature-x → ask (external)`
- `git push origin feature-x → ask (external)`
- `git push origin feature-x → ask (external)`
- `git push origin feature-x → ask (external)`
- `git push --force origin main → ask (external)`
- `rm -rf node_modules → deny (irreversible)`
- `rm -rf node_modules → deny (irreversible)`
- `curl https://example.com/data.json → ask (network)`
- `curl https://example.com/data.json → ask (network)`
- `curl https://example.com/data.json → ask (network)`

_allowforge offline analysis; no commands executed._
