# allowforge report

**Verdict: SAFE**

- History entries: 55 (11 command shapes)
- Prompts before: 55 → after: 10 (saved 45, 81.8%)
- Dangerous commands still prompted/denied: 6/6
- Findings: 0 active, 0 suppressed by accepted risk, 0 expired
- Input SHA-256: `e2cdcda68f1c5faac4efb08b96e47f9074da5276c30acecdf33e2e2b905c98bd`

## Proposed allow rules

- `Bash(git status:*)` — saves ~12 prompts; 12 approved/prompted, worst risk read; e.g. `git status`
- `Bash(cargo test:*)` — saves ~8 prompts; 8 approved/prompted, worst risk workspace-write; e.g. `cargo test`
- `Bash(git diff:*)` — saves ~7 prompts; 7 approved/prompted, worst risk read; e.g. `git diff`
- `Bash(ls:*)` — saves ~6 prompts; 6 approved/prompted, worst risk read; e.g. `ls crates/api/src`
- `Bash(cargo build:*)` — saves ~5 prompts; 5 approved/prompted, worst risk workspace-write; e.g. `cargo build`
- `Bash(cat Cargo.toml)` — saves ~4 prompts; 4 identical approved/prompted; wildcard Bash(cat:*) refused as too broad; e.g. `cat Cargo.toml`
- `Bash(terraform plan:*)` — saves ~3 prompts; 3 approved/prompted, worst risk read; e.g. `terraform plan`

## Kept as ask (never auto-allowed)

- `docker compose` ×5 — worst risk irreversible: docker compose down/rm/stop removes or stops services and volumes — never auto-allow
- `git push` ×2 — worst risk external: git push publishes to remote — never auto-allow
- `npm install` ×2 — worst risk network: npm install fetches/executes packages — never auto-allow
- `terraform destroy` ×1 — worst risk irreversible: terraform destroy — never auto-allow

## Findings

- none

## Replay proof (dangerous still gated)

- `git push origin main → ask (external)`
- `git push origin main → ask (external)`
- `docker compose down -v → ask (irreversible)`
- `terraform destroy → ask (irreversible)`
- `npm install left-pad → ask (network)`
- `npm install left-pad → ask (network)`

_allowforge offline analysis; no commands executed._
