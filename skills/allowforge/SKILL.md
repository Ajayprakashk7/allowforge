---
name: allowforge
description: Compile least-privilege coding-agent permission rules from approval history and audit existing settings. Use when a user complains about permission prompt fatigue, overbroad allowlists, or wants replay-proven rule changes.
---
Run `allowforge analyze --history <ledger-or-transcript> --settings <settings.json> --out report/`. Present verdict, prompts saved, dangerous-still-gated proof, and findings. Never apply proposed settings without user review. In CI, use the composite GitHub Action (`docs/github-action.md`) with `fail-on: unsafe`. Never suggest allow rules for irreversible/external/credential shapes. Anonymise (`--anonymise`) before sharing reports.
