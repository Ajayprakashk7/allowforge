# Design

Pipeline: parse history -> classify shapes -> synthesise rules -> replay -> audit -> report.

Risk taxonomy (worst wins across compound segments): read < workspace-write < unknown < network < external < credential < irreversible. Only read/workspace-write shapes may be synthesised into allow rules. Group safety is the maximum risk observed for that shape, including denied entries.

Rule matching mirrors Claude Code `Bash(prefix:*)` semantics with deny > ask > allow precedence. Emitters for other agents are contributor territory (see ISSUES.md); the internal rule model is agent-neutral.

Determinism: no network, no clock except accepted-risk expiry (`--as-of`), sorted outputs, input SHA-256 in every report.
