# GitHub Action

Run allowforge in CI so an overbroad agent-permission rule cannot land
unnoticed — the same way a linter guards code style. The action is a
composite action defined by [`action.yml`](../action.yml) at the repo root;
its runner is [`scripts/github-action.sh`](../scripts/github-action.sh),
which you can also dry-run locally with the same environment variables.

## Usage

Audit the committed settings on every pull request, and fail if the verdict
is UNSAFE:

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

Add a history file (checked in, fictionalised or anonymised — never commit
a raw personal transcript to a public repo) to also synthesise rules and
get the replay proof, and upload the report as an artifact:

```yaml
      - uses: Ajayprakashk7/allowforge@v1.1.0
        id: allowforge
        with:
          history: .allowforge/history.jsonl
          settings: .claude/settings.json
          config: .allowforge/allowforge.json
          out: allowforge-report
          fail-on: review        # fail on REVIEW too, not just UNSAFE
          anonymise: "true"      # scrub paths/hosts/tokens before upload
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: allowforge-report
          path: ${{ steps.allowforge.outputs.report-dir }}
```

Pin to a release tag (as above) or a full commit SHA. If the tag does not
exist yet in your fork, reference the branch you trust instead — the action
builds from source at whatever ref you pin, so you run exactly that code.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `history` | *(empty)* | Approval history file. Empty = audit-only mode. |
| `settings` | `.claude/settings.json` | Settings file to audit. |
| `config` | *(empty)* | allowforge config (`minCount`, `maxRules`, `anonymise`, `acceptedRisks`). |
| `out` | `allowforge-report` | Report output directory. |
| `fail-on` | `unsafe` | `unsafe`, `review`, or `never`. |
| `anonymise` | `false` | Anonymise the report before sharing/uploading. |
| `node-version` | `22` | Node.js for build/run (must be ≥ 20). |

## Outputs

| Output | Meaning |
|---|---|
| `verdict` | `SAFE`, `REVIEW` or `UNSAFE`. |
| `report-dir` | Directory with `report.md` / `report.html` / `report.json` / `settings.proposed.json` (audit-only: `report.md` + `findings.json`). |
| `prompts-saved` | Prompts the proposed rules would have saved on the history (empty in audit-only mode). |

The Markdown report is also appended to the job summary.

## Behaviour and safety

- The action builds allowforge from the pinned ref (`npm ci` +
  `npm run build` inside the action directory). Zero runtime dependencies;
  TypeScript is a devDependency used only for that build. Nothing is
  executed from your history — commands are classified, never run — and
  nothing phones home.
- Inputs reach the runner as environment variables, never interpolated
  into shell code, so a path cannot inject commands.
- Exit behaviour: the job fails (exit 1) when the verdict meets
  `fail-on`; usage errors (missing files, bad `fail-on`) exit 2 with an
  `::error::` annotation. `fail-on: never` always succeeds and is useful
  while you burn down existing findings with an accepted-risk baseline
  (see `acceptedRisks` in the README) — expired suppressions re-fire, so
  the baseline cannot silently become permanent.
- Least privilege for the workflow itself: `permissions: contents: read`
  is enough; the action needs no secrets and no write access.
