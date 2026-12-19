# patchvet

Deterministic PR and git diff risk auditor for open-source maintainers.

AI coding agents and automated tooling make pull requests faster to open than to review. `patchvet` inspects **only the changed lines** in any git diff and flags high-signal risks before human review—silently skipped tests, GitHub Actions script injection, leaked tokens (always redacted in output), lifecycle scripts, disabled TLS verification, governance edits, and oversized diffs.

- **Zero runtime dependencies** — pure ESM on Node.js >= 20 (`node:` built-ins only)
- **Zero LLM calls, zero API keys, zero code uploads** — runs offline in milliseconds
- **Explainable 0–100 risk score** with deterministic exit codes (`0` pass, `1` fail, `2` error)
- **Four output formats** — `terminal`, `json`, `markdown` (GitHub PR comment), and `sarif` (2.1.0 for GitHub Code Scanning)
- **Ready-to-use composite GitHub Action** (`action.yml`)
- **Configurable via `.patchvet.json`** with glob ignores, rule overrides, and custom regex rules

---

## Quick Start

Run directly from a local clone or after publishing to npm:

```bash
# Audit working tree changes against HEAD
patchvet

# Audit staged changes before committing
patchvet --staged

# Audit a PR branch against main
patchvet --base main

# Pipe any unified diff from stdin
git diff origin/main...HEAD | patchvet --stdin --format markdown

# Output SARIF 2.1.0 for GitHub Code Scanning
patchvet --base origin/main --format sarif --output patchvet.sarif
```

Other commands:

```bash
patchvet init                    # Create a starter .patchvet.json
patchvet rules                   # List all built-in rules (supports --format json|markdown)
patchvet explain ci-script-injection
```

---

## What It Checks

`patchvet` ships with **27 deterministic built-in rules** across 7 categories:

| Category | Examples |
| --- | --- |
| **secrets** | Provider API keys (OpenAI, GitHub, AWS, Slack, Stripe, Google), PEM private keys, high-entropy hardcoded credentials, committed `.env` files (matched values are redacted in reports) |
| **ci** | GitHub Actions `${{ github.event.* }}` expression injection in `run:` blocks, `permissions: write-all`, `pull_request_target` triggers, unpinned `@main`/`@master` refs, workflow modifications |
| **supply-chain** | New `preinstall`/`install`/`postinstall`/`prepare` lifecycle scripts, unpinned/git/HTTP dependency URLs, lockfile edits without matching manifest changes |
| **security** | `eval`/`new Function`, shell `exec` string interpolation / `shell=True`, `curl ... \| sh`, disabled TLS verification, `innerHTML`/`dangerouslySetInnerHTML`, `chmod 777` |
| **tests** | Skipped/focused tests (`.skip`, `.only`, `@pytest.mark.skip`, `t.Skip`), deleted test files, removed assertions without replacement, `--passWithNoTests` |
| **governance** | Edits to `LICENSE`, `SECURITY.md`, `CODEOWNERS`, `dependabot.yml`, `.gitignore`; added linter/typechecker suppressions (`eslint-disable`, `@ts-ignore`, `# noqa`) |
| **scope & hygiene** | Oversized diffs exceeding `maxFiles`/`maxLines`, binary files added, leftover debugger statements, `console.log` in non-test source |

Run `patchvet rules` for the full live table or `patchvet explain <rule-id>` for rationale and remediation guidance.

---

## Configuration (`.patchvet.json`)

Create a `.patchvet.json` in your repo root (or run `patchvet init`). See [`.patchvet.example.json`](./.patchvet.example.json):

```json
{
  "failOn": "high",
  "maxScore": 60,
  "maxFiles": 25,
  "maxLines": 800,
  "ignore": ["dist/**", "build/**", "coverage/**", "**/*.min.js"],
  "rules": {
    "scope-console-log": "low",
    "ci-workflow-modified": "off"
  },
  "customRules": [
    {
      "id": "custom-no-fixme",
      "severity": "low",
      "message": "Link an issue before merging FIXME comments.",
      "pattern": "\\bFIXME\\b",
      "target": "added",
      "paths": ["src/**"]
    }
  ]
}
```

### Inline Suppressions

To suppress a specific finding on an intentionally reviewed line, add a comment on the same line or the line immediately above:

```js
// patchvet-ignore: sec-eval-or-function
const result = eval(trustedConstantExpression);
```

Suppressed findings are still counted in `summary.suppressed` so nothing is hidden silently.

---

## Programmatic API

```js
import { auditDiff, formatMarkdown } from 'patchvet';

const report = auditDiff(unifiedDiffString, {
  failOn: 'high',
  maxScore: 50,
});

console.log(report.passed, report.score, report.summary);
console.log(formatMarkdown(report));
```

Full TypeScript declarations are bundled in [`types/index.d.ts`](./types/index.d.ts).

---

## GitHub Actions Usage

Use the bundled composite action (or copy [`.github/workflows/patchvet.yml`](./.github/workflows/patchvet.yml)):

```yaml
name: patchvet

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: getzapped-47/patchvet@v0.1.0
        with:
          format: markdown
          fail-on: high
          max-score: '60'
```

---

## Development

```bash
npm run check         # Syntax check all source modules
npm test              # Run Node's built-in test runner
npm run dogfood       # Inspect terminal output on the sample risky patch fixture
```

---

## Roadmap

- Optional pre-commit hook installer (`patchvet install-hook`)
- Additional language analyzers (Go, Rust, Python dependency manifests)
- SARIF baseline / diff-to-baseline suppression mode
- GitHub Action Marketplace publication

Contributions are welcome — see [CONTRIBUTING.md](./CONTRIBUTING.md).

## Security

Please report security vulnerabilities privately as described in [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE)
