# Contributing to patchvet

Thank you for helping improve `patchvet`! Contributions of bug reports, documentation improvements, new rules, and test coverage are all welcome.

## Guiding Principles

1. **Zero runtime dependencies.** Core modules rely only on Node.js built-ins (`node:*`).
2. **Deterministic & offline-first.** Rules must produce reproducible results with zero network calls.
3. **Low false-positive rate.** Prefer high-signal checks scoped to changed lines over noisy regexes.
4. **Never leak secrets.** Any rule inspecting credentials must redact matched values in snippets.

## Local Setup

Requirements: Node.js >= 20 and Git.

```bash
git clone https://github.com/getzapped-47/patchvet.git
cd patchvet
npm run check
npm test
```

## Adding a Built-In Rule

1. Add the rule object to `BUILTIN_RULES` in `src/rules.js` with:
   - `id` (kebab-case prefixed by category, e.g., `ci-...`, `sec-...`, `test-...`)
   - `category`, `severity`, `weight`, `title`, `description`, `remediation`, `example`
   - `check(ctx)` returning `{ file, line, message, snippet }` items
2. Add both a **positive test** (triggers on risky diff) and a **negative test** (does not trigger on safe diff / comment / doc) in `test/rules-engine.test.js`.
3. Run `npm run check && npm test`.

## Pull Request Checklist

- Clear title and concise description of the problem solved.
- Tests added or updated for behavior changes.
- Documentation updated if CLI flags, config fields, or rules changed.
- `npm run check` and `npm test` pass locally.
