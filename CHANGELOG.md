# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-19

### Added
- Zero-dependency unified git diff parser supporting added, deleted, modified, renamed, copied, and binary files.
- 27 deterministic audit rules across 7 categories (`secrets`, `ci`, `supply-chain`, `security`, `tests`, `governance`, `scope`/`hygiene`).
- Automatic secret redaction for credential-related findings.
- Deterministic 0–100 risk score calculator with diminishing returns per repeated rule.
- `.patchvet.json` configuration loader with upward discovery, glob ignores, rule severity overrides, and custom regex rules.
- Inline suppression support (`// patchvet-ignore: <rule-id>`) with transparent reporting of suppressed counts.
- Output formatters: `terminal`, `json`, `markdown` (GitHub PR comment), and `sarif` (2.1.0).
- CLI commands: `audit` (default), `init`, `rules`, and `explain`.
- Composite GitHub Action (`action.yml`), CI workflow, and dogfooding PR audit workflow.
- Full TypeScript declarations (`types/index.d.ts`) and built-in Node test suite.
