import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { auditDiff } from '../src/engine.js';
import { BUILTIN_RULES } from '../src/rules.js';

function singleFileDiff(filePath, addedLines, removedLines = []) {
  const body = [
    ...removedLines.map((l) => `-${l}`),
    ...addedLines.map((l) => `+${l}`),
  ];
  return [
    `diff --git a/${filePath} b/${filePath}`,
    'index 1111111..2222222 100644',
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -1,${Math.max(1, removedLines.length)} +1,${Math.max(1, addedLines.length)} @@`,
    ...body,
  ].join('\n');
}

describe('auditDiff rules & engine', () => {
  it('passes cleanly on empty or benign diffs', () => {
    assert.equal(auditDiff('').passed, true);
    const benign = singleFileDiff('src/math.js', [
      'export function add(a, b) {',
      '  return a + b;',
      '}',
    ]);
    const report = auditDiff(benign);
    assert.equal(report.passed, true);
    assert.equal(report.score, 0);
    assert.equal(report.findings.length, 0);
  });

  it('detects and redacts synthetic secrets without leaking raw values', () => {
    const fakeKey = 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWx1234';
    const diff = singleFileDiff('src/client.js', [`const apiKey = "${fakeKey}";`]);
    const report = auditDiff(diff);

    assert.equal(report.passed, false);
    const secretFinding = report.findings.find((f) => f.ruleId === 'secret-token');
    assert.ok(secretFinding);
    assert.equal(secretFinding.severity, 'critical');
    assert.equal(secretFinding.snippet.includes(fakeKey), false);
    assert.equal(secretFinding.snippet.includes('***REDACTED***'), true);
  });

  it('ignores placeholder secrets and markdown docs for secret rules', () => {
    const diffDoc = singleFileDiff('README.md', ['const key = "sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWx1234"']);
    assert.equal(auditDiff(diffDoc).findings.filter((f) => f.ruleId === 'secret-token').length, 0);

    const diffPlaceholder = singleFileDiff('src/config.js', ['const apiKey = "your_placeholder_api_key_value";']);
    assert.equal(auditDiff(diffPlaceholder).findings.filter((f) => f.ruleId === 'secret-hardcoded-credential').length, 0);
  });

  it('flags committed .env files but allows .env.example', () => {
    const envDiff = singleFileDiff('.env.production', ['SECRET=1']);
    assert.ok(auditDiff(envDiff).findings.some((f) => f.ruleId === 'secret-env-file'));

    const exampleDiff = singleFileDiff('.env.example', ['SECRET=replace_me']);
    assert.equal(auditDiff(exampleDiff).findings.some((f) => f.ruleId === 'secret-env-file'), false);
  });

  it('detects CI script injection, write-all permissions, pull_request_target, and unpinned actions', () => {
    const diff = singleFileDiff('.github/workflows/pr.yml', [
      'on:',
      '  pull_request_target:',
      'permissions: write-all',
      'jobs:',
      '  check:',
      '    steps:',
      '      - uses: actions/checkout@main',
      '      - run: |',
      '          echo "${{ github.event.pull_request.title }}"',
    ]);

    const ids = new Set(auditDiff(diff).findings.map((f) => f.ruleId));
    assert.ok(ids.has('ci-pull-request-target'));
    assert.ok(ids.has('ci-write-all-permissions'));
    assert.ok(ids.has('ci-unpinned-action'));
    assert.ok(ids.has('ci-script-injection'));
    assert.ok(ids.has('ci-workflow-modified'));
  });

  it('detects lifecycle scripts and unpinned git dependency sources (including single-line JSON)', () => {
    const diff = singleFileDiff('package.json', [
      '    "postinstall": "node install.js",',
      '    "foo": "git+https://github.com/org/foo.git"',
    ]);
    const ids = new Set(auditDiff(diff).findings.map((f) => f.ruleId));
    assert.ok(ids.has('deps-lifecycle-script'));
    assert.ok(ids.has('deps-unpinned-source'));

    const singleLine = singleFileDiff('package.json', [
      '{ "name": "demo", "scripts": { "test": "node --test", "postinstall": "node x.js" }, "dependencies": { "bad": "latest" } }',
    ]);
    const singleIds = new Set(auditDiff(singleLine).findings.map((f) => f.ruleId));
    assert.ok(singleIds.has('deps-lifecycle-script'));
    assert.ok(singleIds.has('deps-unpinned-source'));
  });

  it('detects skipped tests and removed assertions without replacement (including same-line assertions)', () => {
    const diff = singleFileDiff(
      'test/user.test.js',
      ['test.skip("works", () => {});'],
      [
        'test("works", () => {',
        '  expect(a).toBe(1);',
        '  expect(b).toBe(2);',
        '});',
      ],
    );
    const ids = new Set(auditDiff(diff).findings.map((f) => f.ruleId));
    assert.ok(ids.has('test-skipped-or-focused'));
    assert.ok(ids.has('test-assertions-removed'));

    const sameLine = singleFileDiff(
      'test/inline.test.js',
      ['test("ok", () => {});'],
      ['test("ok", () => { assert.equal(1, 1); assert.equal(2, 2); });'],
    );
    assert.ok(auditDiff(sameLine).findings.some((f) => f.ruleId === 'test-assertions-removed'));
  });

  it('honors inline patchvet-ignore directives and reports suppressed count', () => {
    const diff = singleFileDiff('src/dyn.js', [
      '// patchvet-ignore: sec-eval-or-function',
      'const value = eval("1 + 1");',
    ]);
    const report = auditDiff(diff);
    assert.equal(report.findings.some((f) => f.ruleId === 'sec-eval-or-function'), false);
    assert.equal(report.summary.suppressed, 1);
  });

  it('supports rule overrides, ignore globs, and custom rules', () => {
    const diff = singleFileDiff('src/service.js', ['// FIXME: refactor later']);
    const report = auditDiff(diff, {
      failOn: 'medium',
      customRules: [
        {
          id: 'custom-no-fixme',
          severity: 'high',
          message: 'No FIXME comments allowed.',
          pattern: 'FIXME',
          paths: ['src/**'],
        },
      ],
    });
    assert.equal(report.passed, false);
    assert.ok(report.findings.some((f) => f.ruleId === 'custom-no-fixme'));

    const ignored = auditDiff(diff, { ignore: ['src/**'] });
    assert.equal(ignored.passed, true);
    assert.equal(ignored.stats.ignoredFiles, 1);
  });

  it('produces rich deterministic findings on the risky.patch fixture', () => {
    const fixture = fs.readFileSync(new URL('./fixtures/risky.patch', import.meta.url), 'utf8');
    const report = auditDiff(fixture);
    assert.equal(report.passed, false);
    assert.ok(report.score >= 70);
    assert.equal(report.riskLevel, 'critical');
    assert.ok(report.summary.critical >= 1);
    assert.ok(report.summary.high >= 3);
    assert.ok(BUILTIN_RULES.length >= 25);
  });
});
