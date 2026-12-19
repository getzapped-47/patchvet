import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { auditDiff } from '../src/engine.js';
import { formatReport } from '../src/formatters.js';

const fixture = fs.readFileSync(new URL('./fixtures/risky.patch', import.meta.url), 'utf8');

describe('formatters', () => {
  it('renders plain terminal output without ANSI codes when noColor=true', () => {
    const report = auditDiff(fixture);
    const out = formatReport(report, 'terminal', { noColor: true, source: 'risky.patch' });
    assert.ok(out.includes('patchvet v'));
    assert.ok(out.includes('FAIL'));
    assert.ok(out.includes('Risk score'));
    assert.equal(out.includes('\x1b['), false);
  });

  it('renders valid JSON matching report schema', () => {
    const report = auditDiff(fixture);
    const parsed = JSON.parse(formatReport(report, 'json'));
    assert.equal(parsed.tool, 'patchvet');
    assert.equal(parsed.score, report.score);
    assert.equal(parsed.findings.length, report.findings.length);
  });

  it('renders GitHub PR Markdown with sticky marker and remediation details', () => {
    const report = auditDiff(fixture);
    const md = formatReport(report, 'markdown', { source: 'base:main...HEAD' });
    assert.ok(md.startsWith('<!-- patchvet-report -->'));
    assert.ok(md.includes('Risk Audit'));
    assert.ok(md.includes('<details>'));
    assert.ok(md.includes('base:main...HEAD'));
  });

  it('renders valid SARIF 2.1.0 output', () => {
    const report = auditDiff(fixture);
    const sarif = JSON.parse(formatReport(report, 'sarif'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.name, 'patchvet');
    assert.equal(sarif.runs[0].results.length, report.findings.length);
    assert.ok(sarif.runs[0].results.every((r) => ['error', 'warning', 'note'].includes(r.level)));
    assert.ok(sarif.runs[0].results.every((r) => r.locations[0].physicalLocation.region.startLine >= 1));
  });

  it('rejects unknown output format', () => {
    const report = auditDiff('');
    assert.throws(() => formatReport(report, 'xml'), /Unknown format/);
  });
});
