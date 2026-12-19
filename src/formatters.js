import { BUILTIN_RULES } from './rules.js';
import { VERSION } from './engine.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
};

/**
 * Determine whether ANSI colors should be used.
 * @param {boolean | undefined} forceNoColor
 * @returns {boolean}
 */
function shouldUseColor(forceNoColor) {
  if (forceNoColor) return false;
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== '') return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

/**
 * Wrap text in ANSI codes when color is enabled.
 * @param {string} text
 * @param {string} code
 * @param {boolean} enabled
 * @returns {string}
 */
function paint(text, code, enabled) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

/**
 * Map severity to ANSI color code.
 * @param {string} severity
 * @returns {string}
 */
function severityColor(severity) {
  switch (severity) {
    case 'critical': return ANSI.magenta;
    case 'high': return ANSI.red;
    case 'medium': return ANSI.yellow;
    default: return ANSI.cyan;
  }
}

/**
 * Escape Markdown table cell characters.
 * @param {string} value
 * @returns {string}
 */
function escapeMd(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Format an ASCII risk score bar of fixed width.
 * @param {number} score
 * @param {number} [width]
 * @returns {string}
 */
function riskBar(score, width = 20) {
  const filled = Math.max(0, Math.min(width, Math.round((score / 100) * width)));
  return `${'█'.repeat(filled)}${'░'.repeat(width - filled)}`;
}

/**
 * Render an audit report for terminal display.
 * @param {object} report
 * @param {{ noColor?: boolean, source?: string }} [options]
 * @returns {string}
 */
export function formatTerminal(report, options = {}) {
  const color = shouldUseColor(options.noColor);
  const lines = [];

  const statusText = report.passed ? 'PASS' : 'FAIL';
  const statusBadge = paint(
    ` ${statusText} `,
    `${ANSI.bold}${report.passed ? ANSI.green : ANSI.red}`,
    color,
  );
  const sourceLabel = options.source ? ` (${options.source})` : '';

  lines.push(
    `${paint(`patchvet v${report.version}`, ANSI.bold, color)}${sourceLabel}  ${statusBadge}`,
  );
  lines.push('');

  const barColor = report.score >= 70
    ? ANSI.red
    : report.score >= 40
      ? ANSI.yellow
      : ANSI.green;
  lines.push(
    `Risk score : ${paint(String(report.score).padStart(3, ' '), ANSI.bold, color)}/100 ` +
    `${paint(riskBar(report.score), barColor, color)}  (${report.riskLevel})`,
  );
  lines.push(
    `Scope      : ${report.stats.filesChanged} file(s), ` +
    `+${report.stats.additions}/-${report.stats.deletions} lines` +
    (report.stats.ignoredFiles > 0 ? `, ${report.stats.ignoredFiles} ignored` : ''),
  );
  lines.push(
    `Findings   : ${report.summary.critical} critical, ${report.summary.high} high, ` +
    `${report.summary.medium} medium, ${report.summary.low} low` +
    (report.summary.suppressed > 0 ? ` (${report.summary.suppressed} suppressed)` : ''),
  );

  if (report.findings.length === 0) {
    lines.push('');
    lines.push(paint('No risk findings detected in this diff.', ANSI.green, color));
  } else {
    lines.push('');
    for (const f of report.findings) {
      const sevLabel = paint(
        f.severity.toUpperCase().padEnd(8, ' '),
        `${ANSI.bold}${severityColor(f.severity)}`,
        color,
      );
      const location = paint(`${f.file}:${f.line}`, ANSI.bold, color);
      const ruleTag = paint(`[${f.ruleId}]`, ANSI.dim, color);
      lines.push(`${sevLabel} ${location}  ${ruleTag}`);
      lines.push(`         ${f.message}`);
      if (f.snippet) {
        lines.push(`         ${paint(`> ${f.snippet}`, ANSI.dim, color)}`);
      }
      lines.push(`         ${paint(`Fix: ${f.remediation}`, ANSI.dim, color)}`);
      lines.push('');
    }
  }

  if (!report.passed && report.failReasons.length > 0) {
    lines.push(paint('Gate failed:', `${ANSI.bold}${ANSI.red}`, color));
    for (const reason of report.failReasons) {
      lines.push(`  - ${reason}`);
    }
  }

  return `${lines.join('\n').trimEnd()}\n`;
}

/**
 * Render an audit report as formatted JSON.
 * @param {object} report
 * @returns {string}
 */
export function formatJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * Render an audit report as a GitHub Pull Request Markdown comment.
 * Includes a hidden marker (`<!-- patchvet-report -->`) so CI workflows can update comments in place.
 * @param {object} report
 * @param {{ source?: string }} [options]
 * @returns {string}
 */
export function formatMarkdown(report, options = {}) {
  const badge = report.passed ? 'PASS' : 'FAIL';
  const indicator = report.passed ? '✅' : '🚨';
  const lines = [
    '<!-- patchvet-report -->',
    `## ${indicator} patchvet Risk Audit — **${badge}**`,
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Risk score | **${report.score}/100** (${report.riskLevel}) |`,
    `| Files changed | ${report.stats.filesChanged} (\`+${report.stats.additions}\` / \`-${report.stats.deletions}\`) |`,
    `| Findings | ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low |`,
    `| Gate policy | \`failOn: ${report.failOn}\`, \`maxScore: ${report.maxScore}\` |`,
  ];

  if (options.source) {
    lines.push(`| Diff source | \`${escapeMd(options.source)}\` |`);
  }
  if (report.summary.suppressed > 0) {
    lines.push(`| Inline suppressed | ${report.summary.suppressed} |`);
  }

  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No deterministic risk findings were detected in this diff.');
  } else {
    lines.push('### Findings');
    lines.push('');
    lines.push('| Severity | Location | Rule | Message |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of report.findings) {
      lines.push(
        `| **${f.severity}** | \`${escapeMd(`${f.file}:${f.line}`)}\` | \`${escapeMd(f.ruleId)}\` | ${escapeMd(f.message)} |`,
      );
    }

    lines.push('');
    lines.push('<details>');
    lines.push('<summary>Remediation guidance</summary>');
    lines.push('');
    const seen = new Set();
    for (const f of report.findings) {
      if (seen.has(f.ruleId)) continue;
      seen.add(f.ruleId);
      lines.push(`- **\`${f.ruleId}\`** (${f.title}): ${f.remediation}`);
    }
    lines.push('');
    lines.push('</details>');
  }

  if (!report.passed && report.failReasons.length > 0) {
    lines.push('');
    lines.push('> **Gate failure:** ' + report.failReasons.join(' '));
  }

  lines.push('');
  lines.push(`<sub>Generated deterministically by [patchvet](https://github.com/getzapped-47/patchvet) v${report.version} — zero LLM calls, zero external uploads.</sub>`);

  return `${lines.join('\n')}\n`;
}

/**
 * Map patchvet severity to SARIF 2.1.0 result level.
 * @param {string} severity
 * @returns {'error' | 'warning' | 'note'}
 */
function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Render an audit report as SARIF 2.1.0 JSON for GitHub Code Scanning / Security tab.
 * @param {object} report
 * @returns {string}
 */
export function formatSarif(report) {
  const ruleMap = new Map();
  for (const rule of BUILTIN_RULES) {
    ruleMap.set(rule.id, {
      id: rule.id,
      name: rule.id,
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      help: { text: rule.remediation },
      defaultConfiguration: { level: sarifLevel(rule.severity) },
      properties: {
        tags: ['patchvet', rule.category, rule.severity],
      },
    });
  }

  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.title || f.ruleId },
        fullDescription: { text: f.message },
        help: { text: f.remediation || 'Review this finding.' },
        defaultConfiguration: { level: sarifLevel(f.severity) },
        properties: {
          tags: ['patchvet', f.category, f.severity],
        },
      });
    }
  }

  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'patchvet',
            version: report.version || VERSION,
            informationUri: 'https://github.com/getzapped-47/patchvet',
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.file === '.' ? 'README.md' : f.file,
                  uriBaseId: '%SRCROOT%',
                },
                region: {
                  startLine: Math.max(1, f.line || 1),
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            category: f.category,
            snippet: f.snippet,
          },
        })),
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

/**
 * Format an audit report using the named format.
 * @param {object} report
 * @param {'terminal' | 'json' | 'markdown' | 'sarif'} format
 * @param {{ noColor?: boolean, source?: string }} [options]
 * @returns {string}
 */
export function formatReport(report, format = 'terminal', options = {}) {
  switch (format) {
    case 'json':
      return formatJson(report);
    case 'markdown':
    case 'md':
      return formatMarkdown(report, options);
    case 'sarif':
      return formatSarif(report);
    case 'terminal':
    case 'text':
      return formatTerminal(report, options);
    default:
      throw new Error(`Unknown format "${format}". Expected one of: terminal, json, markdown, sarif.`);
  }
}
