import fs from 'node:fs';
import { parseUnifiedDiff } from './diff-parser.js';
import { matchesAnyGlob } from './glob.js';
import { DEFAULT_CONFIG, SEVERITY_RANK, normalizeConfig } from './config.js';
import { BUILTIN_RULES } from './rules.js';

export const VERSION = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

const DEFAULT_WEIGHT_BY_SEVERITY = {
  low: 3,
  medium: 10,
  high: 24,
  critical: 40,
};

const IGNORE_DIRECTIVE_RE = /patchvet-ignore(?:\s*:\s*([a-z0-9_,\s-]+))?/i;

/**
 * Resolve effective `{ enabled, severity }` for a rule from config overrides.
 * @param {object} rule
 * @param {Record<string, any>} ruleOverrides
 * @returns {{ enabled: boolean, severity: string }}
 */
function resolveRuleSetting(rule, ruleOverrides = {}) {
  const override = ruleOverrides[rule.id];
  if (override === undefined) {
    return { enabled: true, severity: rule.severity };
  }
  if (override === false || override === 'off') {
    return { enabled: false, severity: rule.severity };
  }
  if (override === true) {
    return { enabled: true, severity: rule.severity };
  }
  if (typeof override === 'string') {
    return { enabled: true, severity: override };
  }
  return {
    enabled: override.enabled !== false,
    severity: override.severity ?? rule.severity,
  };
}

/**
 * Check whether an added line is suppressed by an inline `patchvet-ignore` directive
 * on the same line or the immediately preceding line inside the same hunk.
 * @param {object | undefined} file
 * @param {number} lineNumber
 * @param {string} ruleId
 * @returns {boolean}
 */
function isSuppressed(file, lineNumber, ruleId) {
  if (!file || !lineNumber || file.hunks.length === 0) return false;
  const checkLine = (text) => {
    const match = text.match(IGNORE_DIRECTIVE_RE);
    if (!match) return false;
    if (!match[1] || !match[1].trim()) return true;
    const ids = match[1].split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    return ids.includes(ruleId.toLowerCase()) || ids.includes('all');
  };

  for (const hunk of file.hunks) {
    for (let i = 0; i < hunk.lines.length; i += 1) {
      const entry = hunk.lines[i];
      if (entry.type === 'added' && entry.newLine === lineNumber) {
        if (checkLine(entry.content)) return true;
        if (i > 0) {
          const prev = hunk.lines[i - 1];
          if (prev.type !== 'removed' && checkLine(prev.content)) return true;
        }
        return false;
      }
    }
  }
  return false;
}

/**
 * Build runnable rule object from a user-defined custom rule config entry.
 * @param {object} spec
 * @returns {object}
 */
function compileCustomRule(spec) {
  const regex = new RegExp(spec.pattern, spec.flags || '');
  const severity = spec.severity || 'medium';
  const target = spec.target || 'added';
  const pathGlobs = Array.isArray(spec.paths) ? spec.paths : null;

  return {
    id: spec.id,
    category: spec.category || 'custom',
    severity,
    weight: typeof spec.weight === 'number' ? spec.weight : DEFAULT_WEIGHT_BY_SEVERITY[severity],
    title: spec.title || spec.id,
    description: spec.description || spec.message,
    remediation: spec.remediation || 'Review this match against your repository custom rule policy.',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (pathGlobs && !matchesAnyGlob(file.path, pathGlobs)) continue;
        const lines = target === 'added'
          ? file.addedLines
          : target === 'removed'
            ? file.removedLines
            : [...file.addedLines, ...file.removedLines];
        for (const line of lines) {
          if (regex.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine ?? line.oldLine ?? 1,
              message: spec.message,
              snippet: line.content.trim().slice(0, 120),
            });
          }
        }
      }
      return findings;
    },
  };
}

/**
 * Compute deterministic 0–100 risk score with diminishing returns per repeated rule
 * so one noisy rule does not obscure distinct risk categories.
 * @param {Array<object>} findings
 * @returns {number}
 */
export function computeRiskScore(findings) {
  if (findings.length === 0) return 0;
  const countByRule = new Map();
  let raw = 0;

  for (const f of findings) {
    const seen = countByRule.get(f.ruleId) || 0;
    countByRule.set(f.ruleId, seen + 1);
    const weight = f.weight ?? DEFAULT_WEIGHT_BY_SEVERITY[f.severity] ?? 3;
    // Full weight on first occurrence, 35% on 2nd, 15% on 3rd, 0 thereafter
    const multiplier = seen === 0 ? 1 : seen === 1 ? 0.35 : seen === 2 ? 0.15 : 0;
    raw += weight * multiplier;
  }

  return Math.min(100, Math.round(raw));
}

/**
 * Derive a human-readable risk level label from score (0–100).
 * @param {number} score
 * @returns {'low' | 'moderate' | 'elevated' | 'critical'}
 */
export function riskLevelFromScore(score) {
  if (score >= 70) return 'critical';
  if (score >= 40) return 'elevated';
  if (score >= 15) return 'moderate';
  return 'low';
}

/**
 * Audit a raw unified git diff and return a structured, deterministic report.
 *
 * @param {string} rawDiff
 * @param {object} [userConfig]
 * @returns {object}
 */
export function auditDiff(rawDiff, userConfig = DEFAULT_CONFIG) {
  const config = normalizeConfig({ ...DEFAULT_CONFIG, ...userConfig }, 'auditDiff config');
  const parsed = parseUnifiedDiff(rawDiff);

  const ignoredFiles = [];
  const files = [];
  for (const file of parsed.files) {
    if (matchesAnyGlob(file.path, config.ignore)) {
      ignoredFiles.push(file.path);
    } else {
      files.push(file);
    }
  }

  const fileMap = new Map(files.map((f) => [f.path, f]));

  const stats = {
    filesChanged: files.length,
    ignoredFiles: ignoredFiles.length,
    additions: files.reduce((sum, f) => sum + f.additions, 0),
    deletions: files.reduce((sum, f) => sum + f.deletions, 0),
    binaryFiles: files.filter((f) => f.isBinary).length,
  };

  const context = { files, stats, config };
  const rules = [
    ...BUILTIN_RULES,
    ...config.customRules.map(compileCustomRule),
  ];

  const findings = [];
  let suppressedCount = 0;

  for (const rule of rules) {
    const setting = resolveRuleSetting(rule, config.rules);
    if (!setting.enabled) continue;

    const rawFindings = rule.check(context);
    for (const item of rawFindings) {
      const targetFile = fileMap.get(item.file);
      if (item.line && isSuppressed(targetFile, item.line, rule.id)) {
        suppressedCount += 1;
        continue;
      }

      findings.push({
        ruleId: rule.id,
        category: rule.category,
        severity: setting.severity,
        weight: setting.severity === rule.severity
          ? rule.weight
          : DEFAULT_WEIGHT_BY_SEVERITY[setting.severity],
        title: rule.title,
        message: item.message,
        remediation: rule.remediation,
        file: item.file,
        line: item.line || 1,
        snippet: item.snippet || '',
      });
    }
  }

  // Deterministic ordering: severity desc, then file, line, ruleId
  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: findings.length,
    suppressed: suppressedCount,
  };
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }

  const score = computeRiskScore(findings);
  const riskLevel = riskLevelFromScore(score);

  const failRank = SEVERITY_RANK[config.failOn];
  const severityBreached = config.failOn !== 'none'
    && findings.some((f) => SEVERITY_RANK[f.severity] >= failRank);
  const scoreBreached = score > config.maxScore;

  const passed = !severityBreached && !scoreBreached;
  const failReasons = [];
  if (severityBreached) {
    failReasons.push(`Found finding(s) at or above severity "${config.failOn}".`);
  }
  if (scoreBreached) {
    failReasons.push(`Risk score ${score}/100 exceeds maxScore threshold (${config.maxScore}).`);
  }

  return {
    tool: 'patchvet',
    version: VERSION,
    passed,
    score,
    riskLevel,
    failOn: config.failOn,
    maxScore: config.maxScore,
    failReasons,
    stats,
    summary,
    findings,
    ignoredFiles,
  };
}
