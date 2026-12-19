export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type FailOnSeverity = Severity | 'none';
export type RiskLevel = 'low' | 'moderate' | 'elevated' | 'critical';
export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'sarif';

export interface DiffLine {
  type: 'added' | 'removed' | 'context';
  content: string;
  oldLine: number | null;
  newLine: number | null;
}

export interface DiffHunk {
  header: string;
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  context: string;
  lines: DiffLine[];
}

export interface DiffFile {
  oldPath: string;
  newPath: string;
  path: string;
  status: 'added' | 'deleted' | 'modified' | 'renamed' | 'copied';
  isBinary: boolean;
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
  addedLines: DiffLine[];
  removedLines: DiffLine[];
}

export interface ParsedDiff {
  files: DiffFile[];
  stats: {
    filesChanged: number;
    additions: number;
    deletions: number;
    binaryFiles: number;
  };
}

export type RuleOverride =
  | boolean
  | 'off'
  | Severity
  | {
      enabled?: boolean;
      severity?: Severity;
    };

export interface CustomRule {
  id: string;
  pattern: string;
  message: string;
  severity?: Severity;
  flags?: string;
  paths?: string[];
  target?: 'added' | 'removed' | 'both';
  weight?: number;
  category?: string;
  title?: string;
  description?: string;
  remediation?: string;
}

export interface PatchvetConfig {
  failOn?: FailOnSeverity;
  maxScore?: number;
  maxFiles?: number;
  maxLines?: number;
  ignore?: string[];
  rules?: Record<string, RuleOverride>;
  customRules?: CustomRule[];
}

export interface Finding {
  ruleId: string;
  category: string;
  severity: Severity;
  weight: number;
  title: string;
  message: string;
  remediation: string;
  file: string;
  line: number;
  snippet: string;
}

export interface AuditReport {
  tool: 'patchvet';
  version: string;
  passed: boolean;
  score: number;
  riskLevel: RiskLevel;
  failOn: FailOnSeverity;
  maxScore: number;
  failReasons: string[];
  stats: {
    filesChanged: number;
    ignoredFiles: number;
    additions: number;
    deletions: number;
    binaryFiles: number;
  };
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
    suppressed: number;
  };
  findings: Finding[];
  ignoredFiles: string[];
}

export interface RuleMetadata {
  id: string;
  category: string;
  severity: Severity;
  weight: number;
  title: string;
  description: string;
  remediation: string;
  example?: string;
}

export interface AuditRule extends RuleMetadata {
  check(ctx: { files: DiffFile[]; stats: AuditReport['stats']; config: Required<PatchvetConfig> }): Array<{
    file: string;
    line?: number;
    message: string;
    snippet?: string;
  }>;
}

export const VERSION: string;
export const DEFAULT_CONFIG: Readonly<Required<PatchvetConfig>>;
export const SEVERITY_ORDER: readonly Severity[];
export const SEVERITY_RANK: Readonly<Record<FailOnSeverity, number>>;
export const CONFIG_FILENAMES: readonly string[];
export const BUILTIN_RULES: AuditRule[];

export function parseUnifiedDiff(rawDiff: string): ParsedDiff;
export function normalizePath(value: string): string;
export function compileGlob(pattern: string): RegExp;
export function matchGlob(filePath: string, pattern: string): boolean;
export function matchesAnyGlob(filePath: string, patterns: string[]): boolean;
export function findConfigFile(startDir?: string): string | null;
export function normalizeConfig(raw?: unknown, source?: string): Required<PatchvetConfig>;
export function loadConfig(options?: {
  configPath?: string;
  cwd?: string;
  overrides?: Partial<PatchvetConfig>;
}): { config: Required<PatchvetConfig>; configPath: string | null };
export function generateStarterConfig(): string;
export function getRuleById(id: string): AuditRule | undefined;
export function listRuleMetadata(): RuleMetadata[];
export function redactSnippet(text: string): string;
export function computeRiskScore(findings: Finding[]): number;
export function riskLevelFromScore(score: number): RiskLevel;
export function auditDiff(rawDiff: string, userConfig?: PatchvetConfig): AuditReport;
export function isGitRepo(cwd?: string): boolean;
export function getGitDiff(options?: {
  cwd?: string;
  staged?: boolean;
  unstaged?: boolean;
  base?: string;
  range?: string;
  commit?: string;
}): { diff: string; source: string };
export function formatTerminal(report: AuditReport, options?: { noColor?: boolean; source?: string }): string;
export function formatJson(report: AuditReport): string;
export function formatMarkdown(report: AuditReport, options?: { source?: string }): string;
export function formatSarif(report: AuditReport): string;
export function formatReport(
  report: AuditReport,
  format?: OutputFormat,
  options?: { noColor?: boolean; source?: string },
): string;
