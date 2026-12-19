export { parseUnifiedDiff } from './diff-parser.js';
export { matchGlob, matchesAnyGlob, compileGlob, normalizePath } from './glob.js';
export {
  DEFAULT_CONFIG,
  SEVERITY_ORDER,
  SEVERITY_RANK,
  CONFIG_FILENAMES,
  loadConfig,
  findConfigFile,
  normalizeConfig,
  generateStarterConfig,
} from './config.js';
export { BUILTIN_RULES, getRuleById, listRuleMetadata, redactSnippet } from './rules.js';
export { auditDiff, computeRiskScore, riskLevelFromScore, VERSION } from './engine.js';
export { getGitDiff, isGitRepo } from './git.js';
export {
  formatReport,
  formatTerminal,
  formatJson,
  formatMarkdown,
  formatSarif,
} from './formatters.js';
