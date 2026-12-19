import fs from 'node:fs';
import path from 'node:path';

export const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];

export const SEVERITY_RANK = Object.freeze({
  none: 99,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

export const DEFAULT_CONFIG = Object.freeze({
  failOn: 'high',
  maxScore: 60,
  maxFiles: 25,
  maxLines: 800,
  ignore: [
    'dist/**',
    'build/**',
    'coverage/**',
    'node_modules/**',
    '**/*.min.js',
    '**/*.min.css',
    '**/*.snap',
  ],
  rules: {},
  customRules: [],
});

export const CONFIG_FILENAMES = ['.patchvet.json', 'patchvet.config.json'];

/**
 * Validate a severity string.
 * @param {string} value
 * @param {boolean} [allowNone]
 * @returns {boolean}
 */
export function isValidSeverity(value, allowNone = false) {
  if (typeof value !== 'string') return false;
  if (allowNone && value === 'none') return true;
  return SEVERITY_ORDER.includes(value);
}

/**
 * Normalize and validate a partial user config merged over defaults.
 * Throws descriptive errors on invalid config values.
 * @param {unknown} raw
 * @param {string} [source]
 * @returns {object}
 */
export function normalizeConfig(raw = {}, source = 'config') {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${source}: expected a JSON object.`);
  }

  const input = /** @type {Record<string, any>} */ (raw);
  const config = {
    failOn: input.failOn ?? DEFAULT_CONFIG.failOn,
    maxScore: input.maxScore ?? DEFAULT_CONFIG.maxScore,
    maxFiles: input.maxFiles ?? DEFAULT_CONFIG.maxFiles,
    maxLines: input.maxLines ?? DEFAULT_CONFIG.maxLines,
    ignore: Array.isArray(input.ignore) ? [...input.ignore] : [...DEFAULT_CONFIG.ignore],
    rules: input.rules && typeof input.rules === 'object' && !Array.isArray(input.rules)
      ? { ...input.rules }
      : {},
    customRules: Array.isArray(input.customRules) ? [...input.customRules] : [],
  };

  if (!isValidSeverity(config.failOn, true)) {
    throw new Error(
      `Invalid ${source}: "failOn" must be one of ${[...SEVERITY_ORDER, 'none'].join(', ')}.`,
    );
  }

  if (typeof config.maxScore !== 'number' || Number.isNaN(config.maxScore) || config.maxScore < 0 || config.maxScore > 100) {
    throw new Error(`Invalid ${source}: "maxScore" must be a number between 0 and 100.`);
  }

  if (!Number.isInteger(config.maxFiles) || config.maxFiles < 1) {
    throw new Error(`Invalid ${source}: "maxFiles" must be a positive integer.`);
  }

  if (!Number.isInteger(config.maxLines) || config.maxLines < 1) {
    throw new Error(`Invalid ${source}: "maxLines" must be a positive integer.`);
  }

  for (const entry of config.ignore) {
    if (typeof entry !== 'string' || !entry.trim()) {
      throw new Error(`Invalid ${source}: all "ignore" entries must be non-empty strings.`);
    }
  }

  for (const [ruleId, ruleCfg] of Object.entries(config.rules)) {
    if (typeof ruleCfg === 'boolean' || ruleCfg === 'off') continue;
    if (typeof ruleCfg === 'string') {
      if (!isValidSeverity(ruleCfg)) {
        throw new Error(`Invalid ${source}: rule "${ruleId}" severity must be one of ${SEVERITY_ORDER.join(', ')} or "off".`);
      }
      continue;
    }
    if (ruleCfg && typeof ruleCfg === 'object' && !Array.isArray(ruleCfg)) {
      if (ruleCfg.enabled !== undefined && typeof ruleCfg.enabled !== 'boolean') {
        throw new Error(`Invalid ${source}: rule "${ruleId}.enabled" must be a boolean.`);
      }
      if (ruleCfg.severity !== undefined && !isValidSeverity(ruleCfg.severity)) {
        throw new Error(`Invalid ${source}: rule "${ruleId}.severity" must be one of ${SEVERITY_ORDER.join(', ')}.`);
      }
      continue;
    }
    throw new Error(`Invalid ${source}: invalid override for rule "${ruleId}".`);
  }

  for (let i = 0; i < config.customRules.length; i += 1) {
    const custom = config.customRules[i];
    if (!custom || typeof custom !== 'object') {
      throw new Error(`Invalid ${source}: customRules[${i}] must be an object.`);
    }
    if (!custom.id || typeof custom.id !== 'string') {
      throw new Error(`Invalid ${source}: customRules[${i}].id must be a non-empty string.`);
    }
    if (!isValidSeverity(custom.severity ?? 'medium')) {
      throw new Error(`Invalid ${source}: customRules[${i}].severity must be one of ${SEVERITY_ORDER.join(', ')}.`);
    }
    if (!custom.message || typeof custom.message !== 'string') {
      throw new Error(`Invalid ${source}: customRules[${i}].message must be a non-empty string.`);
    }
    if (!custom.pattern || typeof custom.pattern !== 'string') {
      throw new Error(`Invalid ${source}: customRules[${i}].pattern must be a non-empty regex string.`);
    }
    try {
      // Validate regex compiles cleanly
      new RegExp(custom.pattern, custom.flags || '');
    } catch (err) {
      throw new Error(`Invalid ${source}: customRules[${i}].pattern is not a valid regex (${err.message}).`);
    }
    const target = custom.target ?? 'added';
    if (!['added', 'removed', 'both'].includes(target)) {
      throw new Error(`Invalid ${source}: customRules[${i}].target must be "added", "removed", or "both".`);
    }
  }

  return config;
}

/**
 * Search upward from `startDir` to locate a patchvet config file.
 * Stops at filesystem root or after hitting a `.git` directory.
 * @param {string} startDir
 * @returns {string | null}
 */
export function findConfigFile(startDir = process.cwd()) {
  let dir = path.resolve(startDir);
  while (true) {
    for (const filename of CONFIG_FILENAMES) {
      const candidate = path.join(dir, filename);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return candidate;
      }
    }
    if (fs.existsSync(path.join(dir, '.git'))) {
      return null;
    }
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/**
 * Load config from an explicit path or auto-discover starting at `cwd`.
 * @param {{ configPath?: string, cwd?: string, overrides?: Record<string, any> }} [options]
 * @returns {{ config: object, configPath: string | null }}
 */
export function loadConfig(options = {}) {
  const { configPath, cwd = process.cwd(), overrides = {} } = options;
  let resolvedPath = null;
  let fileConfig = {};

  if (configPath) {
    resolvedPath = path.resolve(cwd, configPath);
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`Config file not found: ${resolvedPath}`);
    }
  } else {
    resolvedPath = findConfigFile(cwd);
  }

  if (resolvedPath) {
    const content = fs.readFileSync(resolvedPath, 'utf8');
    try {
      fileConfig = JSON.parse(content);
    } catch (err) {
      throw new Error(`Failed to parse JSON config ${resolvedPath}: ${err.message}`);
    }
  }

  const merged = {
    ...DEFAULT_CONFIG,
    ...fileConfig,
    ...Object.fromEntries(
      Object.entries(overrides).filter(([, value]) => value !== undefined),
    ),
  };

  return {
    config: normalizeConfig(merged, resolvedPath || 'options'),
    configPath: resolvedPath,
  };
}

/**
 * Render starter `.patchvet.json` content.
 * @returns {string}
 */
export function generateStarterConfig() {
  const starter = {
    failOn: 'high',
    maxScore: 60,
    maxFiles: 25,
    maxLines: 800,
    ignore: [...DEFAULT_CONFIG.ignore],
    rules: {
      'scope-console-log': 'low',
    },
    customRules: [],
  };
  return `${JSON.stringify(starter, null, 2)}\n`;
}
