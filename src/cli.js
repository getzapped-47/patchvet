import fs from 'node:fs';
import path from 'node:path';
import { auditDiff, VERSION } from './engine.js';
import { loadConfig, generateStarterConfig, isValidSeverity } from './config.js';
import { getGitDiff } from './git.js';
import { formatReport } from './formatters.js';
import { getRuleById, listRuleMetadata } from './rules.js';

const HELP_TEXT = `patchvet v${VERSION} — Deterministic PR & git diff risk auditor

Usage:
  patchvet [audit] [options]        Audit a git diff and exit 0 (pass), 1 (fail), or 2 (error)
  patchvet init [--force]           Create a starter .patchvet.json config file
  patchvet rules [--format <fmt>]   List all built-in audit rules (terminal|json|markdown)
  patchvet explain <rule-id>        Show rationale, example, and fix guidance for a rule

Diff source options (default: auto git diff against HEAD):
  --staged                          Audit staged changes (git diff --cached)
  --unstaged                        Audit unstaged working tree changes
  --base <ref>                      Audit changes since <ref> (<ref>...HEAD)
  --range <rev-range>               Audit arbitrary git range (e.g. origin/main...HEAD)
  --commit <sha>                    Audit a single commit (git show <sha>)
  --diff-file <path>                Audit a unified diff file
  --stdin                           Read unified diff from standard input

Output & gate options:
  -f, --format <fmt>                terminal | json | markdown | sarif (default: terminal)
  -o, --output <path>               Write formatted report to file instead of stdout
  -c, --config <path>               Path to .patchvet.json config file
  --fail-on <severity>              critical | high | medium | low | none
  --max-score <0-100>               Maximum allowed risk score (default: 60)
  --max-files <n>                   Override large-diff file count threshold
  --max-lines <n>                   Override large-diff total changed lines threshold
  --cwd <path>                      Run relative to a different directory
  --no-color                        Disable ANSI color output
  -h, --help                        Show help
  -v, --version                     Show version

Examples:
  patchvet --staged
  patchvet --base main --format markdown --output pr-comment.md
  git diff origin/main...HEAD | patchvet --stdin --format sarif -o patchvet.sarif
  patchvet explain ci-script-injection
`;

/**
 * Parse CLI arguments into command + typed options map.
 * @param {string[]} argv
 * @returns {{ command: string, positional: string[], options: Record<string, any> }}
 */
export function parseArgs(argv) {
  const options = {
    format: 'terminal',
    staged: false,
    unstaged: false,
    stdin: false,
    noColor: false,
    force: false,
    help: false,
    version: false,
  };
  const positional = [];

  const readValue = (flag, index) => {
    const next = argv[index + 1];
    if (next === undefined || (next.startsWith('-') && next !== '-')) {
      throw new Error(`Missing value for option ${flag}.`);
    }
    return next;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];

    // Support --flag=value syntax cleanly
    let flag = arg;
    let inlineValue = undefined;
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      flag = arg.slice(0, eq);
      inlineValue = arg.slice(eq + 1);
    }

    const consume = () => {
      if (inlineValue !== undefined) return inlineValue;
      const val = readValue(flag, i);
      i += 1;
      return val;
    };

    switch (flag) {
      case '-h':
      case '--help':
        options.help = true;
        break;
      case '-v':
      case '--version':
        options.version = true;
        break;
      case '--staged':
      case '--cached':
        options.staged = true;
        break;
      case '--unstaged':
        options.unstaged = true;
        break;
      case '--stdin':
        options.stdin = true;
        break;
      case '--no-color':
        options.noColor = true;
        break;
      case '--force':
        options.force = true;
        break;
      case '--base':
        options.base = consume();
        break;
      case '--range':
        options.range = consume();
        break;
      case '--commit':
        options.commit = consume();
        break;
      case '--diff-file':
        options.diffFile = consume();
        break;
      case '-f':
      case '--format':
        options.format = consume().toLowerCase();
        break;
      case '-o':
      case '--output':
        options.output = consume();
        break;
      case '-c':
      case '--config':
        options.config = consume();
        break;
      case '--fail-on': {
        const val = consume().toLowerCase();
        if (!isValidSeverity(val, true)) {
          throw new Error(`Invalid --fail-on value "${val}". Expected: critical, high, medium, low, none.`);
        }
        options.failOn = val;
        break;
      }
      case '--max-score': {
        const val = Number(consume());
        if (Number.isNaN(val) || val < 0 || val > 100) {
          throw new Error('Invalid --max-score value. Expected a number between 0 and 100.');
        }
        options.maxScore = val;
        break;
      }
      case '--max-files': {
        const val = Number(consume());
        if (!Number.isInteger(val) || val < 1) {
          throw new Error('Invalid --max-files value. Expected a positive integer.');
        }
        options.maxFiles = val;
        break;
      }
      case '--max-lines': {
        const val = Number(consume());
        if (!Number.isInteger(val) || val < 1) {
          throw new Error('Invalid --max-lines value. Expected a positive integer.');
        }
        options.maxLines = val;
        break;
      }
      case '--cwd':
        options.cwd = consume();
        break;
      default:
        if (flag.startsWith('-')) {
          throw new Error(`Unknown option: ${flag}. Run "patchvet --help" for usage.`);
        }
        positional.push(arg);
    }
  }

  const first = positional[0];
  if (first && ['audit', 'init', 'rules', 'explain'].includes(first)) {
    return { command: first, positional: positional.slice(1), options };
  }
  return { command: 'audit', positional, options };
}

/**
 * Format rules catalog output for `patchvet rules`.
 * @param {string} format
 * @returns {string}
 */
function formatRulesList(format) {
  const rules = listRuleMetadata();
  if (format === 'json') {
    return `${JSON.stringify(rules, null, 2)}\n`;
  }
  if (format === 'markdown' || format === 'md') {
    const rows = [
      '| Rule ID | Category | Severity | Weight | Description |',
      '| --- | --- | --- | --- | --- |',
      ...rules.map((r) => `| \`${r.id}\` | ${r.category} | **${r.severity}** | ${r.weight} | ${r.title} |`),
    ];
    return `${rows.join('\n')}\n`;
  }
  if (format === 'terminal' || format === 'text') {
    const lines = [`patchvet built-in rules (${rules.length})`, ''];
    for (const r of rules) {
      lines.push(`  ${r.id.padEnd(30, ' ')} ${r.severity.toUpperCase().padEnd(9, ' ')} [${r.category}]  ${r.title}`);
    }
    return `${lines.join('\n')}\n`;
  }
  throw new Error(`Unsupported format for "rules": ${format}. Expected terminal, json, or markdown.`);
}

/**
 * Read stdin completely as UTF-8 text.
 * @returns {Promise<string>}
 */
function readStdin() {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

/**
 * Execute the CLI with given argv and injectable IO streams (for unit tests).
 * @param {string[]} argv
 * @param {{ stdout?: (s: string) => void, stderr?: (s: string) => void, readInput?: () => Promise<string> }} [io]
 * @returns {Promise<number>}
 */
export async function runCli(argv = process.argv.slice(2), io = {}) {
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const stderr = io.stderr || ((s) => process.stderr.write(s));
  const readInput = io.readInput || readStdin;

  try {
    const { command, positional, options } = parseArgs(argv);

    if (options.help) {
      stdout(HELP_TEXT);
      return 0;
    }

    if (options.version) {
      stdout(`${VERSION}\n`);
      return 0;
    }

    const cwd = path.resolve(options.cwd || process.cwd());

    if (command === 'init') {
      const targetPath = path.join(cwd, '.patchvet.json');
      if (fs.existsSync(targetPath) && !options.force) {
        stderr(`Config already exists at ${targetPath}. Pass --force to overwrite.\n`);
        return 2;
      }
      fs.writeFileSync(targetPath, generateStarterConfig(), 'utf8');
      stdout(`Created ${targetPath}\n`);
      stdout('Next: run `patchvet --staged` locally or add the GitHub Action from action.yml.\n');
      return 0;
    }

    if (command === 'rules') {
      stdout(formatRulesList(options.format));
      return 0;
    }

    if (command === 'explain') {
      const ruleId = positional[0];
      if (!ruleId) {
        stderr('Usage: patchvet explain <rule-id>\n');
        return 2;
      }
      const rule = getRuleById(ruleId);
      if (!rule) {
        stderr(`Unknown rule "${ruleId}". Run "patchvet rules" to see all available rule IDs.\n`);
        return 2;
      }
      stdout([
        `Rule       : ${rule.id}`,
        `Title      : ${rule.title}`,
        `Category   : ${rule.category}`,
        `Severity   : ${rule.severity} (default weight: ${rule.weight})`,
        '',
        `Description:`,
        `  ${rule.description}`,
        '',
        `Example trigger:`,
        `  ${rule.example}`,
        '',
        `Remediation:`,
        `  ${rule.remediation}`,
        '',
        `Suppress inline:`,
        `  // patchvet-ignore: ${rule.id}`,
        '',
      ].join('\n'));
      return 0;
    }

    // Command: audit
    if (positional.length > 0) {
      throw new Error(`Unexpected argument "${positional[0]}". Run "patchvet --help" for usage.`);
    }

    const { config } = loadConfig({
      configPath: options.config,
      cwd,
      overrides: {
        failOn: options.failOn,
        maxScore: options.maxScore,
        maxFiles: options.maxFiles,
        maxLines: options.maxLines,
      },
    });

    let rawDiff = '';
    let source = '';

    if (options.stdin) {
      rawDiff = await readInput();
      source = 'stdin';
    } else if (options.diffFile) {
      const resolved = path.resolve(cwd, options.diffFile);
      if (!fs.existsSync(resolved)) {
        throw new Error(`Diff file not found: ${resolved}`);
      }
      rawDiff = fs.readFileSync(resolved, 'utf8');
      source = options.diffFile;
    } else {
      const gitResult = getGitDiff({
        cwd,
        staged: options.staged,
        unstaged: options.unstaged,
        base: options.base,
        range: options.range,
        commit: options.commit,
      });
      rawDiff = gitResult.diff;
      source = gitResult.source;
    }

    const report = auditDiff(rawDiff, config);
    const rendered = formatReport(report, options.format, {
      noColor: options.noColor,
      source,
    });

    if (options.output) {
      const outPath = path.resolve(cwd, options.output);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, rendered, 'utf8');
    } else {
      stdout(rendered);
    }

    return report.passed ? 0 : 1;
  } catch (err) {
    stderr(`patchvet error: ${err.message}\n`);
    return 2;
  }
}
