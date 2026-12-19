import { execFileSync } from 'node:child_process';

const COMMON_DIFF_FLAGS = [
  '--no-color',
  '--no-ext-diff',
  '--unified=3',
  '--find-renames',
];

/**
 * Run a git command safely without invoking a shell.
 * @param {string[]} args
 * @param {string} [cwd]
 * @returns {string}
 */
function runGit(args, cwd = process.cwd()) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 50 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    const stderr = err.stderr ? String(err.stderr).trim() : err.message;
    throw new Error(`git ${args.join(' ')} failed: ${stderr}`);
  }
}

/**
 * Validate a git ref/range argument cannot be misinterpreted as a CLI option.
 * @param {string} ref
 * @param {string} label
 */
function assertSafeRef(ref, label) {
  if (!ref || typeof ref !== 'string') {
    throw new Error(`Invalid ${label}: expected a non-empty git reference.`);
  }
  if (ref.startsWith('-')) {
    throw new Error(`Invalid ${label}: reference cannot start with "-".`);
  }
}

/**
 * Check whether `cwd` is inside a git work tree.
 * @param {string} [cwd]
 * @returns {boolean}
 */
export function isGitRepo(cwd = process.cwd()) {
  try {
    const out = runGit(['rev-parse', '--is-inside-work-tree'], cwd).trim();
    return out === 'true';
  } catch {
    return false;
  }
}

/**
 * Collect a unified diff from git according to the requested mode.
 *
 * Modes:
 *  - `staged`: diff of staged index against HEAD
 *  - `unstaged`: diff of working tree against index
 *  - `base`: three-dot diff `<base>...HEAD`
 *  - `range`: arbitrary git revision range (e.g. `origin/main...HEAD`)
 *  - `commit`: single commit patch via `git show`
 *  - default (`auto`): prefers staged+unstaged changes vs HEAD, falling back to unstaged
 *
 * @param {{ cwd?: string, staged?: boolean, unstaged?: boolean, base?: string, range?: string, commit?: string }} [options]
 * @returns {{ diff: string, source: string }}
 */
export function getGitDiff(options = {}) {
  const cwd = options.cwd || process.cwd();

  if (!isGitRepo(cwd)) {
    throw new Error(`Not inside a git repository: ${cwd}`);
  }

  if (options.commit) {
    assertSafeRef(options.commit, '--commit');
    return {
      diff: runGit(['show', '--format=', ...COMMON_DIFF_FLAGS, options.commit], cwd),
      source: `commit:${options.commit}`,
    };
  }

  if (options.range) {
    assertSafeRef(options.range, '--range');
    return {
      diff: runGit(['diff', ...COMMON_DIFF_FLAGS, options.range], cwd),
      source: `range:${options.range}`,
    };
  }

  if (options.base) {
    assertSafeRef(options.base, '--base');
    return {
      diff: runGit(['diff', ...COMMON_DIFF_FLAGS, `${options.base}...HEAD`], cwd),
      source: `base:${options.base}...HEAD`,
    };
  }

  if (options.staged) {
    return {
      diff: runGit(['diff', '--cached', ...COMMON_DIFF_FLAGS], cwd),
      source: 'staged',
    };
  }

  if (options.unstaged) {
    return {
      diff: runGit(['diff', ...COMMON_DIFF_FLAGS], cwd),
      source: 'unstaged',
    };
  }

  // Auto mode: diff working tree against HEAD when HEAD exists; otherwise staged + unstaged.
  try {
    runGit(['rev-parse', '--verify', 'HEAD'], cwd);
    return {
      diff: runGit(['diff', ...COMMON_DIFF_FLAGS, 'HEAD'], cwd),
      source: 'HEAD',
    };
  } catch {
    const staged = runGit(['diff', '--cached', ...COMMON_DIFF_FLAGS], cwd);
    const unstaged = runGit(['diff', ...COMMON_DIFF_FLAGS], cwd);
    return {
      diff: [staged, unstaged].filter(Boolean).join('\n'),
      source: 'working-tree',
    };
  }
}
