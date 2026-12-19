import { matchesAnyGlob } from './glob.js';

const TEST_FILE_GLOBS = [
  '**/*.test.*',
  '**/*.spec.*',
  '**/__tests__/**',
  '**/test/**',
  '**/tests/**',
  '**/*_test.go',
  '**/test_*.py',
  '**/*_test.py',
];

const WORKFLOW_GLOBS = [
  '.github/workflows/*.yml',
  '.github/workflows/*.yaml',
];

const MANIFEST_GLOBS = [
  'package.json',
  '**/package.json',
];

const LOCKFILE_GLOBS = [
  'package-lock.json',
  '**/package-lock.json',
  'yarn.lock',
  '**/yarn.lock',
  'pnpm-lock.yaml',
  '**/pnpm-lock.yaml',
  'bun.lockb',
  'bun.lock',
  'Cargo.lock',
  'poetry.lock',
  'uv.lock',
  'go.sum',
];

const GOVERNANCE_GLOBS = [
  'LICENSE',
  'LICENSE.*',
  'LICENCE',
  'SECURITY.md',
  'CODEOWNERS',
  '.github/CODEOWNERS',
  'docs/CODEOWNERS',
  '.github/dependabot.yml',
  '.github/dependabot.yaml',
  '.gitignore',
];

const SECRET_DOC_ALLOW_GLOBS = [
  '**/*.md',
  '**/*.mdx',
  '**/*.example',
  '**/.env.example',
  '**/.env.sample',
  '**/.env.template',
];

/**
 * Redact potential secret values in snippets so reports never leak raw credentials.
 * @param {string} text
 * @returns {string}
 */
export function redactSnippet(text) {
  let out = text.trim();
  // Provider-prefixed tokens
  out = out.replace(
    /\b(sk-(?:proj-|live-|test-)?|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|AKIA|ASIA|xox[baprs]-|AIza)[A-Za-z0-9_\-]{6,}/g,
    (_, prefix) => `${prefix}***REDACTED***`,
  );
  // Quoted assignments for secret/token/password/api_key
  out = out.replace(
    /((?:api[_-]?key|secret|token|password|passwd|private[_-]?key|auth[_-]?token)\s*[:=]\s*["'])([^"']{6,})(["'])/gi,
    '$1***REDACTED***$3',
  );
  if (out.length > 140) {
    out = `${out.slice(0, 137)}...`;
  }
  return out;
}

/**
 * Truncate a non-secret code snippet for compact reporting.
 * @param {string} text
 * @returns {string}
 */
function clip(text) {
  const trimmed = text.trim();
  return trimmed.length > 120 ? `${trimmed.slice(0, 117)}...` : trimmed;
}

/**
 * Check if a file path looks like a test file.
 * @param {string} filePath
 * @returns {boolean}
 */
export function isTestFile(filePath) {
  return matchesAnyGlob(filePath, TEST_FILE_GLOBS);
}

/**
 * Check if a file path is a GitHub Actions workflow file.
 * @param {string} filePath
 * @returns {boolean}
 */
export function isWorkflowFile(filePath) {
  return matchesAnyGlob(filePath, WORKFLOW_GLOBS);
}

/**
 * Check if a line is just a comment in common languages (simple heuristic).
 * @param {string} line
 * @returns {boolean}
 */
function isCommentLine(line) {
  const t = line.trim();
  return (
    t.startsWith('//') ||
    t.startsWith('/*') ||
    t.startsWith('*') ||
    (t.startsWith('#') && !t.startsWith('#!'))
  );
}

/**
 * Shannon entropy in bits per character for secret detection.
 * @param {string} str
 * @returns {number}
 */
function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Ignore obvious placeholder secret values.
 * @param {string} val
 * @returns {boolean}
 */
function isPlaceholderSecret(val) {
  const lower = val.toLowerCase();
  return (
    lower.includes('example') ||
    lower.includes('placeholder') ||
    lower.includes('your_') ||
    lower.includes('your-') ||
    lower.includes('replace_me') ||
    lower.includes('changeme') ||
    lower.includes('dummy') ||
    lower.includes('fake') ||
    lower.includes('test_') ||
    lower.includes('xxx') ||
    lower.includes('redacted') ||
    /^\$\{.*\}$/.test(val) ||
    /^<.*>$/.test(val)
  );
}

const KNOWN_SECRET_PATTERNS = [
  { label: 'OpenAI API key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}\b/ },
  { label: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { label: 'AWS access key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: 'Slack token', regex: /\bxox[baprs]-[A-Za-z0-9\-]{16,}\b/ },
  { label: 'Stripe live key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: 'Google API key', regex: /\bAIza[0-9A-Za-z_\-]{35}\b/ },
  { label: 'PEM private key header', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
];

const GENERIC_SECRET_ASSIGN_RE = /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|secret[_-]?key|password|passwd)\b\s*[:=]\s*["']([^"'\s]{12,})["']/i;

/**
 * Built-in deterministic audit rules covering the highest-signal risks
 * in human and AI-generated pull requests.
 */
export const BUILTIN_RULES = [
  // ── SECRETS & CREDENTIALS ────────────────────────────────────────────────
  {
    id: 'secret-token',
    category: 'secrets',
    severity: 'critical',
    weight: 45,
    title: 'Hardcoded secret or API token',
    description: 'Detects newly added provider API keys, access tokens, or private key headers.',
    remediation: 'Remove the secret immediately, rotate/revoke it with the provider, and load it from an environment variable or secret manager.',
    example: 'const apiKey = "sk-proj-..."',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (matchesAnyGlob(file.path, SECRET_DOC_ALLOW_GLOBS)) continue;
        for (const line of file.addedLines) {
          for (const pat of KNOWN_SECRET_PATTERNS) {
            if (pat.regex.test(line.content)) {
              findings.push({
                file: file.path,
                line: line.newLine,
                message: `Possible ${pat.label} added in diff.`,
                snippet: redactSnippet(line.content),
              });
              break;
            }
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'secret-hardcoded-credential',
    category: 'secrets',
    severity: 'high',
    weight: 28,
    title: 'High-entropy hardcoded credential assignment',
    description: 'Detects quoted assignments to password/secret/token/api_key variables with high character entropy.',
    remediation: 'Replace hardcoded credentials with environment variables or runtime secret injection.',
    example: 'const dbPassword = "r9!xK2#pL8qZ0mN4"',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (isTestFile(file.path) || matchesAnyGlob(file.path, SECRET_DOC_ALLOW_GLOBS)) continue;
        for (const line of file.addedLines) {
          const match = line.content.match(GENERIC_SECRET_ASSIGN_RE);
          if (!match) continue;
          const candidate = match[1];
          if (isPlaceholderSecret(candidate)) continue;
          if (shannonEntropy(candidate) >= 3.2) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Possible hardcoded credential assignment detected.',
              snippet: redactSnippet(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'secret-env-file',
    category: 'secrets',
    severity: 'critical',
    weight: 40,
    title: 'Environment file committed',
    description: 'Flags committed `.env` files (excluding `.env.example`, `.env.sample`, `.env.template`).',
    remediation: 'Remove the `.env` file from git history, add it to `.gitignore`, and commit only a sanitized `.env.example`.',
    example: 'diff --git a/.env b/.env',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (file.status === 'deleted') continue;
        const base = file.path.split('/').pop() || '';
        if (/^\.env(\..+)?$/.test(base) && !/^\.env\.(example|sample|template|dist)$/i.test(base)) {
          findings.push({
            file: file.path,
            line: 1,
            message: `Environment file "${file.path}" was ${file.status}.`,
            snippet: base,
          });
        }
      }
      return findings;
    },
  },

  // ── CI / GITHUB ACTIONS SECURITY ─────────────────────────────────────────
  {
    id: 'ci-script-injection',
    category: 'ci',
    severity: 'critical',
    weight: 40,
    title: 'GitHub Actions expression injection risk',
    description: 'Detects untrusted `${{ github.event.* }}` interpolation inside workflow `run:` blocks.',
    remediation: 'Pass untrusted event data through an `env:` variable and reference it safely quoted (`"$VAR"`) inside shell scripts.',
    example: 'run: echo "${{ github.event.pull_request.title }}"',
    check(ctx) {
      const findings = [];
      const unsafeExpr = /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|commits\[.*\]\.message|inputs\.)/;
      for (const file of ctx.files) {
        if (!isWorkflowFile(file.path)) continue;
        for (const hunk of file.hunks) {
          let inRunBlock = false;
          let runIndent = -1;
          for (const line of hunk.lines) {
            if (line.type === 'removed') continue;
            const raw = line.content;
            const indent = raw.search(/\S/);
            if (/^\s*(?:-\s*)?run\s*:/.test(raw)) {
              inRunBlock = true;
              runIndent = indent;
              if (line.type === 'added' && unsafeExpr.test(raw)) {
                findings.push({
                  file: file.path,
                  line: line.newLine,
                  message: 'Untrusted GitHub event expression interpolated directly into `run:`.',
                  snippet: clip(raw),
                });
              }
              continue;
            }
            if (inRunBlock) {
              if (raw.trim() !== '' && indent >= 0 && indent <= runIndent && !/^\s*-/.test(raw)) {
                inRunBlock = false;
                runIndent = -1;
              } else if (line.type === 'added' && unsafeExpr.test(raw)) {
                findings.push({
                  file: file.path,
                  line: line.newLine,
                  message: 'Untrusted GitHub event expression interpolated directly inside `run:` block.',
                  snippet: clip(raw),
                });
              }
            }
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'ci-write-all-permissions',
    category: 'ci',
    severity: 'high',
    weight: 26,
    title: 'Overly broad GitHub Actions permissions',
    description: 'Detects `permissions: write-all` in workflow files, violating least privilege.',
    remediation: 'Declare only the minimal required permissions (e.g., `permissions: { contents: read }`).',
    example: 'permissions: write-all',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (!isWorkflowFile(file.path)) continue;
        for (const line of file.addedLines) {
          if (/^\s*permissions\s*:\s*write-all\b/.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Workflow grants `permissions: write-all`.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'ci-pull-request-target',
    category: 'ci',
    severity: 'high',
    weight: 25,
    title: 'Dangerous `pull_request_target` trigger',
    description: 'Flags newly added `pull_request_target` triggers, which execute with base repository secrets and write tokens.',
    remediation: 'Prefer `pull_request` for untrusted code. If `pull_request_target` is strictly required, never check out or execute untrusted PR head code.',
    example: 'on: pull_request_target',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (!isWorkflowFile(file.path)) continue;
        for (const line of file.addedLines) {
          if (/^\s*pull_request_target\s*:|\bon\s*:\s*(?:\[.*)?\bpull_request_target\b/.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Added `pull_request_target` workflow trigger — verify untrusted head code is never executed.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'ci-unpinned-action',
    category: 'ci',
    severity: 'medium',
    weight: 10,
    title: 'Unpinned GitHub Action ref',
    description: 'Detects actions referencing mutable branch names (`@main`, `@master`, `@head`, `@latest`) instead of a commit SHA or release tag.',
    remediation: 'Pin third-party GitHub Actions to a full 40-character commit SHA (with version comment).',
    example: 'uses: actions/checkout@main',
    check(ctx) {
      const findings = [];
      const re = /^\s*(?:-\s*)?uses\s*:\s*([^@\s]+)@(main|master|head|latest|develop)\s*(?:#.*)?$/i;
      for (const file of ctx.files) {
        if (!isWorkflowFile(file.path)) continue;
        for (const line of file.addedLines) {
          const m = line.content.match(re);
          if (m) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: `Action \`${m[1]}@${m[2]}\` uses a mutable branch ref.`,
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'ci-workflow-modified',
    category: 'ci',
    severity: 'medium',
    weight: 12,
    title: 'CI/CD workflow file modified',
    description: 'Highlights any edits to `.github/workflows/*.yml` so maintainers explicitly review automation changes.',
    remediation: 'Double-check triggers, secrets usage, permissions, and pinned action SHAs.',
    example: '.github/workflows/release.yml',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (!isWorkflowFile(file.path)) continue;
        findings.push({
          file: file.path,
          line: 1,
          message: `CI workflow file was ${file.status} (+${file.additions}/-${file.deletions}).`,
          snippet: file.path,
        });
      }
      return findings;
    },
  },

  // ── SUPPLY CHAIN & DEPENDENCIES ──────────────────────────────────────────
  {
    id: 'deps-lifecycle-script',
    category: 'supply-chain',
    severity: 'high',
    weight: 28,
    title: 'Package lifecycle script added or modified',
    description: 'Detects newly added `preinstall`, `install`, `postinstall`, or `prepare` scripts in `package.json`.',
    remediation: 'Verify why a lifecycle script is required and confirm it executes no unexpected downloads or shell commands.',
    example: '"postinstall": "node scripts/setup.js"',
    check(ctx) {
      const findings = [];
      const re = /"(preinstall|install|postinstall|preuninstall|postuninstall|prepare)"\s*:\s*"/g;
      for (const file of ctx.files) {
        if (!matchesAnyGlob(file.path, MANIFEST_GLOBS)) continue;
        for (const line of file.addedLines) {
          for (const m of line.content.matchAll(re)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: `Lifecycle script \`${m[1]}\` added or modified in package manifest.`,
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'deps-unpinned-source',
    category: 'supply-chain',
    severity: 'high',
    weight: 20,
    title: 'Unpinned or remote dependency specifier',
    description: 'Detects wildcard (`*`, `latest`), `http://`, or unpinned `git+` dependency sources in `package.json`.',
    remediation: 'Pin dependencies to immutable semver ranges from the official registry (or a commit SHA if git is required).',
    example: '"some-pkg": "git+https://github.com/org/repo.git"',
    check(ctx) {
      const findings = [];
      const re = /"[^"]+"\s*:\s*"(\*|latest|http:\/\/[^"]+|git\+(?:https?|ssh):\/\/[^"]+)"/g;
      for (const file of ctx.files) {
        if (!matchesAnyGlob(file.path, MANIFEST_GLOBS)) continue;
        for (const line of file.addedLines) {
          for (const m of line.content.matchAll(re)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: `Unpinned or non-registry dependency specifier \`${m[1]}\`.`,
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'deps-lockfile-mismatch',
    category: 'supply-chain',
    severity: 'medium',
    weight: 10,
    title: 'Lockfile changed without manifest update',
    description: 'Flags PRs that modify a lockfile without touching a matching package manifest (unexpected transitive churn).',
    remediation: 'Confirm the lockfile update is intentional (e.g., Dependabot security bump) and matches no unintended dependency swaps.',
    example: 'package-lock.json modified with no package.json diff',
    check(ctx) {
      const findings = [];
      const hasManifest = ctx.files.some((f) => matchesAnyGlob(f.path, MANIFEST_GLOBS) || f.path.endsWith('pyproject.toml') || f.path.endsWith('Cargo.toml') || f.path.endsWith('go.mod'));
      if (hasManifest) return findings;
      for (const file of ctx.files) {
        if (matchesAnyGlob(file.path, LOCKFILE_GLOBS)) {
          findings.push({
            file: file.path,
            line: 1,
            message: `Lockfile \`${file.path}\` modified without a corresponding manifest change.`,
            snippet: `+${file.additions}/-${file.deletions}`,
          });
        }
      }
      return findings;
    },
  },

  // ── UNSAFE CODE PATTERNS ─────────────────────────────────────────────────
  {
    id: 'sec-eval-or-function',
    category: 'security',
    severity: 'high',
    weight: 24,
    title: 'Dynamic code execution (`eval` / `new Function`)',
    description: 'Detects newly added calls to `eval()`, `new Function()`, or Python `exec()`/`eval()`.',
    remediation: 'Replace dynamic evaluation with safe parsing (`JSON.parse`, `ast.literal_eval`) or explicit dispatch maps.',
    example: 'eval(userInput)',
    check(ctx) {
      const findings = [];
      const re = /\b(?:eval\s*\(|new\s+Function\s*\()/;
      for (const file of ctx.files) {
        if (isTestFile(file.path) || file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Dynamic code execution introduced (`eval` / `new Function`).',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'sec-shell-exec-interpolation',
    category: 'security',
    severity: 'high',
    weight: 25,
    title: 'Potential command injection via shell string interpolation',
    description: 'Detects `exec`/`execSync`/`os.system`/`subprocess(..., shell=True)` with interpolated variables.',
    remediation: 'Use argument-array APIs (`execFileSync(cmd, args)` or `subprocess.run([...], shell=False)`) instead of shell interpolation.',
    example: 'execSync(`git log ${branch}`)',
    check(ctx) {
      const findings = [];
      const jsRe = /\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{/;
      const pyRe = /\b(?:os\.system\s*\(|subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True)/;
      for (const file of ctx.files) {
        if (isTestFile(file.path) || file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (jsRe.test(line.content) || pyRe.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Shell execution with dynamic input or `shell=True` detected.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'sec-curl-pipe-shell',
    category: 'security',
    severity: 'high',
    weight: 22,
    title: 'Remote script piped directly to shell',
    description: 'Detects `curl` or `wget` piped directly into `sh`/`bash`.',
    remediation: 'Download scripts first, verify checksum or signature, and inspect before execution.',
    example: 'curl -sSL https://example.com/install.sh | bash',
    check(ctx) {
      const findings = [];
      const re = /\b(?:curl|wget)\b[^|\n]+\|\s*(?:sudo\s+)?(?:sh|bash|zsh|fish)\b/;
      for (const file of ctx.files) {
        if (file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Remote script piped directly into a shell interpreter.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'sec-tls-disabled',
    category: 'security',
    severity: 'high',
    weight: 26,
    title: 'TLS certificate verification disabled',
    description: 'Detects `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, or `InsecureSkipVerify: true`.',
    remediation: 'Keep TLS verification enabled and configure a trusted CA bundle if working with internal certificates.',
    example: 'rejectUnauthorized: false',
    check(ctx) {
      const findings = [];
      const re = /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)/;
      for (const file of ctx.files) {
        if (isTestFile(file.path) || file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'TLS certificate verification appears to be disabled.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'sec-xss-sink',
    category: 'security',
    severity: 'medium',
    weight: 14,
    title: 'Unsafe HTML injection sink',
    description: 'Detects `dangerouslySetInnerHTML`, `innerHTML =`, `outerHTML =`, or `document.write(`. ',
    remediation: 'Use safe DOM text APIs (`textContent`) or sanitize HTML with a vetted library such as DOMPurify.',
    example: 'el.innerHTML = userHtml;',
    check(ctx) {
      const findings = [];
      const re = /\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\s*\()/;
      for (const file of ctx.files) {
        if (isTestFile(file.path) || file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Potentially unsafe HTML sink added.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'sec-world-writable-chmod',
    category: 'security',
    severity: 'medium',
    weight: 12,
    title: 'World-writable file permission (`chmod 777`)',
    description: 'Detects `chmod 777` or `0o777` permissions which grant read/write/execute access to all users.',
    remediation: 'Use restrictive permissions (e.g., `0o644` for files, `0o755` for executables).',
    example: 'chmod 777 /app/data',
    check(ctx) {
      const findings = [];
      const re = /\bchmod\s+(?:-[a-zA-Z]+\s+)?(?:0?777|a\+rwx)\b|\b0o?777\b/;
      for (const file of ctx.files) {
        if (file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'World-writable permission (`777`) detected.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },

  // ── TEST INTEGRITY ───────────────────────────────────────────────────────
  {
    id: 'test-skipped-or-focused',
    category: 'tests',
    severity: 'medium',
    weight: 12,
    title: 'Skipped or focused test added',
    description: 'Detects `.skip(`, `.only(`, `xit(`, `fit(`, `@pytest.mark.skip`, or `t.Skip(` in test files.',
    remediation: 'Re-enable skipped tests and remove `.only` before merging so the full test suite runs in CI.',
    example: 'it.skip("handles edge case", () => { ... })',
    check(ctx) {
      const findings = [];
      const re = /\b(?:it|test|describe)\.(?:skip|only)\s*\(|\b(?:xit|xdescribe|fit|fdescribe)\s*\(|@pytest\.mark\.skip\b|\bt\.Skip\s*\(|@Ignore\b/;
      for (const file of ctx.files) {
        if (!isTestFile(file.path)) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Test appears to be skipped or focused.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'test-file-deleted',
    category: 'tests',
    severity: 'high',
    weight: 22,
    title: 'Test file deleted',
    description: 'Flags deleted test files, a common sign of regressions or agents silencing failing tests.',
    remediation: 'Confirm the deleted tests were obsolete or moved to a replacement test suite.',
    example: 'deleted file: test/auth.test.js',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (file.status === 'deleted' && isTestFile(file.path)) {
          findings.push({
            file: file.path,
            line: 1,
            message: `Test file \`${file.path}\` was deleted (-${file.deletions} lines).`,
            snippet: file.path,
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'test-assertions-removed',
    category: 'tests',
    severity: 'medium',
    weight: 10,
    title: 'Assertions removed without replacement',
    description: 'Flags test files where multiple `expect`/`assert` calls were removed without adding comparable assertions.',
    remediation: 'Verify test coverage was not weakened to make the change pass.',
    example: '- expect(res.status).toBe(200)',
    check(ctx) {
      const findings = [];
      const assertRe = /\b(?:expect\s*\(|assert(?:\.\w+)?\s*\(|should\.)/g;
      const countMatches = (lines) =>
        lines.reduce((sum, l) => sum + (l.content.match(assertRe)?.length || 0), 0);
      for (const file of ctx.files) {
        if (!isTestFile(file.path) || file.status === 'deleted') continue;
        const removed = countMatches(file.removedLines);
        const added = countMatches(file.addedLines);
        if (removed >= 2 && removed > added) {
          const firstLine = file.removedLines.find((l) => (l.content.match(assertRe)?.length || 0) > 0);
          findings.push({
            file: file.path,
            line: firstLine?.oldLine ?? 1,
            message: `Removed ${removed} assertion(s) while adding ${added} in \`${file.path}\`.`,
            snippet: `assertions: +${added}/-${removed}`,
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'test-pass-with-no-tests',
    category: 'tests',
    severity: 'medium',
    weight: 10,
    title: 'Empty test suite bypass flag added',
    description: 'Detects `--passWithNoTests` or `|| true` appended to test commands.',
    remediation: 'Let CI fail when no tests match or when tests exit non-zero.',
    example: 'jest --passWithNoTests',
    check(ctx) {
      const findings = [];
      const re = /--passWithNoTests|\b(?:npm test|pytest|jest|vitest|go test|cargo test)\b[^\n]*\|\|\s*true\b/;
      for (const file of ctx.files) {
        for (const line of file.addedLines) {
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Test runner failure suppression detected.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },

  // ── GOVERNANCE & STATIC-CHECK SUPPRESSIONS ───────────────────────────────
  {
    id: 'repo-governance-modified',
    category: 'governance',
    severity: 'medium',
    weight: 12,
    title: 'Repository governance file modified',
    description: 'Highlights changes to `LICENSE`, `SECURITY.md`, `CODEOWNERS`, `dependabot.yml`, or `.gitignore`.',
    remediation: 'Require explicit maintainer sign-off on licensing, security policy, and ownership changes.',
    example: 'CODEOWNERS modified',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (matchesAnyGlob(file.path, GOVERNANCE_GLOBS)) {
          findings.push({
            file: file.path,
            line: 1,
            message: `Governance file \`${file.path}\` was ${file.status} (+${file.additions}/-${file.deletions}).`,
            snippet: file.path,
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'repo-linter-suppressed',
    category: 'governance',
    severity: 'low',
    weight: 4,
    title: 'Linter or type-checker check suppressed',
    description: 'Detects `eslint-disable`, `@ts-ignore`, `@ts-nocheck`, `# noqa`, `# type: ignore`, or `// nolint`.',
    remediation: 'Fix the underlying diagnostic when possible, or add a brief comment explaining why suppression is necessary.',
    example: '// @ts-ignore',
    check(ctx) {
      const findings = [];
      const re = /eslint-disable(?:-next-line|-line)?|@ts-(?:ignore|nocheck|expect-error)|#\s*noqa\b|#\s*type:\s*ignore|\/\/\s*nolint\b|#!\[allow\(/;
      for (const file of ctx.files) {
        if (file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Static analysis suppression directive added.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },

  // ── SCOPE & HYGIENE ──────────────────────────────────────────────────────
  {
    id: 'scope-debug-artifact',
    category: 'hygiene',
    severity: 'low',
    weight: 4,
    title: 'Debug statement added',
    description: 'Detects `debugger;`, `breakpoint()`, `pdb.set_trace()`, or `binding.pry` added to code.',
    remediation: 'Remove leftover debugger breakpoints before committing.',
    example: 'debugger;',
    check(ctx) {
      const findings = [];
      const re = /^\s*debugger\s*;?\s*$|\bbreakpoint\s*\(\s*\)|\bpdb\.set_trace\s*\(\s*\)|\bbinding\.pry\b/;
      for (const file of ctx.files) {
        if (file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: 'Leftover debugger breakpoint detected.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'scope-console-log',
    category: 'hygiene',
    severity: 'low',
    weight: 2,
    title: '`console.log` added in non-test source',
    description: 'Flags `console.log()` calls added outside tests and CLI bin entry points.',
    remediation: 'Use the project logger or remove temporary debug logging.',
    example: 'console.log("debug", payload)',
    check(ctx) {
      const findings = [];
      const re = /\bconsole\.log\s*\(/;
      for (const file of ctx.files) {
        if (isTestFile(file.path) || file.path.startsWith('bin/') || file.path.endsWith('.md')) continue;
        for (const line of file.addedLines) {
          if (isCommentLine(line.content)) continue;
          if (re.test(line.content)) {
            findings.push({
              file: file.path,
              line: line.newLine,
              message: '`console.log` call added in non-test source file.',
              snippet: clip(line.content),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'scope-binary-file',
    category: 'hygiene',
    severity: 'medium',
    weight: 8,
    title: 'Binary file changed',
    description: 'Flags binary assets added or modified in the diff because they cannot be line-reviewed.',
    remediation: 'Confirm the binary is necessary, small, and free of unintended artifacts (or consider Git LFS / external hosting).',
    example: 'Binary files /dev/null and b/assets/dump.bin differ',
    check(ctx) {
      const findings = [];
      for (const file of ctx.files) {
        if (file.isBinary) {
          findings.push({
            file: file.path,
            line: 1,
            message: `Binary file \`${file.path}\` was ${file.status}.`,
            snippet: file.path,
          });
        }
      }
      return findings;
    },
  },
  {
    id: 'scope-large-diff',
    category: 'scope',
    severity: 'medium',
    weight: 10,
    title: 'Oversized diff exceeds review threshold',
    description: 'Flags diffs exceeding configured `maxFiles` or `maxLines` thresholds.',
    remediation: 'Split large changes into smaller, focused pull requests for safer human review.',
    example: '42 files changed / 1,400 lines changed',
    check(ctx) {
      const findings = [];
      const totalLines = ctx.stats.additions + ctx.stats.deletions;
      if (ctx.stats.filesChanged > ctx.config.maxFiles) {
        findings.push({
          file: '.',
          line: 1,
          message: `Diff modifies ${ctx.stats.filesChanged} files (threshold: ${ctx.config.maxFiles}).`,
          snippet: `${ctx.stats.filesChanged} files changed`,
        });
      }
      if (totalLines > ctx.config.maxLines) {
        findings.push({
          file: '.',
          line: 1,
          message: `Diff changes ${totalLines} lines (+${ctx.stats.additions}/-${ctx.stats.deletions}, threshold: ${ctx.config.maxLines}).`,
          snippet: `${totalLines} lines changed`,
        });
      }
      return findings;
    },
  },
];

/**
 * Look up a built-in rule by ID.
 * @param {string} id
 * @returns {object | undefined}
 */
export function getRuleById(id) {
  return BUILTIN_RULES.find((rule) => rule.id === id);
}

/**
 * Return public metadata for all built-in rules (without `check` functions).
 * @returns {Array<object>}
 */
export function listRuleMetadata() {
  return BUILTIN_RULES.map(({ check: _check, ...meta }) => meta);
}
