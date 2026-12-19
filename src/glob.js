/**
 * Zero-dependency glob matcher supporting `**`, `*`, `?`, and POSIX path separators.
 * @param {string} value
 * @returns {string}
 */
export function normalizePath(value) {
  return value.replaceAll('\\', '/').replace(/^\.\//, '');
}

/**
 * Compile a glob pattern into a RegExp.
 * Supports:
 *  - globstar + slash matching zero or more directory segments
 *  - globstar matching any characters including `/`
 *  - `*` matching any characters except `/`
 *  - `?` matching a single character except `/`
 * @param {string} pattern
 * @returns {RegExp}
 */
export function compileGlob(pattern) {
  const normalized = normalizePath(pattern.trim());
  let regex = '^';

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];

    if (ch === '*') {
      const next = normalized[i + 1];
      const after = normalized[i + 2];
      if (next === '*') {
        if (after === '/') {
          regex += '(?:.*/)?';
          i += 2;
        } else {
          regex += '.*';
          i += 1;
        }
      } else {
        regex += '[^/]*';
      }
      continue;
    }

    if (ch === '?') {
      regex += '[^/]';
      continue;
    }

    if ('.+^${}()|[]\\'.includes(ch)) {
      regex += `\\${ch}`;
      continue;
    }

    regex += ch;
  }

  regex += '$';
  return new RegExp(regex);
}

/**
 * Return true if `filePath` matches `pattern`.
 * @param {string} filePath
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchGlob(filePath, pattern) {
  const cleanPath = normalizePath(filePath);
  return compileGlob(pattern).test(cleanPath);
}

/**
 * Return true if `filePath` matches any pattern in `patterns`.
 * @param {string} filePath
 * @param {string[]} patterns
 * @returns {boolean}
 */
export function matchesAnyGlob(filePath, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  const cleanPath = normalizePath(filePath);
  return patterns.some((pattern) => compileGlob(pattern).test(cleanPath));
}
