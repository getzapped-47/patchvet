import { normalizePath } from './glob.js';

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: ?(.*))?$/;
const DIFF_GIT_RE = /^diff --git a\/(.+) b\/(.+)$/;

/**
 * Strip git `a/` or `b/` prefix and surrounding quotes from a unified diff path.
 * Handles escaped quotes in git paths.
 * @param {string} raw
 * @returns {string}
 */
function cleanDiffPath(raw) {
  let value = raw.trim();
  if (value.startsWith('"') && value.endsWith('"')) {
    value = value.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  if (value === '/dev/null') return '/dev/null';
  if (value.startsWith('a/') || value.startsWith('b/')) {
    value = value.slice(2);
  }
  return normalizePath(value);
}

/**
 * Parse a `diff --git` header safely, including paths with quotes or spaces.
 * @param {string} line
 * @returns {{ oldPath: string, newPath: string } | null}
 */
function parseDiffGitHeader(line) {
  if (!line.startsWith('diff --git ')) return null;
  const rest = line.slice('diff --git '.length);

  // Quoted paths: diff --git "a/foo bar" "b/foo bar"
  if (rest.startsWith('"')) {
    const quotedMatch = rest.match(/^"((?:[^"\\]|\\.)+)" "((?:[^"\\]|\\.)+)"$/);
    if (quotedMatch) {
      return {
        oldPath: cleanDiffPath(`"${quotedMatch[1]}"`),
        newPath: cleanDiffPath(`"${quotedMatch[2]}"`),
      };
    }
  }

  const standard = line.match(DIFF_GIT_RE);
  if (standard) {
    return {
      oldPath: normalizePath(standard[1]),
      newPath: normalizePath(standard[2]),
    };
  }

  return null;
}

/**
 * Parse a unified diff (as produced by `git diff`) into structured files, hunks, and lines.
 * Supports:
 * - added, deleted, modified, renamed, and copied files
 * - binary file markers (`Binary files ... differ` / `GIT binary patch`)
 * - accurate old/new line numbers
 * - multi-hunk files and `\ No newline at end of file`
 *
 * @param {string} rawDiff
 * @returns {{ files: Array<object>, stats: { filesChanged: number, additions: number, deletions: number, binaryFiles: number } }}
 */
export function parseUnifiedDiff(rawDiff) {
  if (!rawDiff || typeof rawDiff !== 'string' || !rawDiff.trim()) {
    return {
      files: [],
      stats: { filesChanged: 0, additions: 0, deletions: 0, binaryFiles: 0 },
    };
  }

  const lines = rawDiff.replace(/\r\n/g, '\n').split('\n');
  const files = [];
  /** @type {any} */
  let currentFile = null;
  /** @type {any} */
  let currentHunk = null;
  let oldLine = 0;
  let newLine = 0;

  const finalizeFile = () => {
    if (!currentFile) return;
    const path = currentFile.newPath && currentFile.newPath !== '/dev/null'
      ? currentFile.newPath
      : currentFile.oldPath;
    currentFile.path = normalizePath(path || 'unknown');
    if (currentFile.oldPath === '/dev/null' && currentFile.status === 'modified') {
      currentFile.status = 'added';
    } else if (currentFile.newPath === '/dev/null' && currentFile.status === 'modified') {
      currentFile.status = 'deleted';
    }
    files.push(currentFile);
    currentFile = null;
    currentHunk = null;
  };

  const ensureFile = () => {
    if (!currentFile) {
      currentFile = {
        oldPath: '',
        newPath: '',
        path: '',
        status: 'modified',
        isBinary: false,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLines: [],
        removedLines: [],
      };
    }
    return currentFile;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    const gitHeader = parseDiffGitHeader(line);
    if (gitHeader) {
      finalizeFile();
      currentFile = {
        oldPath: gitHeader.oldPath,
        newPath: gitHeader.newPath,
        path: gitHeader.newPath,
        status: 'modified',
        isBinary: false,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLines: [],
        removedLines: [],
      };
      continue;
    }

    // Handle plain unified diff without `diff --git` header
    if (!currentHunk && line.startsWith('--- ')) {
      const parsedOld = cleanDiffPath(line.slice(4));
      if (!currentFile) {
        ensureFile();
      } else if (currentFile.hunks.length > 0) {
        finalizeFile();
        ensureFile();
      }
      currentFile.oldPath = parsedOld;
      if (parsedOld === '/dev/null') currentFile.status = 'added';
      continue;
    }

    if (!currentHunk && line.startsWith('+++ ')) {
      const file = ensureFile();
      const parsedNew = cleanDiffPath(line.slice(4));
      file.newPath = parsedNew;
      if (parsedNew === '/dev/null') file.status = 'deleted';
      continue;
    }

    if (currentFile && !currentHunk) {
      if (line.startsWith('new file mode')) {
        currentFile.status = 'added';
        continue;
      }
      if (line.startsWith('deleted file mode')) {
        currentFile.status = 'deleted';
        continue;
      }
      if (line.startsWith('rename from ')) {
        currentFile.status = 'renamed';
        currentFile.oldPath = normalizePath(line.slice('rename from '.length).trim());
        continue;
      }
      if (line.startsWith('rename to ')) {
        currentFile.status = 'renamed';
        currentFile.newPath = normalizePath(line.slice('rename to '.length).trim());
        continue;
      }
      if (line.startsWith('copy from ')) {
        currentFile.status = 'copied';
        currentFile.oldPath = normalizePath(line.slice('copy from '.length).trim());
        continue;
      }
      if (line.startsWith('copy to ')) {
        currentFile.status = 'copied';
        currentFile.newPath = normalizePath(line.slice('copy to '.length).trim());
        continue;
      }
      if (line.startsWith('Binary files ') || line === 'GIT binary patch') {
        currentFile.isBinary = true;
        continue;
      }
      if (
        line.startsWith('index ') ||
        line.startsWith('old mode ') ||
        line.startsWith('new mode ') ||
        line.startsWith('similarity index ') ||
        line.startsWith('dissimilarity index ')
      ) {
        continue;
      }
    }

    const hunkMatch = line.match(HUNK_HEADER_RE);
    if (hunkMatch) {
      const file = ensureFile();
      oldLine = Number.parseInt(hunkMatch[1], 10);
      const oldCount = hunkMatch[2] === undefined ? 1 : Number.parseInt(hunkMatch[2], 10);
      newLine = Number.parseInt(hunkMatch[3], 10);
      const newCount = hunkMatch[4] === undefined ? 1 : Number.parseInt(hunkMatch[4], 10);

      currentHunk = {
        header: line,
        oldStart: oldLine,
        oldLines: oldCount,
        newStart: newLine,
        newLines: newCount,
        context: (hunkMatch[5] || '').trim(),
        lines: [],
      };
      file.hunks.push(currentHunk);
      continue;
    }

    if (!currentHunk || !currentFile) continue;

    if (line.startsWith('\\ No newline at end of file')) {
      continue;
    }

    if (line.startsWith('+')) {
      const entry = {
        type: 'added',
        content: line.slice(1),
        oldLine: null,
        newLine,
      };
      currentHunk.lines.push(entry);
      currentFile.addedLines.push(entry);
      currentFile.additions += 1;
      newLine += 1;
      continue;
    }

    if (line.startsWith('-')) {
      const entry = {
        type: 'removed',
        content: line.slice(1),
        oldLine,
        newLine: null,
      };
      currentHunk.lines.push(entry);
      currentFile.removedLines.push(entry);
      currentFile.deletions += 1;
      oldLine += 1;
      continue;
    }

    if (line.startsWith(' ')) {
      currentHunk.lines.push({
        type: 'context',
        content: line.slice(1),
        oldLine,
        newLine,
      });
      oldLine += 1;
      newLine += 1;
      continue;
    }

    // Blank line outside hunk ends hunk parsing gracefully
    if (line === '') {
      currentHunk = null;
    }
  }

  finalizeFile();

  let additions = 0;
  let deletions = 0;
  let binaryFiles = 0;
  for (const file of files) {
    additions += file.additions;
    deletions += file.deletions;
    if (file.isBinary) binaryFiles += 1;
  }

  return {
    files,
    stats: {
      filesChanged: files.length,
      additions,
      deletions,
      binaryFiles,
    },
  };
}
