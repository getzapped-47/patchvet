import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseUnifiedDiff } from '../src/diff-parser.js';

describe('parseUnifiedDiff', () => {
  it('returns empty result for blank input', () => {
    const res = parseUnifiedDiff('');
    assert.deepEqual(res.files, []);
    assert.deepEqual(res.stats, {
      filesChanged: 0,
      additions: 0,
      deletions: 0,
      binaryFiles: 0,
    });
  });

  it('tracks accurate added, removed, and context line numbers', () => {
    const diff = [
      'diff --git a/src/app.js b/src/app.js',
      'index 111..222 100644',
      '--- a/src/app.js',
      '+++ b/src/app.js',
      '@@ -10,4 +10,5 @@ function greet() {',
      ' const a = 1;',
      '-const b = 2;',
      '+const b = 3;',
      '+const c = 4;',
      ' return a + b;',
    ].join('\n');

    const { files, stats } = parseUnifiedDiff(diff);
    assert.equal(files.length, 1);
    assert.equal(files[0].status, 'modified');
    assert.equal(files[0].additions, 2);
    assert.equal(files[0].deletions, 1);
    assert.equal(files[0].addedLines[0].newLine, 11);
    assert.equal(files[0].addedLines[1].newLine, 12);
    assert.equal(files[0].removedLines[0].oldLine, 11);
    assert.equal(stats.filesChanged, 1);
    assert.equal(stats.additions, 2);
    assert.equal(stats.deletions, 1);
  });

  it('detects added, deleted, renamed, and binary files', () => {
    const diff = [
      'diff --git a/new.js b/new.js',
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/new.js',
      '@@ -0,0 +1 @@',
      '+export const ok = true;',
      'diff --git a/old.js b/old.js',
      'deleted file mode 100644',
      '--- a/old.js',
      '+++ /dev/null',
      '@@ -1 +0,0 @@',
      '-export const old = true;',
      'diff --git a/a.js b/b.js',
      'similarity index 95%',
      'rename from a.js',
      'rename to b.js',
      'diff --git a/logo.png b/logo.png',
      'new file mode 100644',
      'Binary files /dev/null and b/logo.png differ',
    ].join('\n');

    const { files, stats } = parseUnifiedDiff(diff);
    assert.equal(files.length, 4);
    assert.equal(files[0].status, 'added');
    assert.equal(files[1].status, 'deleted');
    assert.equal(files[1].path, 'old.js');
    assert.equal(files[2].status, 'renamed');
    assert.equal(files[2].oldPath, 'a.js');
    assert.equal(files[2].newPath, 'b.js');
    assert.equal(files[3].isBinary, true);
    assert.equal(stats.binaryFiles, 1);
  });

  it('parses quoted paths containing spaces', () => {
    const diff = [
      'diff --git "a/dir with space/file.js" "b/dir with space/file.js"',
      '--- "a/dir with space/file.js"',
      '+++ "b/dir with space/file.js"',
      '@@ -1 +1 @@',
      '-old',
      '+new',
    ].join('\n');

    const { files } = parseUnifiedDiff(diff);
    assert.equal(files[0].path, 'dir with space/file.js');
  });

  it('ignores "\\ No newline at end of file" marker', () => {
    const diff = [
      'diff --git a/a.txt b/a.txt',
      '--- a/a.txt',
      '+++ b/a.txt',
      '@@ -1 +1 @@',
      '-hello',
      '\\ No newline at end of file',
      '+world',
      '\\ No newline at end of file',
    ].join('\n');

    const { files } = parseUnifiedDiff(diff);
    assert.equal(files[0].additions, 1);
    assert.equal(files[0].deletions, 1);
  });
});
