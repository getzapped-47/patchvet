import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { matchGlob, matchesAnyGlob } from '../src/glob.js';
import { normalizeConfig, loadConfig } from '../src/config.js';

describe('glob matcher', () => {
  it('matches nested double-star patterns', () => {
    assert.equal(matchGlob('dist/index.js', 'dist/**'), true);
    assert.equal(matchGlob('a/b/c.test.js', '**/*.test.*'), true);
    assert.equal(matchGlob('app.test.ts', '**/*.test.*'), true);
    assert.equal(matchGlob('src/app.ts', '**/*.test.*'), false);
  });

  it('matches single-star and question-mark wildcards without crossing slashes', () => {
    assert.equal(matchGlob('.github/workflows/ci.yml', '.github/workflows/*.yml'), true);
    assert.equal(matchGlob('.github/workflows/sub/ci.yml', '.github/workflows/*.yml'), false);
    assert.equal(matchGlob('a1.js', 'a?.js'), true);
    assert.equal(matchGlob('a12.js', 'a?.js'), false);
  });

  it('normalizes Windows path separators', () => {
    assert.equal(matchesAnyGlob('src\\nested\\foo.spec.js', ['**/*.spec.*']), true);
  });
});

describe('config loader and validator', () => {
  it('rejects invalid failOn and maxScore values', () => {
    assert.throws(() => normalizeConfig({ failOn: 'blocker' }), /failOn/);
    assert.throws(() => normalizeConfig({ maxScore: 150 }), /maxScore/);
    assert.throws(() => normalizeConfig({ customRules: [{ id: 'x', message: 'm', pattern: '[unclosed' }] }), /valid regex/);
  });

  it('loads .patchvet.json from parent directory and applies CLI overrides', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'patchvet-cfg-'));
    try {
      fs.mkdirSync(path.join(tmp, '.git'));
      fs.mkdirSync(path.join(tmp, 'packages', 'web'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, '.patchvet.json'),
        JSON.stringify({ failOn: 'medium', maxScore: 40, ignore: ['vendor/**'] }),
      );

      const loaded = loadConfig({
        cwd: path.join(tmp, 'packages', 'web'),
        overrides: { failOn: 'critical' },
      });

      assert.equal(loaded.configPath, path.join(tmp, '.patchvet.json'));
      assert.equal(loaded.config.failOn, 'critical');
      assert.equal(loaded.config.maxScore, 40);
      assert.deepEqual(loaded.config.ignore, ['vendor/**']);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
