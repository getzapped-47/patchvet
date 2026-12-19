import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { runCli } from '../src/cli.js';

function createIo(stdinText = '') {
  let out = '';
  let err = '';
  return {
    stdout: (chunk) => { out += chunk; },
    stderr: (chunk) => { err += chunk; },
    readInput: async () => stdinText,
    getOut: () => out,
    getErr: () => err,
  };
}

describe('CLI', () => {
  it('prints help and version with exit code 0', async () => {
    const helpIo = createIo();
    assert.equal(await runCli(['--help'], helpIo), 0);
    assert.ok(helpIo.getOut().includes('Usage:'));

    const verIo = createIo();
    assert.equal(await runCli(['--version'], verIo), 0);
    assert.match(verIo.getOut().trim(), /^\d+\.\d+\.\d+$/);
  });

  it('lists rules and explains a specific rule', async () => {
    const rulesIo = createIo();
    assert.equal(await runCli(['rules', '--format', 'json'], rulesIo), 0);
    const rules = JSON.parse(rulesIo.getOut());
    assert.ok(Array.isArray(rules) && rules.length >= 25);

    const expIo = createIo();
    assert.equal(await runCli(['explain', 'ci-script-injection'], expIo), 0);
    assert.ok(expIo.getOut().includes('patchvet-ignore: ci-script-injection'));

    const badExpIo = createIo();
    assert.equal(await runCli(['explain', 'does-not-exist'], badExpIo), 2);
  });

  it('reads diff from --stdin and returns exit code 1 when gate fails', async () => {
    const fixture = fs.readFileSync(new URL('./fixtures/risky.patch', import.meta.url), 'utf8');
    const io = createIo(fixture);
    const code = await runCli(['--stdin', '--format', 'json'], io);
    assert.equal(code, 1);
    const report = JSON.parse(io.getOut());
    assert.equal(report.passed, false);

    const passIo = createIo(fixture);
    const passCode = await runCli(['--stdin', '--fail-on', 'none', '--max-score', '100', '--format', 'json'], passIo);
    assert.equal(passCode, 0);
  });

  it('supports init without overwriting existing config unless --force is passed', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'patchvet-init-'));
    try {
      const io1 = createIo();
      assert.equal(await runCli(['init', '--cwd', tmp], io1), 0);
      assert.ok(fs.existsSync(path.join(tmp, '.patchvet.json')));

      const io2 = createIo();
      assert.equal(await runCli(['init', '--cwd', tmp], io2), 2);

      const io3 = createIo();
      assert.equal(await runCli(['init', '--force', '--cwd', tmp], io3), 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('audits real staged changes inside a temporary git repository', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'patchvet-git-'));
    try {
      execFileSync('git', ['init'], { cwd: tmp, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmp, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: tmp, stdio: 'ignore' });

      fs.writeFileSync(path.join(tmp, 'app.js'), 'export const x = 1;\n');
      execFileSync('git', ['add', 'app.js'], { cwd: tmp, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'init'], { cwd: tmp, stdio: 'ignore' });

      fs.writeFileSync(path.join(tmp, 'app.js'), 'export const x = eval("2");\n');
      execFileSync('git', ['add', 'app.js'], { cwd: tmp, stdio: 'ignore' });

      const io = createIo();
      const code = await runCli(['--cwd', tmp, '--staged', '--format', 'json'], io);
      assert.equal(code, 1);
      const report = JSON.parse(io.getOut());
      assert.ok(report.findings.some((f) => f.ruleId === 'sec-eval-or-function'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('rejects unknown CLI flags with exit code 2', async () => {
    const io = createIo();
    assert.equal(await runCli(['--not-a-real-flag'], io), 2);
    assert.ok(io.getErr().includes('Unknown option'));
  });
});
