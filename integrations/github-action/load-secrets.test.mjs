import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runAction } from './load-secrets.mjs';

test('masks LUPASS_TOKEN and every resolved secret (including multiline) BEFORE writing GITHUB_ENV', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lupass-action-test-'));
  const githubEnv = join(dir, 'github_env');
  writeFileSync(githubEnv, '', 'utf8');
  const events = [];
  const token = 'lps_ci_fake_token_value_12345';

  try {
    const exit = runAction({
      env: {
        LUPASS_TOKEN: token,
        INPUT_REFERENCES: 'DB_PASS=lupass://prod/db/password\nTLS_KEY=lupass://prod/tls/notes',
        GITHUB_ENV: githubEnv,
      },
      writeStdout: (s) => events.push(`STDOUT:${s}`),
      writeStderr: (s) => events.push(`STDERR:${s}`),
      spawn: (bin, args, opts) => {
        assert.equal(bin, 'lupass');
        // LUPASS_TOKEN MUST NEVER appear in argv
        assert.equal(args.some((a) => a.includes(token) || a.includes('lps_ci_')), false);
        assert.equal(opts.env.LUPASS_TOKEN, token);
        const tplIdx = args.indexOf('-i');
        assert.ok(tplIdx >= 0);
        const tpl = readFileSync(args[tplIdx + 1], 'utf8');
        const rendered = tpl
          .replace('lupass://prod/db/password', 's3cr3t-db-pass')
          .replace('lupass://prod/tls/notes', 'line1-secret\nline2-secret');
        // Verify GITHUB_ENV is still empty at the time `lupass inject` finishes
        assert.equal(readFileSync(githubEnv, 'utf8'), '');
        return { status: 0, stdout: rendered, stderr: '' };
      },
    });

    assert.equal(exit, 0);
    const stdoutText = events.filter((e) => e.startsWith('STDOUT:')).join('');
    assert.ok(stdoutText.includes(`::add-mask::${token}\n`));
    assert.ok(stdoutText.includes('::add-mask::s3cr3t-db-pass\n'));
    assert.ok(stdoutText.includes('::add-mask::line1-secret\n'));
    assert.ok(stdoutText.includes('::add-mask::line2-secret\n'));

    const envFileContent = readFileSync(githubEnv, 'utf8');
    assert.ok(envFileContent.includes('DB_PASS<<LUPASS_EOF_'));
    assert.ok(envFileContent.includes('s3cr3t-db-pass'));
    assert.ok(envFileContent.includes('TLS_KEY<<LUPASS_EOF_'));
    assert.ok(envFileContent.includes('line1-secret\nline2-secret'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('command mode invokes `lupass run` and never touches GITHUB_ENV', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lupass-action-run-test-'));
  const githubEnv = join(dir, 'github_env');
  writeFileSync(githubEnv, '', 'utf8');
  const capturedCalls = [];
  const token = 'lps_ci_run_mode_token';

  try {
    const exit = runAction({
      env: {
        LUPASS_TOKEN: token,
        INPUT_REFERENCES: 'API_KEY=lupass://prod/api/password',
        INPUT_COMMAND: 'npm test',
        GITHUB_ENV: githubEnv,
      },
      writeStdout: () => {},
      writeStderr: () => {},
      spawn: (bin, args, opts) => {
        capturedCalls.push({ bin, args, envToken: opts.env.LUPASS_TOKEN });
        return { status: 0 };
      },
    });

    assert.equal(exit, 0);
    assert.equal(capturedCalls.length, 1);
    assert.equal(capturedCalls[0].args[0], 'run');
    assert.ok(capturedCalls[0].args.includes('--env-file'));
    assert.ok(capturedCalls[0].args.includes('--'));
    assert.equal(capturedCalls[0].args.some((a) => a.includes(token)), false);
    assert.equal(capturedCalls[0].envToken, token);
    assert.equal(readFileSync(githubEnv, 'utf8'), '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fails closed when LUPASS_TOKEN is missing without spawning lupass', () => {
  let spawned = false;
  let stderr = '';
  const exit = runAction({
    env: { INPUT_REFERENCES: 'DB_PASS=lupass://prod/db/password' },
    writeStdout: () => {},
    writeStderr: (s) => {
      stderr += s;
    },
    spawn: () => {
      spawned = true;
      return { status: 0 };
    },
  });
  assert.equal(exit, 1);
  assert.equal(spawned, false);
  assert.ok(stderr.includes('LUPASS_TOKEN'));
});

test('propagates non-zero exit on revoked/failed lupass inject without writing GITHUB_ENV', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lupass-action-fail-test-'));
  const githubEnv = join(dir, 'github_env');
  writeFileSync(githubEnv, '', 'utf8');
  let stderr = '';
  try {
    const exit = runAction({
      env: {
        LUPASS_TOKEN: 'lps_ci_revoked_token',
        INPUT_REFERENCES: 'DB_PASS=lupass://prod/db/password',
        GITHUB_ENV: githubEnv,
      },
      writeStdout: () => {},
      writeStderr: (s) => {
        stderr += s;
      },
      spawn: () => ({ status: 1, stdout: '', stderr: 'lupass: server sync failed (HTTP 401): revoked\n' }),
    });
    assert.equal(exit, 1);
    assert.ok(stderr.includes('revoked'));
    assert.equal(readFileSync(githubEnv, 'utf8'), '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
