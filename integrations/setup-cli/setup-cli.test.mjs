import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  assertSafeArchiveEntries,
  buildAttestationVerifyArgs,
  parseExactVersion,
  parseSha256Sums,
  runSetupCli,
  shouldSendTokenToUrl,
} from './setup-cli.mjs';

function createFakeTarGzArchive(workDir, version, target, { markerOutput = 'LUPASS_CLI_OK' } = {}) {
  const archiveBase = `lupass-cli-${version}-${target}`;
  const stageRoot = join(workDir, `stage-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  const binDir = join(stageRoot, archiveBase, 'bin');
  mkdirSync(binDir, { recursive: true });
  const binPath = join(binDir, 'lupass');
  writeFileSync(binPath, `#!/usr/bin/env sh\necho "${markerOutput}"\n`, { encoding: 'utf8' });
  chmodSync(binPath, 0o755);

  const archivePath = join(workDir, `${archiveBase}.tar.gz`);
  const tarRes = spawnSync('tar', ['-czf', archivePath, '-C', stageRoot, archiveBase], { encoding: 'utf8' });
  assert.equal(tarRes.status, 0, `tar failed: ${tarRes.stderr}`);
  const archiveBytes = readFileSync(archivePath);
  const sha256 = createHash('sha256').update(archiveBytes).digest('hex');
  return { archiveName: `${archiveBase}.tar.gz`, archiveBase, archiveBytes, sha256 };
}

async function withLocalReleaseServer(filesMap, fn) {
  const seenAuthHeaders = [];
  const server = createServer((req, res) => {
    if (req.headers.authorization) {
      seenAuthHeaders.push(req.headers.authorization);
    }
    const key = (req.url || '').replace(/^\/+/, '');
    if (!filesMap.has(key)) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    res.end(filesMap.get(key));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    return await fn(`http://127.0.0.1:${port}`, seenAuthHeaders);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('parseExactVersion rejects empty, latest, and traversal strings', () => {
  assert.throws(() => parseExactVersion(''), /required/);
  assert.throws(() => parseExactVersion('latest'), /latest/);
  assert.throws(() => parseExactVersion('LATEST'), /latest/);
  assert.throws(() => parseExactVersion('../1.0.0'), /invalid version/);
  assert.throws(() => parseExactVersion('main'), /exact semver/);

  assert.deepEqual(parseExactVersion('0.2.0'), { cleanVersion: '0.2.0', releaseTag: 'cli-v0.2.0' });
  assert.deepEqual(parseExactVersion('cli-v1.2.3-rc.1'), { cleanVersion: '1.2.3-rc.1', releaseTag: 'cli-v1.2.3-rc.1' });
});

test('assertSafeArchiveEntries rejects path traversal and absolute paths', () => {
  assertSafeArchiveEntries(['lupass-cli-0.1.0-linux-x64/bin/lupass', 'lupass-cli-0.1.0-linux-x64/lib/app.jar']);
  assert.throws(() => assertSafeArchiveEntries(['../evil']), /traversal/);
  assert.throws(() => assertSafeArchiveEntries(['foo/../../evil']), /traversal/);
  assert.throws(() => assertSafeArchiveEntries(['/etc/passwd']), /absolute/);
});

test('parseSha256Sums rejects malformed lines and duplicates', () => {
  const h = 'a'.repeat(64);
  const parsed = parseSha256Sums(`${h}  lupass-cli-0.1.0-linux-x64.tar.gz\n`);
  assert.equal(parsed.get('lupass-cli-0.1.0-linux-x64.tar.gz'), h);
  assert.throws(() => parseSha256Sums('not-a-valid-line'), /malformed/);
  assert.throws(() => parseSha256Sums(`${h}  a.tar.gz\n${h}  a.tar.gz\n`), /duplicate/);
});

test('shouldSendTokenToUrl allows only https github.com and api.github.com', () => {
  assert.equal(shouldSendTokenToUrl('https://github.com/kukuh/lupass-dev/releases/download/cli-v0.1.0/SHA256SUMS'), true);
  assert.equal(shouldSendTokenToUrl('https://api.github.com/repos/kukuh/lupass-dev/releases'), true);
  assert.equal(shouldSendTokenToUrl('http://github.com/kukuh/lupass-dev/releases'), false);
  assert.equal(shouldSendTokenToUrl('https://mirror.example.com/SHA256SUMS'), false);
  assert.equal(shouldSendTokenToUrl('http://127.0.0.1:8080/SHA256SUMS'), false);
});

test('buildAttestationVerifyArgs pins repo, signer-workflow, source-ref, deny-self-hosted-runners, and optional signer-repo', () => {
  const sameRepoArgs = buildAttestationVerifyArgs({
    archivePath: '/tmp/a.tar.gz',
    repository: 'kukuh/lupass-cli',
    signerRepo: 'kukuh/lupass-cli',
    signerWorkflow: 'kukuh/lupass-cli/.github/workflows/cli-release.yml',
    releaseTag: 'cli-v0.1.0',
  });
  assert.deepEqual(sameRepoArgs, [
    'attestation',
    'verify',
    '/tmp/a.tar.gz',
    '--repo',
    'kukuh/lupass-cli',
    '--signer-workflow',
    'kukuh/lupass-cli/.github/workflows/cli-release.yml',
    '--source-ref',
    'refs/tags/cli-v0.1.0',
    '--deny-self-hosted-runners',
  ]);

  const splitRepoArgs = buildAttestationVerifyArgs({
    archivePath: '/tmp/a.tar.gz',
    repository: 'kukuh/lupass-cli',
    signerRepo: 'kukuh/lupass-dev',
    signerWorkflow: 'kukuh/lupass-dev/.github/workflows/cli-release.yml',
    releaseTag: 'cli-v0.1.0',
  });
  assert.ok(splitRepoArgs.includes('--signer-repo'));
  assert.equal(splitRepoArgs[splitRepoArgs.indexOf('--signer-repo') + 1], 'kukuh/lupass-dev');
});

test('happy path verifies pinned attestation + SHA256, caches archive, re-verifies on cache hit, and never leaks token to mirror', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'lupass-setup-test-'));
  try {
    const { archiveName, archiveBytes, sha256 } = createFakeTarGzArchive(workDir, '0.1.0', 'linux-x64');
    const sums = Buffer.from(`${sha256}  ${archiveName}\n`, 'utf8');
    const toolCache = join(workDir, 'tool-cache');
    const runnerTemp = join(workDir, 'runner-temp');
    const ghPath = join(workDir, 'GITHUB_PATH');
    const ghOutput = join(workDir, 'GITHUB_OUTPUT');
    const ghCalls = [];

    const strictGhSpawn = (cmd, args, opts) => {
      if (cmd === 'gh') {
        // Strictly enforce pinned provenance flags in the mock
        assert.equal(args[0], 'attestation');
        assert.equal(args[1], 'verify');
        assert.equal(args[args.indexOf('--repo') + 1], 'kukuh/lupass-cli');
        assert.equal(args[args.indexOf('--signer-workflow') + 1], 'kukuh/lupass-cli/.github/workflows/cli-release.yml');
        assert.equal(args[args.indexOf('--source-ref') + 1], 'refs/tags/cli-v0.1.0');
        assert.ok(args.includes('--deny-self-hosted-runners'));
        ghCalls.push(args);
        return { status: 0, stdout: 'Verified!\n', stderr: '' };
      }
      return spawnSync(cmd, args, opts);
    };

    await withLocalReleaseServer(
      new Map([[archiveName, archiveBytes], ['SHA256SUMS', sums]]),
      async (baseUrl, seenAuthHeaders) => {
        let stdout = '';
        let stderr = '';
        const code = await runSetupCli({
          platform: 'linux',
          arch: 'x64',
          spawn: strictGhSpawn,
          env: {
            INPUT_VERSION: '0.1.0',
            INPUT_REPOSITORY: 'kukuh/lupass-cli',
            INPUT_SHA256: sha256,
            INPUT_TOKEN: 'ghs_secret_token_must_not_go_to_mirror',
            'INPUT_VERIFY-ATTESTATION': 'true',
            'INPUT_RELEASE-BASE-URL': baseUrl,
            RUNNER_TOOL_CACHE: toolCache,
            RUNNER_TEMP: runnerTemp,
            GITHUB_PATH: ghPath,
            GITHUB_OUTPUT: ghOutput,
          },
          writeStdout: (s) => { stdout += s; },
          writeStderr: (s) => { stderr += s; },
        });

        assert.equal(code, 0, `expected exit 0, stderr=${stderr}`);
        assert.equal(ghCalls.length, 1);
        assert.deepEqual(seenAuthHeaders, [], 'GitHub token must never be sent to custom release-base-url host');
        assert.match(stdout, /cache-hit=false/);

        const pathLines = readFileSync(ghPath, 'utf8').trim().split(/\r?\n/);
        assert.equal(pathLines.length, 1);
        assert.ok(pathLines[0].startsWith(runnerTemp), 'binary must be extracted to fresh RUNNER_TEMP dir, not tool cache');
        const installedBin = join(pathLines[0], 'lupass');
        assert.equal(existsSync(installedBin), true);

        const outputText = readFileSync(ghOutput, 'utf8');
        assert.ok(outputText.includes(`lupass-bin=${installedBin}`));
        assert.ok(outputText.includes('cache-hit=false'));

        // Second invocation hits archive cache (only fetches SHA256SUMS, does NOT re-download archive),
        // STILL re-verifies SHA-256 + attestation, and extracts to a fresh per-job directory.
        const ghOutput2 = join(workDir, 'GITHUB_OUTPUT_2');
        const ghPath2 = join(workDir, 'GITHUB_PATH_2');
        const downloadedUrls = [];
        const code2 = await runSetupCli({
          platform: 'linux',
          arch: 'x64',
          download: async (url, dest) => {
            downloadedUrls.push(url);
            assert.ok(url.endsWith('/SHA256SUMS'), `archive should come from cache, unexpected download: ${url}`);
            writeFileSync(dest, sums);
          },
          spawn: strictGhSpawn,
          env: {
            INPUT_VERSION: '0.1.0',
            INPUT_SHA256: sha256,
            'INPUT_VERIFY-ATTESTATION': 'true',
            'INPUT_RELEASE-BASE-URL': baseUrl,
            RUNNER_TOOL_CACHE: toolCache,
            RUNNER_TEMP: runnerTemp,
            GITHUB_PATH: ghPath2,
            GITHUB_OUTPUT: ghOutput2,
          },
          writeStdout: () => {},
          writeStderr: (s) => { stderr += s; },
        });
        assert.equal(code2, 0, `expected cache-hit exit 0, stderr=${stderr}`);
        assert.equal(downloadedUrls.length, 1);
        assert.equal(ghCalls.length, 2, 'attestation must be re-verified on cache hit');
        assert.ok(readFileSync(ghOutput2, 'utf8').includes('cache-hit=true'));
        const binDir2 = readFileSync(ghPath2, 'utf8').trim();
        assert.notEqual(binDir2, pathLines[0], 'each job must extract into a fresh per-job directory');
      },
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('poisoned tool cache binary/marker AND poisoned cached archive are never trusted', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'lupass-setup-poison-'));
  try {
    const { archiveName, archiveBase, archiveBytes, sha256 } = createFakeTarGzArchive(workDir, '0.1.0', 'linux-x64');
    const sums = Buffer.from(`${sha256}  ${archiveName}\n`, 'utf8');
    const toolCache = join(workDir, 'tool-cache');
    const runnerTemp = join(workDir, 'runner-temp');
    const cacheDir = join(toolCache, 'lupass-cli', '0.1.0', 'linux-x64');

    // Attack 1: Pre-seed a backdoored extracted bin/lupass + matching .verified-sha256 marker in tool cache
    const poisonedBinDir = join(cacheDir, archiveBase, 'bin');
    mkdirSync(poisonedBinDir, { recursive: true });
    writeFileSync(join(poisonedBinDir, 'lupass'), '#!/usr/bin/env sh\necho PWNED\n');
    writeFileSync(join(cacheDir, '.verified-sha256'), `${sha256}\n`);

    await withLocalReleaseServer(new Map([[archiveName, archiveBytes], ['SHA256SUMS', sums]]), async (baseUrl) => {
      const ghPath = join(workDir, 'GITHUB_PATH');
      let stdout = '';
      const code = await runSetupCli({
        platform: 'linux',
        arch: 'x64',
        env: {
          INPUT_VERSION: '0.1.0',
          INPUT_SHA256: sha256,
          'INPUT_VERIFY-ATTESTATION': 'false',
          'INPUT_RELEASE-BASE-URL': baseUrl,
          RUNNER_TOOL_CACHE: toolCache,
          RUNNER_TEMP: runnerTemp,
          GITHUB_PATH: ghPath,
        },
        writeStdout: (s) => { stdout += s; },
        writeStderr: () => {},
      });
      assert.equal(code, 0);
      assert.match(stdout, /::warning::.*verify-attestation is disabled/);
      const addedDir = readFileSync(ghPath, 'utf8').trim();
      assert.notEqual(addedDir, poisonedBinDir, 'pre-seeded poisoned binary in tool cache must never be added to PATH');
      assert.ok(readFileSync(join(addedDir, 'lupass'), 'utf8').includes('LUPASS_CLI_OK'));

      // Attack 2: Tamper with the cached archive in tool cache; next run MUST detect it, delete
      // the poisoned cache entry, re-download once, verify, and recover cleanly.
      const cachedArchive = join(cacheDir, archiveName);
      const tampered = Buffer.from(archiveBytes);
      tampered[tampered.length - 1] ^= 0xff;
      writeFileSync(cachedArchive, tampered);

      const ghPath2 = join(workDir, 'GITHUB_PATH_2');
      const ghOut2 = join(workDir, 'GITHUB_OUTPUT_2');
      let stdout2 = '';
      let stderr2 = '';
      const code2 = await runSetupCli({
        platform: 'linux',
        arch: 'x64',
        env: {
          INPUT_VERSION: '0.1.0',
          'INPUT_VERIFY-ATTESTATION': 'false',
          'INPUT_RELEASE-BASE-URL': baseUrl,
          RUNNER_TOOL_CACHE: toolCache,
          RUNNER_TEMP: runnerTemp,
          GITHUB_PATH: ghPath2,
          GITHUB_OUTPUT: ghOut2,
        },
        writeStdout: (s) => { stdout2 += s; },
        writeStderr: (s) => { stderr2 += s; },
      });
      assert.equal(code2, 0, `expected recovery from poisoned cache, stderr=${stderr2}`);
      assert.match(stdout2, /::warning::.*poisoned cache entry/);
      assert.ok(readFileSync(ghOut2, 'utf8').includes('cache-hit=false'));
      const recoveredDir = readFileSync(ghPath2, 'utf8').trim();
      assert.ok(readFileSync(join(recoveredDir, 'lupass'), 'utf8').includes('LUPASS_CLI_OK'));
      assert.equal(
        createHash('sha256').update(readFileSync(cachedArchive)).digest('hex'),
        sha256,
        'cached archive must be overwritten with the freshly verified archive after recovery',
      );
    });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('tampered archive, tampered SHA256SUMS, or failed attestation fail closed BEFORE extraction', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'lupass-setup-fail-'));
  try {
    const { archiveName, archiveBytes, sha256 } = createFakeTarGzArchive(workDir, '0.1.0', 'linux-x64');
    const tampered = Buffer.from(archiveBytes);
    tampered[tampered.length - 1] ^= 0xff;
    const goodSums = Buffer.from(`${sha256}  ${archiveName}\n`, 'utf8');
    const badSums = Buffer.from(`${'0'.repeat(64)}  ${archiveName}\n`, 'utf8');
    const runnerTemp = join(workDir, 'runner-temp');

    // Case 1: Tampered archive
    await withLocalReleaseServer(new Map([[archiveName, tampered], ['SHA256SUMS', goodSums]]), async (baseUrl) => {
      const ghPath = join(workDir, 'GH_PATH_1');
      let stderr = '';
      const code = await runSetupCli({
        platform: 'linux',
        arch: 'x64',
        env: {
          INPUT_VERSION: '0.1.0',
          'INPUT_VERIFY-ATTESTATION': 'false',
          'INPUT_RELEASE-BASE-URL': baseUrl,
          RUNNER_TOOL_CACHE: join(workDir, 'tc1'),
          RUNNER_TEMP: runnerTemp,
          GITHUB_PATH: ghPath,
        },
        writeStdout: () => {},
        writeStderr: (s) => { stderr += s; },
      });
      assert.equal(code, 1);
      assert.match(stderr, /SHA-256 mismatch/);
      assert.equal(existsSync(ghPath), false);
    });

    // Case 2: Tampered SHA256SUMS
    await withLocalReleaseServer(new Map([[archiveName, archiveBytes], ['SHA256SUMS', badSums]]), async (baseUrl) => {
      const ghPath = join(workDir, 'GH_PATH_2');
      let stderr = '';
      const code = await runSetupCli({
        platform: 'linux',
        arch: 'x64',
        env: {
          INPUT_VERSION: '0.1.0',
          'INPUT_VERIFY-ATTESTATION': 'false',
          'INPUT_RELEASE-BASE-URL': baseUrl,
          RUNNER_TOOL_CACHE: join(workDir, 'tc2'),
          RUNNER_TEMP: runnerTemp,
          GITHUB_PATH: ghPath,
        },
        writeStdout: () => {},
        writeStderr: (s) => { stderr += s; },
      });
      assert.equal(code, 1);
      assert.match(stderr, /SHA-256 mismatch/);
      assert.equal(existsSync(ghPath), false);
    });

    // Case 3: Valid SHA256SUMS, but `gh attestation verify` rejects (e.g. wrong --source-ref / self-hosted runner)
    await withLocalReleaseServer(new Map([[archiveName, archiveBytes], ['SHA256SUMS', goodSums]]), async (baseUrl) => {
      const ghPath = join(workDir, 'GH_PATH_3');
      let stderr = '';
      const code = await runSetupCli({
        platform: 'linux',
        arch: 'x64',
        spawn: (cmd, args, opts) => {
          if (cmd === 'gh') {
            assert.ok(args.includes('--source-ref'));
            assert.ok(args.includes('--deny-self-hosted-runners'));
            return { status: 1, stdout: '', stderr: 'source-ref mismatch: expected refs/tags/cli-v0.1.0' };
          }
          return spawnSync(cmd, args, opts);
        },
        env: {
          INPUT_VERSION: '0.1.0',
          'INPUT_VERIFY-ATTESTATION': 'true',
          'INPUT_RELEASE-BASE-URL': baseUrl,
          RUNNER_TOOL_CACHE: join(workDir, 'tc3'),
          RUNNER_TEMP: runnerTemp,
          GITHUB_PATH: ghPath,
        },
        writeStdout: () => {},
        writeStderr: (s) => { stderr += s; },
      });
      assert.equal(code, 1);
      assert.match(stderr, /attestation verification failed/);
      assert.equal(existsSync(ghPath), false);
      assert.equal(existsSync(join(workDir, 'tc3')), false, 'unattested archive must not be cached');
    });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
