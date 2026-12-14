#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SEMVER_PATTERN = /^(?:cli-)?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const TOKEN_ALLOWED_HOSTS = new Set(['github.com', 'api.github.com']);

/**
 * Validates and normalizes the requested CLI version.
 * Rejects empty values, "latest", and any non-semver or traversal strings.
 */
export function parseExactVersion(rawVersion) {
  const trimmed = String(rawVersion || '').trim();
  if (!trimmed) {
    throw new Error('lupass/setup-cli: `version` input is required (floating "latest" is not allowed).');
  }
  if (trimmed.toLowerCase() === 'latest') {
    throw new Error('lupass/setup-cli: `version: latest` is rejected; pin an exact release version (e.g. 0.1.0).');
  }
  if (trimmed.includes('..') || trimmed.includes('/') || trimmed.includes('\\')) {
    throw new Error(`lupass/setup-cli: invalid version string "${trimmed}".`);
  }
  const match = SEMVER_PATTERN.exec(trimmed);
  if (!match) {
    throw new Error(`lupass/setup-cli: version "${trimmed}" must be an exact semver (e.g. 0.1.0 or cli-v0.1.0).`);
  }
  const cleanVersion = match[1];
  return {
    cleanVersion,
    releaseTag: `cli-v${cleanVersion}`,
  };
}

/**
 * Resolves the Lupass CLI release target identifier for the current OS & CPU architecture.
 */
export function resolvePlatformTarget(platform = process.platform, arch = process.arch) {
  if (platform === 'linux' && arch === 'x64') {
    return { target: 'linux-x64', ext: 'tar.gz', binName: 'lupass' };
  }
  if (platform === 'linux' && arch === 'arm64') {
    return { target: 'linux-arm64', ext: 'tar.gz', binName: 'lupass' };
  }
  if (platform === 'darwin' && arch === 'arm64') {
    return { target: 'macos-arm64', ext: 'tar.gz', binName: 'lupass' };
  }
  if (platform === 'win32' && arch === 'x64') {
    return { target: 'windows-x64', ext: 'zip', binName: 'lupass.cmd' };
  }
  throw new Error(`lupass/setup-cli: unsupported runner platform/arch (${platform}/${arch}).`);
}

/**
 * Parses a standard SHA256SUMS file into a Map<filename, lowercaseSha256Hex>.
 */
export function parseSha256Sums(rawText) {
  const map = new Map();
  const lines = String(rawText || '').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      throw new Error(`lupass/setup-cli: malformed SHA256SUMS line: ${line}`);
    }
    const hex = match[1].toLowerCase();
    const filename = match[2].trim();
    if (map.has(filename)) {
      throw new Error(`lupass/setup-cli: duplicate SHA256SUMS entry for ${filename}`);
    }
    map.set(filename, hex);
  }
  return map;
}

/**
 * Computes SHA-256 hex digest of a file on disk.
 */
export function computeFileSha256(filePath) {
  const buf = readFileSync(filePath);
  return createHash('sha256').update(buf).digest('hex');
}

/**
 * Constant-time SHA-256 hex comparison. Throws on mismatch or malformed digest.
 */
export function assertSha256Matches(actualHex, expectedHex, label) {
  const a = String(actualHex || '').trim().toLowerCase();
  const e = String(expectedHex || '').trim().toLowerCase();
  if (!SHA256_HEX_PATTERN.test(a) || !SHA256_HEX_PATTERN.test(e)) {
    throw new Error(`lupass/setup-cli: malformed SHA-256 digest while verifying ${label}.`);
  }
  const bufA = Buffer.from(a, 'hex');
  const bufE = Buffer.from(e, 'hex');
  if (!timingSafeEqual(bufA, bufE)) {
    throw new Error(`lupass/setup-cli: SHA-256 mismatch for ${label} (expected ${e}, got ${a}).`);
  }
}

/**
 * Validates archive entry paths to prevent zip-slip / path traversal attacks before extraction.
 */
export function assertSafeArchiveEntries(entryPaths) {
  for (const rawEntry of entryPaths) {
    const entry = String(rawEntry || '').trim();
    if (!entry) continue;
    if (isAbsolute(entry) || entry.startsWith('/') || entry.startsWith('\\')) {
      throw new Error(`lupass/setup-cli: refusing archive with absolute path entry: ${entry}`);
    }
    const norm = normalize(entry).replace(/\\/g, '/');
    if (norm === '..' || norm.startsWith('../') || norm.includes('/../')) {
      throw new Error(`lupass/setup-cli: refusing archive with path traversal entry: ${entry}`);
    }
  }
}

/**
 * Builds the exact `gh attestation verify` arguments, pinning repository, signer workflow,
 * exact release tag ref (`refs/tags/cli-v<version>`), and denying self-hosted runners.
 */
export function buildAttestationVerifyArgs({
  archivePath,
  repository,
  signerRepo,
  signerWorkflow,
  releaseTag,
}) {
  const args = [
    'attestation',
    'verify',
    archivePath,
    '--repo',
    repository,
    '--signer-workflow',
    signerWorkflow,
    '--source-ref',
    `refs/tags/${releaseTag}`,
    '--deny-self-hosted-runners',
  ];
  if (signerRepo && signerRepo !== repository) {
    args.push('--signer-repo', signerRepo);
  }
  return args;
}

/**
 * Determines whether a download URL is eligible to receive the GitHub token Authorization header.
 * Never sends GitHub tokens to arbitrary mirror/custom hosts.
 */
export function shouldSendTokenToUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    return parsed.protocol === 'https:' && TOKEN_ALLOWED_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

async function defaultDownload(url, destPath, token) {
  const headers = { 'User-Agent': 'lupass-setup-cli/1' };
  if (token && shouldSendTokenToUrl(url)) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(url, { headers, redirect: 'follow' });
  if (!res.ok) {
    throw new Error(`lupass/setup-cli: failed to download ${url} (HTTP ${res.status} ${res.statusText}).`);
  }
  const data = Buffer.from(await res.arrayBuffer());
  writeFileSync(destPath, data);
}

function verifyBuildAttestation({
  archivePath,
  repository,
  signerRepo,
  signerWorkflow,
  releaseTag,
  token,
  spawn,
  env,
}) {
  const ghEnv = { ...env };
  if (token) {
    ghEnv.GH_TOKEN = token;
  }
  const args = buildAttestationVerifyArgs({
    archivePath,
    repository,
    signerRepo,
    signerWorkflow,
    releaseTag,
  });
  const res = spawn('gh', args, {
    env: ghEnv,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (res.error) {
    throw new Error(`lupass/setup-cli: failed to run \`gh attestation verify\`: ${res.error.message}`);
  }
  if (res.status !== 0) {
    const detail = (res.stderr || res.stdout || '').trim();
    throw new Error(
      `lupass/setup-cli: build provenance attestation verification failed (exit ${res.status}): ${detail}`,
    );
  }
}

function extractArchiveSafely({ archivePath, ext, destDir, spawn }) {
  mkdirSync(destDir, { recursive: true });
  if (ext === 'tar.gz') {
    const listRes = spawn('tar', ['-tzf', archivePath], { encoding: 'utf8' });
    if (listRes.error || listRes.status !== 0) {
      throw new Error(`lupass/setup-cli: failed to inspect tar archive: ${listRes.stderr || listRes.error?.message}`);
    }
    assertSafeArchiveEntries((listRes.stdout || '').split(/\r?\n/));

    const extractRes = spawn('tar', ['-xzf', archivePath, '-C', destDir], { encoding: 'utf8' });
    if (extractRes.error || extractRes.status !== 0) {
      throw new Error(`lupass/setup-cli: failed to extract tar archive: ${extractRes.stderr || extractRes.error?.message}`);
    }
    return;
  }
  if (ext === 'zip') {
    const psScript = [
      'Add-Type -AssemblyName System.IO.Compression.FileSystem;',
      `$zip = [System.IO.Compression.ZipFile]::OpenRead('${archivePath.replace(/'/g, "''")}');`,
      'try { $zip.Entries | ForEach-Object { $_.FullName } } finally { $zip.Dispose() }',
    ].join(' ');
    const listRes = spawn('powershell', ['-NoProfile', '-Command', psScript], { encoding: 'utf8' });
    if (listRes.error || listRes.status !== 0) {
      throw new Error(`lupass/setup-cli: failed to inspect zip archive: ${listRes.stderr || listRes.error?.message}`);
    }
    assertSafeArchiveEntries((listRes.stdout || '').split(/\r?\n/));

    const extractScript = `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`;
    const extractRes = spawn('powershell', ['-NoProfile', '-Command', extractScript], { encoding: 'utf8' });
    if (extractRes.error || extractRes.status !== 0) {
      throw new Error(`lupass/setup-cli: failed to extract zip archive: ${extractRes.stderr || extractRes.error?.message}`);
    }
    return;
  }
  throw new Error(`lupass/setup-cli: unsupported archive extension: ${ext}`);
}

function getInput(env, name, fallback = '') {
  const upper = name.toUpperCase();
  const underscored = upper.replace(/-/g, '_');
  const raw = env[`INPUT_${upper}`] ?? env[`INPUT_${underscored}`] ?? fallback;
  return String(raw).trim();
}

function writeGithubOutput(outputPath, key, value) {
  if (!outputPath) return;
  appendFileSync(outputPath, `${key}=${value}\n`, { encoding: 'utf8' });
}

function addGithubPath(pathFile, binDir) {
  if (!pathFile) return;
  appendFileSync(pathFile, `${binDir}\n`, { encoding: 'utf8' });
}

/**
 * Main entrypoint for `lupass/setup-cli`.
 *
 * Security invariants:
 * - Requires an exact semver `version` (never floating "latest").
 * - Caches ONLY the release archive (never an extracted binary tree); on EVERY run—including cache
 *   hits—re-verifies SHA-256 against SHA256SUMS (and any pinned `sha256`), re-verifies pinned
 *   GitHub SLSA build provenance (`--signer-workflow`, `--source-ref`, `--deny-self-hosted-runners`),
 *   and extracts into a fresh per-job directory before adding to PATH.
 * - Never sends GitHub tokens to custom `release-base-url` mirror hosts.
 * - Fails closed on any checksum mismatch, cache poisoning, traversal entry, or attestation failure.
 */
export async function runSetupCli({
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  download = defaultDownload,
  spawn = spawnSync,
  writeStdout = (s) => process.stdout.write(s),
  writeStderr = (s) => process.stderr.write(s),
} = {}) {
  try {
    const rawVersion = getInput(env, 'version');
    const { cleanVersion, releaseTag } = parseExactVersion(rawVersion);

    const repository = getInput(env, 'repository', 'kukuh/lupass-cli');
    if (!REPO_PATTERN.test(repository)) {
      throw new Error(`lupass/setup-cli: invalid repository "${repository}" (expected owner/repo).`);
    }

    const signerRepo = getInput(env, 'signer-repo') || repository;
    if (!REPO_PATTERN.test(signerRepo)) {
      throw new Error(`lupass/setup-cli: invalid signer-repo "${signerRepo}" (expected owner/repo).`);
    }

    const signerWorkflow = getInput(env, 'signer-workflow') || `${signerRepo}/.github/workflows/cli-release.yml`;

    const pinnedSha256 = getInput(env, 'sha256');
    if (pinnedSha256 && !SHA256_HEX_PATTERN.test(pinnedSha256.toLowerCase())) {
      throw new Error('lupass/setup-cli: `sha256` input must be a 64-character hex SHA-256 digest.');
    }

    const verifyAttestation = getInput(env, 'verify-attestation', 'true').toLowerCase() !== 'false';
    const token = getInput(env, 'token') || (env.GITHUB_TOKEN || '').trim();
    const baseUrlOverride = getInput(env, 'release-base-url');

    const { target, ext, binName } = resolvePlatformTarget(platform, arch);
    const archiveBase = `lupass-cli-${cleanVersion}-${target}`;
    const archiveName = `${archiveBase}.${ext}`;

    const toolCacheRoot = (env.RUNNER_TOOL_CACHE || '').trim() || join(tmpdir(), 'lupass-tool-cache');
    const cacheDir = resolve(toolCacheRoot, 'lupass-cli', cleanVersion, target);
    const cachedArchivePath = join(cacheDir, archiveName);

    const releaseBaseUrl = baseUrlOverride
      ? baseUrlOverride.replace(/\/+$/, '')
      : `https://github.com/${repository}/releases/download/${releaseTag}`;

    const stagingDir = mkdtempSync(join(tmpdir(), 'lupass-setup-'));
    try {
      const sumsPath = join(stagingDir, 'SHA256SUMS');
      const stagedArchivePath = join(stagingDir, archiveName);

      // Always fetch fresh SHA256SUMS so cached archives are verified against authoritative digests.
      await download(`${releaseBaseUrl}/SHA256SUMS`, sumsPath, token);
      const sumsMap = parseSha256Sums(readFileSync(sumsPath, 'utf8'));
      const expectedFromSums = sumsMap.get(archiveName);
      if (!expectedFromSums) {
        throw new Error(`lupass/setup-cli: SHA256SUMS does not contain an entry for ${archiveName}.`);
      }

      let cacheHit = false;
      if (existsSync(cachedArchivePath)) {
        copyFileSync(cachedArchivePath, stagedArchivePath);
        const cachedSha = computeFileSha256(stagedArchivePath);
        try {
          assertSha256Matches(cachedSha, expectedFromSums, `cached ${archiveName}`);
          cacheHit = true;
        } catch {
          writeStdout(
            `::warning::lupass/setup-cli: cached archive ${archiveName} failed SHA-256 verification; deleting poisoned cache entry and re-downloading once.\n`,
          );
          rmSync(cachedArchivePath, { force: true });
          rmSync(stagedArchivePath, { force: true });
          await download(`${releaseBaseUrl}/${archiveName}`, stagedArchivePath, token);
        }
      } else {
        await download(`${releaseBaseUrl}/${archiveName}`, stagedArchivePath, token);
      }

      const actualSha256 = computeFileSha256(stagedArchivePath);
      assertSha256Matches(actualSha256, expectedFromSums, `${archiveName} (SHA256SUMS)`);
      if (pinnedSha256) {
        assertSha256Matches(actualSha256, pinnedSha256, `${archiveName} (pinned sha256 input)`);
      }

      if (verifyAttestation) {
        verifyBuildAttestation({
          archivePath: stagedArchivePath,
          repository,
          signerRepo,
          signerWorkflow,
          releaseTag,
          token,
          spawn,
          env,
        });
      } else {
        writeStdout(
          `::warning::lupass/setup-cli: verify-attestation is disabled; skipping GitHub SLSA build provenance verification for ${archiveName}.\n`,
        );
      }

      // Persist ONLY the verified archive in tool cache to save future downloads (never an extracted binary).
      if (!cacheHit) {
        mkdirSync(cacheDir, { recursive: true });
        copyFileSync(stagedArchivePath, cachedArchivePath);
      }

      // Extract into a fresh per-job directory so persistent-runner cache trees can never be poisoned.
      const runnerTempRoot = (env.RUNNER_TEMP || '').trim() || tmpdir();
      mkdirSync(runnerTempRoot, { recursive: true });
      const jobInstallDir = mkdtempSync(join(runnerTempRoot, `lupass-cli-${cleanVersion}-`));
      try {
        extractArchiveSafely({ archivePath: stagedArchivePath, ext, destDir: jobInstallDir, spawn });

        const binDir = join(jobInstallDir, archiveBase, 'bin');
        const binPath = join(binDir, binName);
        if (!existsSync(binPath)) {
          throw new Error(`lupass/setup-cli: extracted archive missing expected binary at ${archiveBase}/bin/${binName}.`);
        }
        if (platform !== 'win32') {
          chmodSync(binPath, 0o755);
        }

        addGithubPath(env.GITHUB_PATH, binDir);
        writeGithubOutput(env.GITHUB_OUTPUT, 'lupass-bin', binPath);
        writeGithubOutput(env.GITHUB_OUTPUT, 'cache-hit', cacheHit ? 'true' : 'false');
        writeStdout(
          `lupass/setup-cli: installed verified ${archiveBase} into fresh job directory (${binPath}, cache-hit=${cacheHit}).\n`,
        );
        return 0;
      } catch (extractErr) {
        rmSync(jobInstallDir, { recursive: true, force: true });
        throw extractErr;
      }
    } finally {
      rmSync(stagingDir, { recursive: true, force: true });
    }
  } catch (err) {
    writeStderr(`${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

const isDirectExecution = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isDirectExecution) {
  const code = await runSetupCli();
  process.exit(code);
}
