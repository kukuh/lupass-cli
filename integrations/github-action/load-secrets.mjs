#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ENV_KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Emits GitHub Actions `::add-mask::` commands for a secret value and each non-empty line
 * of a multiline secret. Must ALWAYS be called BEFORE exporting to GITHUB_ENV or outputs.
 */
export function emitMasks(value, writeStdout = (s) => process.stdout.write(s)) {
  if (!value) return;
  const lines = String(value).split(/\r?\n/);
  for (const line of lines) {
    if (line.length > 0) {
      writeStdout(`::add-mask::${line}\n`);
    }
  }
}

/**
 * Parses multiline `KEY=lupass://...` mappings from `references` input or an `.env.tpl` file.
 */
export function parseReferenceMappings(rawText) {
  const entries = [];
  if (!rawText) return entries;
  const lines = rawText.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) {
      throw new Error(`Invalid reference mapping (expected KEY=lupass://...): ${line}`);
    }
    const key = line.slice(0, eqIdx).trim();
    const ref = line.slice(eqIdx + 1).trim();
    if (!ENV_KEY_PATTERN.test(key)) {
      throw new Error(`Invalid environment variable name: ${key}`);
    }
    if (!ref.includes('lupass://')) {
      throw new Error(`Mapping for ${key} must contain a lupass:// reference`);
    }
    entries.push({ key, ref });
  }
  return entries;
}

/**
 * Appends resolved key/value pairs to GITHUB_ENV using a random per-entry delimiter
 * to prevent multiline GITHUB_ENV injection.
 */
export function appendToGithubEnv(githubEnvPath, resolvedEntries) {
  if (!githubEnvPath) {
    throw new Error('GITHUB_ENV is not set; cannot export resolved secrets');
  }
  for (const { key, value } of resolvedEntries) {
    const delimiter = `LUPASS_EOF_${randomBytes(12).toString('hex')}`;
    appendFileSync(githubEnvPath, `${key}<<${delimiter}\n${value}\n${delimiter}\n`, { encoding: 'utf8' });
  }
}

function buildDelimitedTemplate(entries) {
  const marker = `LUPASS_MARK_${randomBytes(12).toString('hex')}`;
  const chunks = entries.map(({ key, ref }) => `${marker}:START:${key}\n${ref}\n${marker}:END:${key}`);
  return { marker, content: chunks.join('\n') };
}

function parseDelimitedOutput(output, entries, marker) {
  const resolved = [];
  for (const { key } of entries) {
    const startTag = `${marker}:START:${key}\n`;
    const endTag = `\n${marker}:END:${key}`;
    const startIdx = output.indexOf(startTag);
    if (startIdx === -1) {
      throw new Error(`Failed to extract resolved secret for ${key}`);
    }
    const valueStart = startIdx + startTag.length;
    const endIdx = output.indexOf(endTag, valueStart);
    if (endIdx === -1) {
      throw new Error(`Truncated resolved secret output for ${key}`);
    }
    resolved.push({ key, value: output.slice(valueStart, endIdx) });
  }
  return resolved;
}

/**
 * Executes the GitHub Action workflow.
 *
 * Security invariants:
 * - LUPASS_TOKEN is read strictly from `env.LUPASS_TOKEN` and NEVER passed in argv.
 * - LUPASS_TOKEN and every resolved value are masked via `::add-mask::` BEFORE any GITHUB_ENV write.
 * - Prefers `lupass run` mode when `command` is provided so secrets never touch GITHUB_ENV.
 */
export function runAction({
  env = process.env,
  spawn = spawnSync,
  writeStdout = (s) => process.stdout.write(s),
  writeStderr = (s) => process.stderr.write(s),
} = {}) {
  const token = (env.LUPASS_TOKEN || '').trim();
  if (!token) {
    writeStderr('lupass/load-secrets: LUPASS_TOKEN environment variable is required.\n');
    return 1;
  }
  // Mask token immediately before doing anything else.
  emitMasks(token, writeStdout);

  const lupassBin = (env.INPUT_LUPASS_BIN || env['INPUT_LUPASS-BIN'] || 'lupass').trim() || 'lupass';
  const referencesInput = env.INPUT_REFERENCES || '';
  const envFileInput = (env.INPUT_ENV_FILE || env['INPUT_ENV-FILE'] || '').trim();
  const commandInput = (env.INPUT_COMMAND || '').trim();
  const exportEnvRaw = (env.INPUT_EXPORT_ENV || env['INPUT_EXPORT-ENV'] || 'true').trim().toLowerCase();
  const shouldExportEnv = exportEnvRaw !== 'false';

  if (!referencesInput.trim() && !envFileInput) {
    writeStderr('lupass/load-secrets: specify at least one of `references` or `env-file`.\n');
    return 1;
  }

  const workDir = mkdtempSync(join(tmpdir(), 'lupass-action-'));
  try {
    // Preferred mode: `lupass run` keeps resolved secrets strictly in child process RAM.
    if (commandInput) {
      const cliArgs = ['run'];
      if (envFileInput) {
        cliArgs.push('--env-file', envFileInput);
      }
      if (referencesInput.trim()) {
        const inlineTpl = join(workDir, 'inline.env.tpl');
        writeFileSync(inlineTpl, referencesInput, { encoding: 'utf8', mode: 0o600 });
        cliArgs.push('--env-file', inlineTpl);
      }
      cliArgs.push('--', 'sh', '-c', commandInput);

      const child = spawn(lupassBin, cliArgs, {
        env: { ...env, LUPASS_TOKEN: token },
        stdio: 'inherit',
      });
      if (child.error) {
        writeStderr(`lupass/load-secrets: failed to execute '${lupassBin}': ${child.error.message}\n`);
        return 1;
      }
      return child.status ?? 1;
    }

    // Export mode: resolve via `lupass inject`, mask EVERY value BEFORE writing GITHUB_ENV.
    const entries = [];
    if (envFileInput) {
      entries.push(...parseReferenceMappings(readFileSync(envFileInput, 'utf8')));
    }
    if (referencesInput.trim()) {
      entries.push(...parseReferenceMappings(referencesInput));
    }
    if (entries.length === 0) {
      writeStderr('lupass/load-secrets: no lupass:// reference mappings found.\n');
      return 1;
    }

    const { marker, content } = buildDelimitedTemplate(entries);
    const tplPath = join(workDir, 'inject.tpl');
    writeFileSync(tplPath, content, { encoding: 'utf8', mode: 0o600 });

    const child = spawn(lupassBin, ['inject', '-i', tplPath], {
      env: { ...env, LUPASS_TOKEN: token },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (child.error) {
      writeStderr(`lupass/load-secrets: failed to execute '${lupassBin}': ${child.error.message}\n`);
      return 1;
    }
    if (child.status !== 0) {
      if (child.stderr) {
        writeStderr(child.stderr);
      }
      return child.status ?? 1;
    }

    const resolved = parseDelimitedOutput(child.stdout || '', entries, marker);
    // CRITICAL: mask every resolved secret BEFORE exporting to GITHUB_ENV.
    for (const { value } of resolved) {
      emitMasks(value, writeStdout);
    }
    if (shouldExportEnv) {
      appendToGithubEnv(env.GITHUB_ENV, resolved);
    }
    return 0;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

const isMainModule =
  process.argv[1] && fileURLToPath(import.meta.url).toLowerCase() === process.argv[1].toLowerCase();
if (isMainModule) {
  process.exitCode = runAction();
}
