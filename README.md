# Lupass CLI & GitHub Actions (`kukuh/lupass-cli`)

Public distribution repository for the self-contained **Lupass CLI** (`jlink` runtime images — no JDK required on CI runners) and verified GitHub Actions:

- **`kukuh/lupass-cli/integrations/setup-cli`**: Downloads a pinned Lupass CLI release, verifies `SHA256SUMS` (constant-time) and GitHub SLSA build provenance (`gh attestation verify --repo kukuh/lupass-cli --signer-workflow kukuh/lupass-cli/.github/workflows/cli-release.yml --source-ref refs/tags/cli-v<version> --deny-self-hosted-runners`) fail-closed before extraction, caches only the archive, and extracts into a fresh per-job directory.
- **`kukuh/lupass-cli/integrations/github-action`**: Loads zero-knowledge organization secrets via `LUPASS_TOKEN` (`lupass run` memory-only mode or masked `GITHUB_ENV` export mode).

## Usage in Any Repository

```yaml
- name: Install verified Lupass CLI
  uses: kukuh/lupass-cli/integrations/setup-cli@<40-char-commit-sha> # cli-v0.1.0
  with:
    version: '0.1.0'
    verify-attestation: 'true'

- name: Run deploy with zero-knowledge secrets
  uses: kukuh/lupass-cli/integrations/github-action@<40-char-commit-sha> # cli-v0.1.0
  env:
    LUPASS_TOKEN: ${{ secrets.LUPASS_TOKEN }}
  with:
    references: |
      DB_PASSWORD=lupass://Prod/ProdDB/password
    command: ./scripts/deploy.sh
```