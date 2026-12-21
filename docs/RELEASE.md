# Release process

Vaulty releases are produced from git tags `v*` by
`.github/workflows/release.yml`. No release certificate or signing key is
stored in the repository.

## Pre-release checklist

1. Ensure the working tree is clean and on `main`.
2. Run all gates locally:

   ```sh
   cargo fmt --all -- --check
   cargo test --no-default-features
   cargo test
   cargo clippy --all-targets --no-default-features -- -D warnings
   cargo clippy --bin vaulty-gui -- -D warnings
   cargo audit
   cargo build --release
   ```

3. Check docs reflect current behavior and honest limits:
   `README.md`, `docs/CLI.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`,
   `docs/RELEASE.md`, `THIRD_PARTY.md`, `AGENTS.md`, `CONTRIBUTING.md`.
4. Confirm no secrets/vaults/artifacts are tracked:
   `git ls-files | grep -E 'vaulty$|\.env|\.pem|\.pfx|\.key'` should only show
   intended source/docs (never real secrets). `git status` must be clean.
5. Bump the version in `Cargo.toml` and update `packaging/windows/vaulty.iss`
   (`#define MyAppVersion`) and any release filenames in docs. `Cargo.lock`
   changes with the version; commit it.
6. Add/update user-facing release notes (features, fixes, known limits).

## Tag and publish

```sh
git tag -a v0.2.0 -m "Vaulty 0.2.0"
git push origin main
git push origin v0.2.0
```

The workflow:

- `build` (matrix `ubuntu-latest`, `windows-latest`, `macos-latest`):
  - runs `cargo test --no-default-features`
  - builds release binaries
  - on Windows: optional Authenticode signing of `vaulty.exe` and
    `vaulty-gui.exe`, builds the Inno Setup installer, optional signing of the
    installer
  - on macOS: builds the `.app` bundle and packages it as a tar.gz
  - uploads `vaulty-<os>` binaries, `vaulty-windows-installer`, and
    `vaulty-macos-app` artifacts
- `release` (only for `refs/tags/v*`, `contents: write`):
  - downloads artifacts
  - creates `vaulty-linux-x86_64.tar.gz` with both binaries, `install.sh`,
    desktop entry, icons, and top-level docs; creates
    `vaulty-windows-x86_64.zip`, copies the Windows installer, and copies the
    macOS bundle archive
  - writes `SHA256SUMS.txt`
  - optionally creates `SHA256SUMS.txt.asc` with GPG
  - publishes/updates the GitHub Release with generated notes and all files

`workflow_dispatch` can run the build job without publishing a release.

## Optional signing secrets

Configure in the repository settings (never commit values):

| Secret | Purpose |
|--------|---------|
| `WINDOWS_CERT_PFX_BASE64` | Base64-encoded Authenticode PFX certificate. If empty, Windows signing steps are skipped (unsigned artifacts). |
| `WINDOWS_CERT_PASSWORD` | Password for the PFX (omit/empty if the PFX has no password). |
| `GPG_PRIVATE_KEY` | Armored GPG private key. If empty, `SHA256SUMS.txt` stays unsigned. |
| `GPG_PASSPHRASE` | Optional passphrase for the GPG key. |

Signing uses `signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td
SHA256` and `gpg --detach-sign --armor`. If a signing step fails, the release
job fails rather than publishing partially signed artifacts.

## Verifying a release

```sh
# Linux
sha256sum -c SHA256SUMS.txt
# macOS
shasum -a 256 -c SHA256SUMS.txt
# Signature (when SHA256SUMS.txt.asc is published)
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

On Windows, compare `Get-FileHash -Algorithm SHA256` for the downloaded files
against `SHA256SUMS.txt`, and check Authenticode with
`Get-AuthenticodeSignature .\Vaulty-0.2.0-setup.exe` when signed.

## Post-release

- Smoke-test the published Linux archive on a clean directory and the Windows
  zip/installer on a Windows machine if available.
- Run `vaulty update` (default repo `Zer-0ne/vaulty`) to confirm it reports
  the new tag.
- For an unsigned v0.2.0, state clearly in the release notes that Windows
  Authenticode and macOS notarization were not applied. Users may see
  SmartScreen or Gatekeeper warnings.
- Record any untested paths (e.g. Windows runtime, hardware 2FA) in the release
  notes and docs; do not claim verification that did not happen.

## Rollback

- Delete the GitHub Release/tag if artifacts are wrong:
  `git tag -d v0.2.0 && git push origin :refs/tags/v0.2.0` (release notes and
  assets can be removed from the GitHub UI).
- Never reuse a released tag for different binaries; publish a new patch
  version instead.
- If a signing key/certificate is exposed, revoke/rotate it in your secret
  store and update repository secrets; old artifacts remain signed with the
  old key.
