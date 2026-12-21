# AGENTS.md — guide for AI coding agents

This file is for automated coding agents working in this repository. Follow
`CONTRIBUTING.md` and `SECURITY.md` as well; this page is the fast path to the
project's invariants, commands, and pitfalls.

## Mission and constraints

Vaulty is an unofficial, source-available, local-first Rust password vault with
a CLI (`vaulty`) and egui GUI (`vaulty-gui`), compatible with Bitwarden JSON and
Bitwarden/Vaultwarden sync. The project must build and run on Linux and
Windows, stay small, and remain honest about untested/platform limits.

License rule: Vaulty is source-available under the custom Vaulty
Source-Available License 1.0 (not OSI open source). Do not relicense it, copy
its code into another project, or describe it as MIT/open-source. Vendored
`ctap-hid-fido2` remains MIT; keep its license file and attribution.

Non-negotiable rules:

1. **No custom cryptography.** Use the crates already present
   (`argon2`, `aes-gcm`, `aes`, `cbc`, `hkdf`, `pbkdf2`, `hmac`, `sha1`,
   `sha2`, `rsa`, `zeroize`). Never invent a cipher, KDF, padding, or MAC.
2. **No secrets in output, logs, tests, or git.** Never print master/server
   passwords, tokens, decrypted fields, or key material. Use synthetic test
   values (`correct horse battery staple`, `example.com`, throwaway accounts).
   Never commit `*.vaulty`, exports, `.env`, certs, or private keys.
3. **Tokens/master password are not persisted.** Only server URL + email go in
   the encrypted vault. GUI keychain opt-in stores the master password in the
   OS keychain under service `vaulty` keyed by vault path; biometric only gates
   that keychain entry.
4. **Zeroize** sensitive buffers (`Zeroizing`, `zeroize()`) and clear GUI
   password fields on lock/drop.
5. **Vault writes** must stay atomic (temp file in same dir, `sync_all`,
   rename) and `0600` on Unix. Don't weaken `write_private_file` or open-time
   permission tightening.
6. **Preserve the `vaulty-v1` format** and Bitwarden EncString/file-blob
   compatibility unless the task explicitly changes the format (then add
   migration/version handling and tests).
7. **Update docs with behavior changes** (`README.md`, `docs/CLI.md`,
   `docs/ARCHITECTURE.md`, `SECURITY.md`, `docs/RELEASE.md`). Do not overclaim:
   mark hardware/cloud/Windows-runtime paths as not live-tested when true.

## Commands (must pass before finishing)

```sh
cargo fmt --all -- --check
cargo test --no-default-features
cargo test
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --bin vaulty-gui -- -D warnings
cargo audit
cargo build --release
```

Linux GUI clippy/check needs X11/GL headers:
`sudo apt-get install -y libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgl1-mesa-dev`.
If you cannot install them, report that GUI compilation was not verified.

Live server tests (only with throwaway data): run Vaultwarden
(`docker run -d --name vaulty-test -p 127.0.0.1:8222:80 -e SIGNUPS_ALLOWED=true -e SIGNUPS_VERIFY=false -e DOMAIN=http://127.0.0.1:8222 vaultwarden/server:latest`)
and remove container/data afterwards. Use `VAULTY_MASTER_PASSWORD`,
`VAULTY_SERVER_PASSWORD` env vars; never pass secrets as CLI args.

## Code map and where to change what

| Task | Files |
|------|-------|
| Vault crypto/format, item fields, import/export, TOTP, history, attachments model | `src/lib.rs` |
| Login, 2FA error plumbing, pull/push merge, folders/collections, org RSA, attachment/Send network, websocket | `src/sync.rs` |
| CLI commands/options, prompts, env handling | `src/main.rs` |
| GUI screens, panels, editors, keychain/biometric unlock, auto-sync | `src/bin/vaulty-gui.rs` |
| WebAuthn CTAP2 assertion, Duo OIDC redirect parsing, clientDataJSON | `src/two_factor.rs` |
| Biometric backends (fprintd/Windows Hello) | `src/biometric.rs` |
| GitHub update check/version compare | `src/update.rs` |
| Mobile app (Android + desktop preview) | `mobile/` |
| Packaging/installer | `packaging/` |
| CI/signing | `.github/workflows/` |

Read `docs/ARCHITECTURE.md` before touching sync/protocol code.

## Important implementation details / pitfalls

- **ureq 3, not ureq 2.** `http_agent()` sets `http_status_as_error(false)`;
  helpers (`response_json`, `ensure_success`, `status_error`,
  `post_token_form`) inspect status and body. Preserve error-body inspection
  for 2FA challenges and Send password errors. Do not revert to ureq 2 (old
  rustls-webpki advisories).
- **`VaultError::TwoFactorRequired`** carries `providers`, `data`
  (`TwoFactorProviders2` JSON) and `device_identifier`. Retries must reuse the
  device id (Duo OIDC nonce is device-bound). Update all pattern matches with
  `..` if adding fields.
- **2FA providers:** 0 TOTP, 1 email, 2/6 Duo OIDC, 3 YubiKey, 7 WebAuthn
  security key, 8 recovery. Legacy Duo Web is unsupported. GUI supports
  provider selection, WebAuthn button and Duo AuthUrl/redirect field; CLI uses
  `resolve_two_factor_token`. Keep both paths in sync.
- **WebAuthn 2FA:** `two_factor.rs` builds clientDataJSON manually and passes
  its bytes as the CTAP "challenge" (the crate hashes it to clientDataHash);
  assertion JSON uses `clientDataJSON`/`authenticatorData`/`signature` and
  base64url without padding. `ctap-hid-fido2` is vendored with hidapi
  `linux-native-basic-udev` (see `THIRD_PARTY.md`); don't replace it with the
  registry default without checking Linux libudev header requirements.
- **rsa 0.10:** use `PrivateKey` (alias `RsaPrivateKey` is deprecated), OAEP
  methods `oaep_decrypt::<Digest>` / `oaep_encrypt::<Digest>`, and the digest
  aliases `rsa_sha1::Sha1` / `rsa_sha2::Sha256` (digest 0.11) for RSA. Key
  generation uses `getrandom::SysRng`; the rest of the crate uses rand 0.8.
  Do not mix digest 0.10 types into rsa calls.
- **Send password proof:** PBKDF2-HMAC-SHA256(password, raw 64-byte send key,
  100_000) base64; create and access must both use it. File upload filename
  must equal the encrypted `fileName` (server check). Share key in URL fragment
  is base64url.
- **Sync merge:** local edits push, remote-only pull, conflicts keep local and
  increment count; deletions are tombstones. Preserve `SyncState` fingerprints
  and `DeletedAttachment` queue; don't clear baselines on failure.
- **GUI borrow/state:** `UnlockedState` owns `UnlockedVault`; methods
  `perform_sync_with` / `apply_sync_result` handle sync results. `Drop` stops
  the watcher and zeroizes password fields; keep that intact. Use
  `build_gui_two_factor` for sync/2FA state. Clipboard copies clear after 30 s
  if unchanged; auto-lock after 5 minutes.
- **Biometric:** Linux `fprintd-verify`; Windows PowerShell WinRT
  `UserConsentVerifier`; macOS `osascript` JXA `LocalAuthentication`;
  `VAULTY_BIOMETRIC_COMMAND` is an override for tests/custom platforms (exit
  0 = verified). macOS path is untested on real hardware here. Never store
  biometric data; only gate keychain access.
- **Update check** never downloads/replaces binaries. Keep `vaulty update`
  read-only; `VAULTY_UPDATE_REPO` is runtime/build-time default.
- **Update check/version tests:** numeric component compare ignores `v` and
  pre-release suffixes; add tests in `src/update.rs`.

## Adding a feature: checklist

1. Model/storage change? Add fields with `#[serde(default)]` for backward
   compatibility; update Bitwarden import/export if relevant; add roundtrip
   test.
2. Sync change? Add pull parse + push payload + merge/fingerprint handling +
   tests (prefer synthetic JSON like existing org/attachment tests). If
   network behavior changes, live-test against throwaway Vaultwarden and report
   exact result.
3. CLI change? Update clap docs/help, `docs/CLI.md`, and run the command
   against a temp vault.
4. GUI change? Compile/clippy GUI; if possible run under Xvfb and inspect a
   screenshot with vision tooling. Keep secrets masked and errors inline.
5. Security-sensitive change? Update `SECURITY.md` limits/threat model; run
   `cargo audit`; zeroize new secret buffers; never log them.
6. Docs/release change? Update `README.md` and `docs/RELEASE.md`; do not add
   fake repo URLs or claims of external audit/signing certificates.

## Do not

- Do not rewrite/delete user vault files or run destructive git commands unless
  the user explicitly asks.
- Do not commit `target/`, screenshots/logs not intended for docs, vendor
  crate extras (`.github`, `.vscode`, `.cargo-ok`, extra READMEs), or secrets.
- Do not claim Windows runtime, real security-key, Duo tenant, Bitwarden cloud,
  Argon2id live-account, or biometric-hardware verification you did not do.
- Do not add a new dependency without checking `cargo audit` and explaining why
  an existing crate is insufficient.

## Current known gaps (keep docs honest)

Browser extension/autofill + browser passkey assertions, production mobile
apps beyond the Android/desktop-preview MVP (iOS pending), legacy Duo Web,
live end-to-end update from a published release, external security audit,
reproducible builds, code-signing certificate, live
Bitwarden-cloud/Argon2id tests, Windows runtime verification, real macOS
hardware/biometric verification.
