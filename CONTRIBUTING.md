# Contributing to Vaulty

Thanks for considering a contribution! Vaulty is an unofficial,
source-available Bitwarden-compatible vault. Please keep changes small, tested, and focused.

## Ground rules

- **No custom cryptography.** Use the established crates already in
  `Cargo.toml` (`argon2`, `aes-gcm`, `aes`, `cbc`, `hkdf`, `pbkdf2`, `hmac`,
  `sha1`, `sha2`, `rsa`, `zeroize`). Do not add new cryptographic primitives or
  hand-roll protocol crypto.
- **Never commit secrets or user data.** No real vaults, passwords, tokens,
  API keys, server dumps, or `*.vaulty` files. Use synthetic test values.
- **Never log secrets.** Do not print master passwords, server passwords,
  tokens, decrypted item fields, or key material in normal output, errors, or
  tests. CLI errors should name the field/problem, not echo the secret.
- **Don't persist session state.** Access tokens and master passwords stay in
  memory for the command/session; only server URL + email live in the vault.
- **Be honest in docs.** If a flow is unit-tested only or not exercised against
  real hardware/cloud, say so in README/SECURITY/CHANGELOG.
- **Security issues:** do not open a public issue with exploit details; follow
  [SECURITY.md](SECURITY.md) (private advisory / maintainer contact).

## Development setup

Requirements: Rust stable 1.85+ (edition 2024), a C compiler. Linux GUI also
needs `libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
libgl1-mesa-dev` (Debian/Ubuntu names). Windows GUI needs MSVC build tools.

```sh
cargo build --release
cargo test --no-default-features
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --bin vaulty-gui -- -D warnings
cargo audit
```

Optional local test server: run Vaultwarden in Docker with
`SIGNUPS_ALLOWED=true`, `SIGNUPS_VERIFY=false`, and `DOMAIN=http://127.0.0.1:8222`;
use a throwaway container/data directory and delete it afterwards. Never point
tests at a real account.

Headless GUI checks (Linux without a display): start
`Xvfb :99 -screen 0 1100x720x24 +extension GLX +render -noreset`, run the GUI
with `DISPLAY=:99 LIBGL_ALWAYS_SOFTWARE=1`, and capture with `ffmpeg`/`import`.
See `AGENTS.md` for helper patterns and pitfalls.

## Repository map

- `src/lib.rs` — vault format/crypto, item model, import/export, TOTP,
  password history, attachments, field helpers, unit tests.
- `src/sync.rs` — login, 2FA plumbing, pull/push merge, folders/collections,
  org RSA keys, attachments, Send, websocket watcher, tests.
- `src/main.rs` — clap CLI commands and 2FA flows.
- `src/bin/vaulty-gui.rs` — egui desktop app.
- `mobile/` — Rust/egui mobile crate (Android NativeActivity + desktop preview).
- `src/two_factor.rs`, `src/biometric.rs`, `src/update.rs` — focused helpers.
- `vendor/ctap-hid-fido2/` — vendored CTAP2 crate (MIT); see THIRD_PARTY.md.
- `packaging/`, `.github/workflows/`, `docs/`.

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing protocol,
vault format, or sync code. For AI coding agents, also read
[AGENTS.md](AGENTS.md).

## Making changes

1. Pick a scoped issue, preferably one labelled `good first issue` or
   `help wanted`. Open an issue or draft PR for larger changes (new item type,
   protocol behavior, dependency upgrades, UX rework).
2. Use the repository issue forms and pull request template. Never include
   secrets, vault files, or personal data in issues or PRs.
3. Keep the change scoped; avoid drive-by refactors in unrelated files.
4. Add/update tests for behavior changes:
   - vault crypto/format: `src/lib.rs` tests
   - sync/merge/attachments/Send/2FA parsing: `src/sync.rs`,
     `src/two_factor.rs`
   - update/version logic: `src/update.rs`
   - CLI behavior: run the built binary against a temp vault (`VAULTY_VAULT`,
     `VAULTY_MASTER_PASSWORD` in env only)
5. Update docs when behavior/commands/env vars/limits change: `README.md`,
   `docs/CLI.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`, `docs/RELEASE.md` as
   relevant.
6. Run the full check list above; CI must be green.
7. Commit with a clear imperative message (e.g. `Add …`, `Fix …`). Avoid
   committing generated artifacts, `target/`, vault files, logs, or local
   screenshots unless intentionally updating `docs/`.

## Code style

- `cargo fmt --all` is required.
- `cargo clippy … -D warnings` must pass for CLI and GUI.
- Prefer explicit error variants/messages (`VaultError`) over `unwrap()` in
  runtime code; tests may `unwrap()`.
- Zeroize sensitive buffers (`zeroize::Zeroize` / `Zeroizing`) and avoid
  cloning secrets unnecessarily.
- Keep the GUI responsive: network/security-key operations are currently
  synchronous in button handlers; if you move them to threads, marshal results
  back through channels and never share decrypted vault data across threads.
- For sync changes, preserve the three-way merge semantics and report counts;
  add a test with a synthetic remote/local change where possible.

## Dependencies and vendoring

- Prefer existing crates already in `Cargo.lock`; justify new dependencies in
  the PR and run `cargo audit`.
- `vendor/ctap-hid-fido2` is patched only to use hidapi's
  `linux-native-basic-udev` backend (so Linux builds don't need libudev
  headers). Keep the patch minimal and update `THIRD_PARTY.md` if you change
  it. Do not vendor unrelated crates without discussion.

## Review checklist

- [ ] No secrets/vaults/keys in diff or tests
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --no-default-features -- -D warnings`
- [ ] `cargo clippy --bin vaulty-gui -- -D warnings`
- [ ] `cargo test --no-default-features` and `cargo test`
- [ ] `cargo audit`
- [ ] Docs updated; honest limits recorded
- [ ] GUI behavior checked if changed (screenshot or headless note in PR)

## Release process

Maintainers: see [docs/RELEASE.md](docs/RELEASE.md). Releases are cut from tags
`v*`; signing secrets are optional and never committed.

## License

Vaulty is source-available under the custom Vaulty Source-Available License
1.0 (see [LICENSE](LICENSE)); it is not OSI open source and reuse in other
projects is not permitted. Forking, cloning, and modifying the code solely to
prepare and test a contribution or pull request is allowed under LICENSE
Section 1. By submitting a contribution, you grant the project the contribution
license described in Section 2 of that file and confirm you have the right to
do so.
