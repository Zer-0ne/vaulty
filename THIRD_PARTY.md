# Third-party code and licenses

Vaulty is source-available under the custom Vaulty Source-Available License
1.0 (see `LICENSE`), not an OSI open-source license. It depends on third-party
Rust crates
resolved in `Cargo.lock`; each crate retains its own license. Run
`cargo metadata` / `cargo deny` / `cargo audit` or inspect crates.io for the
full dependency license set. `cargo audit` runs in CI.

## Vendored crate: `ctap-hid-fido2`

- Upstream: <https://github.com/gebogebogebo/ctap-hid-fido2>
- Version: `3.6.1`
- License: MIT (Copyright (c) 2020 gebo) — full text preserved at
  `vendor/ctap-hid-fido2/LICENSE`.
- Why vendored: the upstream crate depends on `hidapi` with its
  `linux-static-hidraw` backend, which needs `libudev` development headers at
  build time. Vaulty uses `ctap-hid-fido2` only for WebAuthn security-key 2FA
  assertions (CTAP2 over HID). The vendored copy changes the `hidapi`
  dependency to `default-features = false, features =
  ["linux-native-basic-udev"]` so Linux builds work with the pure-Rust
  `basic-udev` backend and no system `libudev` headers.
- Local modifications: the hidapi feature change above; examples, tests,
  extra README files, editor/CI metadata, `Cargo.toml.orig`, and
  `test_for_pi.sh` were removed to keep the repository clean. Source under
  `vendor/ctap-hid-fido2/src/` is otherwise upstream 3.6.1.
- The crate is patched in `Cargo.toml` with `[patch.crates-io]`. If you update
  it, re-apply the hidapi feature change, keep the MIT license file, and note
  the version/modification here.

## Other notable dependencies

Cryptography and protocol crates (not vendored; versions pinned in
`Cargo.lock`): `argon2`, `aes-gcm`, `aes`, `cbc`, `hkdf`, `pbkdf2`, `hmac`,
`sha1`, `sha2`, `rsa`, `zeroize`, `base64`, `data-encoding`, `uuid`, `rand`,
`getrandom`.

Networking/UI/CLI: `ureq` (rustls), `tungstenite` (rustls), `serde`,
`serde_json`, `clap`, `rpassword`, `directories`, `eframe`/`egui`, `arboard`,
`keyring`.

Bitwarden and Vaultwarden are trademarks/projects of their respective owners.
Vaulty is an independent, unofficial client and is not affiliated with or
endorsed by Bitwarden, Inc.
