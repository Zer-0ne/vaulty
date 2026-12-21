# Vaulty CLI reference

Binary: `vaulty` (build with `cargo build --release`, or
`cargo build --release --no-default-features` for CLI only).

Global option:

- `--vault <PATH>` — vault file; defaults to `VAULTY_VAULT` or the platform
  config directory (`ProjectDirs` for `io.vaulty.Vaulty`).

Master password input: hidden prompt, or `VAULTY_MASTER_PASSWORD` for
scripts/tests. It is never accepted as a positional argument. New master
password for `passwd`: `VAULTY_NEW_MASTER_PASSWORD`. Server password for
sync/send: `VAULTY_SERVER_PASSWORD` (falls back to `VAULTY_MASTER_PASSWORD` if
unset). Two-factor code: `VAULTY_TWO_FACTOR_CODE`; optional provider:
`VAULTY_TWO_FACTOR_PROVIDER` (0, 1, 2/6, 3, 7, 8).

All commands exit 0 on success, 1 on application errors (`vaulty: error: ...` on
stderr). Run `vaulty <command> --help` for the generated help.

## Vault lifecycle

| Command | Purpose |
|---------|---------|
| `init` | Create a new empty encrypted vault at the path; fails if it exists. |
| `import <FILE>` | Import an unencrypted Bitwarden JSON export (items, folders, custom fields, password history, passkeys). |
| `export [--output <FILE>]` | Export unencrypted Bitwarden-compatible JSON (stdout if no output). Warning on stderr; output file is `0600` on Unix. Delete exports after use. |
| `passwd` | Rekey the local vault with a new Argon2id salt/key (prompts current + new password). |

## Item commands

| Command | Purpose |
|---------|---------|
| `list [--query <Q>] [--kind <K>] [--folder <F>] [--favorite] [--json]` | List items (no secrets). |
| `search <QUERY>` | Search name, username, URL, notes, card/identity fields. |
| `get <QUERY> [--field <FIELD>]` | Print one field; default `password`. |
| `add --name <NAME> [options]` | Add an item. |
| `edit <QUERY> [options]` | Update fields; `--set field=value` (repeatable). |
| `delete <QUERY>` | Delete by id, exact name or unique match; records a local tombstone for push-sync. |
| `folders` | List folder ids and names. |
| `collections` | List organization collection ids, org ids and names. |
| `history <QUERY>` | Print password history as `last_used_date<TAB>password`. |
| `passkeys <QUERY>` | List stored FIDO2 passkey credentials on an item. |

`add` kinds: `login` (default), `note`, `card`, `identity`, `ssh` (alias
`ssh_key`). Useful options:

- Login: `--username`, `--password` or `--generate`, `--url`, `--totp <secret-or-otpauth-uri>`.
- Card: `--card-holder`, `--card-number`, `--card-brand`, `--card-exp`,
  `--card-code`.
- Identity: `--identity-email`, `--identity-phone`, `--identity-first-name`,
  `--identity-last-name`, `--identity-username`.
- SSH key: `--ssh-private`, `--ssh-public`, `--ssh-fingerprint`.
- Common: `--notes`, `--folder <name>`, `--favorite`,
  `--field name=value` (text custom field), `--hidden-field name=value`
  (hidden custom field).

`edit` options: `--name`, `--kind`, `--username`, `--password`, `--url`,
`--notes`, `--totp`, `--folder`, `--favorite`, `--no-favorite`, and repeatable
`--set <path>=<value>` (for example `card.number=4111`,
`field:PIN=1234`, `organization_id=...`, `collection_ids=...`). Changing a
login password records the previous password in history (newest 100).

`get --field` values include: `id`, `name`, `kind`/`type`, `username`,
`password`, `url`, `notes`, `totp` (computed code), `totp_secret`,
`password_history`/`history`, `folder`/`folder_id`, `favorite`,
`field:<name>`, `card.number`, `card.exp_month`, `identity.email`,
`ssh_key.public_key`, `organization_id`/`organization`,
`collection_ids`/`collections`.

## Attachments

Attachments are encrypted inside the vault; when synced, files use the
Bitwarden v2 attachment API and the `0x02 | iv | mac | ciphertext` blob format.

```sh
vaulty attach GitHub ~/notes.txt
vaulty attachments GitHub
vaulty download GitHub notes.txt ~/restored-notes.txt
vaulty detach GitHub notes.txt
```

- `attach <QUERY> <FILE>` — encrypt and store locally (pushed on next sync).
- `attachments <QUERY>` — list id, size, file name.
- `download <QUERY> <ATTACHMENT> <OUTPUT>` — decrypt to `OUTPUT` (`0600` on Unix).
- `detach <QUERY> <ATTACHMENT>` — remove by id or file name; remote delete is
  queued as a tombstone for the next sync.

## Server account and sync

```sh
vaulty register --server https://vault.example.com --email you@example.com --name "You"
vaulty login --server https://vault.example.com --email you@example.com
vaulty sync [--server URL --email EMAIL] [--pull]
vaulty watch [--events N]
```

- `register`: creates an account on a self-hosted Vaultwarden/Bitwarden server
  (PBKDF2 600k, random 64-byte user key, RSA-2048 account key pair; private key
  encrypted with the user key). Prints the login command.
- `login`: derives the master key (PBKDF2-SHA256 or Argon2id from prelogin),
  logs in (2FA flow if needed), decrypts the user key, pulls all cipher types,
  folders, collections, password history, attachments and Send metadata, and
  saves server URL + email in the encrypted vault. Tokens are not persisted.
- `sync`: push local creates/edits/deletes and pull remote changes with a
  three-way merge against the last sync fingerprint. Conflicts keep local and
  are counted in the report. `--pull` disables pushing.
- `watch`: connects to the server notifications websocket
  (`/notifications/hub`, SignalR MessagePack handshake), ignores pings, and
  push-syncs on change notifications. `--events N` exits after N notifications;
  default runs forever.

HTTPS is required for non-localhost servers. Plain `http://` is allowed for
localhost/127.0.0.1 only, or when `VAULTY_ALLOW_INSECURE_HTTP=1` is set for a
trusted test endpoint.

### Two-factor details

- **TOTP/email/YubiKey/recovery (0/1/3/8):** prompt for a code (or env
  `VAULTY_TWO_FACTOR_CODE`). Email 2FA requests a code on the first attempt.
- **WebAuthn security key (7):** uses a CTAP2 HID security key registered on
  the account. Insert the key and touch it; set `VAULTY_FIDO_PIN` if the key
  requires a PIN. The assertion JSON is sent as `twoFactorToken`.
- **Duo OIDC (2/6):** prints/opens the server's `AuthUrl`. Complete Duo in the
  browser, then paste the final redirect URL (or `code|state`) at the prompt;
  `VAULTY_DUO_REDIRECT` can supply it non-interactively. Legacy Duo Web is not
  supported.
- Retries reuse the initial login `deviceIdentifier` (required for Duo OIDC
  nonce binding).

## Bitwarden Send

```sh
vaulty send list
vaulty send create --name "Secret" --text "hello" \
  [--notes "..."] [--password "send-pw"] [--max-access 3] [--days 7] [--hide-email]
vaulty send create-file --name "File" --file ~/report.pdf [same options]
vaulty send delete <id>
vaulty send access "https://server/send/<accessId>#<key>" \
  [--password "send-pw"] [--output ~/downloaded.bin] [--key <key>]
```

- Created sends print a full share link. The link key is in the URL fragment
  (`#...`) and is not sent to the server.
- Send passwords use PBKDF2-HMAC-SHA256 (100,000 rounds) salted with the raw
  64-byte send key, base64-encoded — matching Bitwarden clients.
- `send access` needs no Vaulty account; text prints its text, file sends
  decrypt to `--output` (required for file sends). Password can come from
  `--password` or `VAULTY_SEND_PASSWORD` (interactive prompt if a TTY).
- `send list` shows sends synced into the local vault; run `vaulty sync` to
  pull sends.

## Utilities

| Command | Purpose |
|---------|---------|
| `generate [--length N] [--no-...]` | Print a random password (see `generate --help`). |
| `update [--repo owner/name]` | Query GitHub Releases and print latest tag/page/assets. Does not download or replace binaries. Defaults to `Zer-0ne/vaulty`; override with `--repo` or `VAULTY_UPDATE_REPO` (runtime or build time). |
| `biometric [--reason "..."]` | Verify the platform biometric prompt (Linux `fprintd-verify`, Windows Hello). `VAULTY_BIOMETRIC_COMMAND` overrides the check for testing/custom helpers (exit 0 = verified). |

## Environment variables

| Variable | Used by |
|----------|---------|
| `VAULTY_VAULT` | Default vault path. |
| `VAULTY_MASTER_PASSWORD` | Master password for scripts/tests (and fallback server password). |
| `VAULTY_NEW_MASTER_PASSWORD` | New password for `passwd`. |
| `VAULTY_SERVER_PASSWORD` | Server master password for sync/send commands. |
| `VAULTY_TWO_FACTOR_CODE` | Code for TOTP/email/YubiKey/recovery providers. |
| `VAULTY_TWO_FACTOR_PROVIDER` | Force provider id when multiple are offered. |
| `VAULTY_FIDO_PIN` | PIN for WebAuthn security key (provider 7). |
| `VAULTY_DUO_REDIRECT` | Duo redirect URL or `code\|state` (provider 2/6). |
| `VAULTY_SEND_PASSWORD` | Password for `send access`. |
| `VAULTY_BIOMETRIC_COMMAND` | Override biometric check command (exit 0/1). |
| `VAULTY_UPDATE_REPO` | Override update repository; default `Zer-0ne/vaulty`. |
| `VAULTY_ALLOW_INSECURE_HTTP` | Set `1` to allow `http://` for a trusted non-local test endpoint. |

Never pass secrets as command-line arguments (they can appear in shell history
and process listings); use env vars or prompts.
