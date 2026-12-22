# Obscuro

[![CI](https://github.com/guneet-xyz/obscuro/actions/workflows/ci.yml/badge.svg)](https://github.com/guneet-xyz/obscuro/actions/workflows/ci.yml)

Encrypted secrets in your repository that AI coding agents can use without reading them. Obscuro encrypts values with a password-derived key (Argon2id + AES-256-GCM with `"v2:"` AAD binding) and stores them in `.obscuro/` at the git root. Agents (and people, and CI) can list secret names, validate templates, run commands with secrets in the environment, and inject them into templates, without the decrypted values passing through their context, logs, or commits.

**Docs:** <https://guneet-xyz.github.io/obscuro/> · **Agent guide:** <https://guneet-xyz.github.io/obscuro/docs/agents> ([plain Markdown](https://guneet-xyz.github.io/obscuro/agents.md))

## Why agents

- **Values stay out of context.** `obscuro list --json`, `obscuro namespace list --json`, `obscuro auth status --json`, and `obscuro inject --check` inspect metadata without a password. `obscuro run -- CMD` and `obscuro inject` hand secrets directly to a process or deploy tool.
- **Non-interactive.** With the master password in your OS keychain (or a managed password file), every command works in an agent shell that has no terminal.
- **Safe to diff and commit.** The vault is ciphertext, so agent commits and code review never contain plaintext.
- **Generated secrets stay hidden.** `obscuro set SESSION_SECRET --generate` creates a cryptographically random value in-process and stores it without displaying plaintext.

You keep the master password and set external secrets yourself; agents work with names. Point your agent at the guide, for example from your repository's `AGENTS.md`:

```md
Secrets are encrypted with Obscuro in `.obscuro/`. Follow https://guneet-xyz.github.io/obscuro/agents.md.
Never run `obscuro get`/`edit`, print secret values, or commit rendered output.
```

Agent rules are a convention, not a sandbox: an agent that can run `obscuro run` could also run `obscuro get`.

### Install the Agent Skill

Obscuro publishes an official [Agent Skill](skills/obscuro/SKILL.md) (`skills/obscuro/SKILL.md`) for OpenCode, Claude Code, Codex, and other Agent Skills-compatible clients:

```bash
mkdir -p ~/.config/opencode/skills/obscuro
curl -fsSL https://raw.githubusercontent.com/guneet-xyz/obscuro/main/skills/obscuro/SKILL.md \
  -o ~/.config/opencode/skills/obscuro/SKILL.md
```

You can also place `skills/obscuro/SKILL.md` in a project-local skills directory (such as `.opencode/skills/obscuro/SKILL.md` or `.claude/skills/obscuro/SKILL.md`), or point agents directly at the full plain-Markdown guide at <https://guneet-xyz.github.io/obscuro/agents.md>.

## Installation

### One-liner

```bash
curl -fsSL https://raw.githubusercontent.com/guneet-xyz/obscuro/main/install.sh | sh
```

This downloads the latest prebuilt binary for your OS/architecture from [GitHub Releases](https://github.com/guneet-xyz/obscuro/releases), verifies its SHA-256 checksum, verifies its keyless [cosign](https://github.com/sigstore/cosign) signature when `cosign` is on `PATH` (failing closed on signature errors, incomplete artifacts, or download failures), installs it to `~/.local/bin`, and optionally adds it to your `PATH`. No Go toolchain required.

Supported platforms: Linux (amd64, arm64), macOS (amd64, arm64), Windows (amd64, arm64).

To require keyless Cosign verification (failing closed if `cosign` or release signature artifacts are unavailable):

```bash
curl -fsSL https://raw.githubusercontent.com/guneet-xyz/obscuro/main/install.sh | \
  OBSCURO_REQUIRE_COSIGN=1 sh
```

To install a specific version or to a custom directory:

```bash
curl -fsSL https://raw.githubusercontent.com/guneet-xyz/obscuro/main/install.sh | \
  OBSCURO_VERSION=v1.16.0 OBSCURO_INSTALL_DIR=/usr/local/bin sh
```

> **UNSAFE opt-out:** Setting `OBSCURO_INSECURE_SKIP_CHECKSUM=1` causes the installer to skip SHA-256 verification of the downloaded binary. This defeats the integrity check that protects you from tampered downloads or a compromised mirror. Don't use it unless you have a specific reason (for example, debugging the installer itself), and never use it in CI or production setups.

### Manual download

Grab the appropriate archive from [Releases](https://github.com/guneet-xyz/obscuro/releases/latest), verify it against `checksums.txt`, then move it onto your `PATH`:

```bash
mv obscuro-v1.16.0-linux-amd64 ~/.local/bin/obscuro
chmod +x ~/.local/bin/obscuro
```

### From source

Requires [Go 1.27.5+](https://go.dev/dl).

```bash
go install github.com/guneet-xyz/obscuro@latest
```

Or build from a local checkout:

```bash
git clone https://github.com/guneet-xyz/obscuro.git
cd obscuro
go build -ldflags "-X github.com/guneet-xyz/obscuro/internal/version.Version=$(git describe --tags --always)" -o obscuro .
mv obscuro ~/.local/bin/  # or anywhere on your PATH
```

## Quick start

```bash
# Initialize with a master password
obscuro init

# Store or generate secrets
obscuro set API_KEY
obscuro set DB_PASS --generate

# List all secret names (no password needed)
obscuro list

# Run a command with secrets in its environment
obscuro run -- docker compose up -d

# Retrieve a secret (prints the value; not for agents)
obscuro get API_KEY
```

## Usage

### Namespaces

Group secrets by environment or application with `--namespace` / `-n`. All
namespaces share the repository's master password and password-storage backend.
Without the flag, commands use `default`, which contains your existing secrets.
No migration or re-initialization is needed.

```bash
obscuro set API_KEY --namespace production
obscuro set API_KEY -n staging
obscuro get API_KEY -n production
obscuro list -n production --json
obscuro mv API_KEY PROD_API_KEY -n staging --to-namespace production
obscuro import secrets.env -n production --on-conflict=skip
obscuro namespace list --json
obscuro namespace delete old-staging
```

`set`, `get`, `edit`, `mv` (and `rename`), `remove` (and `rm`), `list`, `import`,
`inject`, and `run` operate only on the selected namespace (and `migrate` accepts
`-n` for single-namespace upgrades). The same key can have different values in
each namespace. Named namespaces are created on the first successful `set`,
`import`, or `mv --to-namespace`; reading an absent namespace treats it as empty
and does not create files. `obscuro namespace list` (with optional `--json`)
lists persisted namespaces plus `default`, sorted, without requiring a password.
Use `obscuro namespace delete NAME` (aliases `rm` / `remove`, with `--force` /
`-f` for non-empty namespaces) to remove a named namespace after authenticating;
`default` cannot be deleted.

`inject` never falls back to `default` or another namespace. Use `--check` to
validate placeholders without a password, and `--strict` to fail if a placeholder
is missing from the selected namespace:

```bash
obscuro inject -n production --check < manifest.yaml
obscuro inject -n production --strict < manifest.yaml
helm install myrelease ./chart --post-renderer obscuro \
  --post-renderer-args inject \
  --post-renderer-args=--namespace=production \
  --post-renderer-args=--strict
```

Names must be 1–63 lowercase letters, digits, hyphens, or underscores, starting
with a letter or digit. Windows-reserved filenames (such as `con`, `nul`, `com1`,
or `lpt1`) are rejected on all platforms for portability. Selection is per
invocation; there is no saved active namespace. `init`, `auth`, and `rekey`
remain vault-wide.

> **Security note:** Namespaces are organizational groups, not access-control
> boundaries. Anyone with the master password can decrypt every namespace.
> Namespace names, like secret names, are public repository metadata.

### `obscuro init`

Creates the `.obscuro/` directory and sets up encryption. Prompts for a master password (with confirmation) and offers the interactive backend selector (`keychain` or managed `file`).

For headless CI initialization, provide the password via `--password`, `--password-file` (path or `-` for stdin), or `OBSCURO_PASSWORD` — Obscuro uses that password directly and skips the interactive backend selector:

```bash
obscuro init --password-file /run/secrets/vault-pw
OBSCURO_PASSWORD="$VAULT_PW" obscuro init
```

### `obscuro set KEY`

Encrypts and stores a secret in `"v2:"` AAD format. Prompts interactively by default, reads from `--value` / `--value-file`, composes the value in your editor with `--editor`, or generates a cryptographically random secret in-process with `--generate` (without printing plaintext):

```bash
obscuro set API_KEY
# Generate a 32-byte URL-safe base64 secret in-process (zero plaintext output)
obscuro set SESSION_SECRET --generate
# Customize entropy (1..4096 bytes) and encoding (base64url, base64, hex, alphanumeric)
obscuro set DB_PASS -n production --generate --bytes 32 --format alphanumeric
# Or supply non-interactively from files
obscuro set API_KEY --password-file ./pw.txt --value-file ./secret.txt
# Type or paste a multiline value (PEM key, JSON) inline, or write it in $VISUAL/$EDITOR
obscuro set TLS_KEY -m
obscuro set TLS_KEY -e
```

The value prompt is masked. Press `Ctrl+R` to show or hide what you typed, `Ctrl+G` to generate a random value instead (same defaults as `--generate`), or `Ctrl+E` to switch to multiline entry. Pasting text with line breaks switches to multiline automatically, so multi-line credentials are kept intact. In multiline mode, `Enter` adds a line and `Ctrl+S` or `Ctrl+D` saves. Tabs and other control characters are stored exactly as typed or pasted.

- **Overwrites:** if `KEY` already exists and `set` runs in a terminal, you're asked before it's replaced. Pass `-f` / `--force` to overwrite without asking, or `--no-overwrite` to fail instead. Without a terminal (scripts, CI), an existing `KEY` is overwritten as before.
- **`--value-file`** trims exactly one trailing newline (`\n` or `\r\n`), so files written by `echo` or an editor round-trip cleanly. Add `--raw` to store the file's bytes verbatim. `--value ""` stores an empty value.
- **`-e` / `--editor`** opens the current value (or an empty file for a new `KEY`) in your editor, the same way as [`obscuro edit`](#obscuro-edit-key). Saving it unchanged is a no-op, so `-e` skips the overwrite question.
- `set` prints `Created secret 'KEY'` or `Updated secret 'KEY'` to stderr (with ` in namespace 'NAME'` outside `default`). It never prints the value.

Run `obscuro set` with no `KEY` in a terminal to add several secrets in one session: you unlock the vault once, then enter a name and a value for each secret (with the same overwrite check and prompt shortcuts). Each secret is saved as soon as you enter it. After each one you're asked whether to add another; answer `n` (or press `Esc` at the name prompt) to finish. A summary then lists the names that were created or updated.

### `obscuro get KEY`

Decrypts and prints a secret value to stdout.

```bash
obscuro get API_KEY --password mypass
```

### `obscuro edit KEY`

Opens an existing secret in your editor: `$VISUAL`, then `$EDITOR`, falling back to `vi`. Editor commands can include arguments, quoted like a shell command (for example `EDITOR="code --wait"`). The decrypted value is written to a temporary file with `0600` permissions inside a private directory, the editor is launched against that file, and the result is re-encrypted on save. If the value is unchanged the vault is not rewritten. If you interrupt `edit` with `Ctrl+C`, the change is discarded and the temporary file is still wiped.

```bash
obscuro edit API_KEY
EDITOR="code --wait" obscuro edit API_KEY
# Updated secret 'API_KEY'
```

> **Security note:** The decrypted value is written to a temporary file while the editor is open. Editor swap, undo, or backup files (`.swp`, `~`, etc.) may create additional copies on disk. The temp file is deleted when the command exits and is created with restrictive permissions, but this is a defense-in-depth measure, not a forensic guarantee. Avoid editing secrets on shared or untrusted hosts.

### `obscuro mv <source-key> <dest-key>`

Renames a secret within the selected namespace or moves it to another namespace with `--to-namespace` (aliased as `obscuro rename`). Because `"v2:"` ciphertexts authenticate their `(namespace, key)` pair via GCM AAD, `mv` decrypts and re-encrypts in memory under the destination `(namespace, key)` without printing plaintext, and upgrades legacy `v1` sources to `"v2:"`. Pass `--force` / `-f` to overwrite an existing destination key.

```bash
obscuro mv OLD_KEY NEW_KEY
obscuro rename OLD_KEY NEW_KEY -n staging
obscuro mv API_KEY PROD_API_KEY -n staging --to-namespace production --force
```

### `obscuro remove KEY`

Removes a secret from the vault. Aliased as `obscuro rm`. Requires authentication so a casual reader cannot delete entries.

```bash
obscuro remove API_KEY
obscuro rm DB_PASS
```

### `obscuro list`

Lists stored secret names in the selected namespace. **No password is required**, by design. Pass `--json` to emit a sorted JSON array (`[]` when empty). In plain-text mode, an empty namespace produces empty stdout (script-safe) and writes `No secrets stored.` to stderr.

> **Metadata leakage:** Secret *names* are stored as plaintext keys in `.obscuro/secrets.json` (and `.obscuro/namespaces/<name>.json`) and are visible to anyone with read access to the repository, with no password needed. Only the *values* are encrypted. Don't put sensitive information (customer names, internal hostnames, ticket numbers) in secret names. Treat them as public.

### `obscuro inject`

Reads stdin, replaces all `__KEY__` placeholders with decrypted values in a single pass, and writes to stdout. If stdin contains no `__KEY__` placeholders, authentication and decryption are skipped and stdin is passed through unchanged.

```bash
echo "token: __API_KEY__" | obscuro inject --password mypass
# Output: token: my-secret
```

Pass `--check` to validate that every `__KEY__` placeholder exists in the selected namespace **without a password, decryption, or stdout output** (exits non-zero with sorted missing key names on stderr if any are absent).

By default, live `inject` leaves unmatched placeholders in place and prints a warning to stderr. Pass `--strict` (or set `OBSCURO_INJECT_STRICT=1`) to fail with a non-zero exit code and empty stdout if any placeholder cannot be resolved:

```bash
obscuro inject --check -n production < manifest.yaml
obscuro inject --strict < manifest.yaml > rendered.yaml
OBSCURO_INJECT_STRICT=1 helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject
```

### `obscuro run [flags] -- COMMAND [args...]`

Runs a command with secrets from the selected namespace loaded as environment
variables. For example, let Docker Compose read secrets without generating a
plaintext `.env` file:

```bash
obscuro set DB_PASSWORD -n my-app
obscuro run -n my-app -- docker compose up -d
```

Reference the variable in your Compose file with `${DB_PASSWORD}` or
`${DB_PASSWORD:?DB_PASSWORD is required}`. Unlike `inject`, `run` does not replace
`__KEY__` placeholders.

- `OBSCURO_PASSWORD` is stripped automatically from the child environment so the
  vault master password is not exposed to child processes.
- Secrets override matching variables in the inherited environment by default;
  pass `--no-override` to keep existing inherited environment variables instead.
- Without `-n`, only `default` is loaded; namespaces never inherit other secrets.
- The command runs in the current directory with stdin, stdout, stderr, and its
  exact exit status passed through cleanly (without a duplicate Obscuro error
  line). Put Obscuro flags before `--` and child flags after it.
- No shell is started implicitly. Use `sh -c '...'` explicitly for shell syntax.

Run only trusted commands: they can read, log, or persist their environment.
Obscuro itself does not write decrypted values to disk.

### `obscuro import`

Bulk-imports secrets from a `.env` file into the vault. Pass `-` to read the `.env` data from stdin.

```bash
obscuro import FILE
some-tool export-env | obscuro import -
```

Obscuro reads and validates the whole input before asking for the master password, so a malformed file never costs an unlock. Parse errors report only a line number, never the value. Keys must match `[A-Z][A-Z0-9_]*` (the same rule as `inject` placeholders). Input is limited to 10 MiB. It then prints:

```text
Found N new secrets and M pre-existing secrets in FILE.
```

In a terminal, a key picker lists every key name (never the values) with a badge:

- **`[new]`**: not in the vault yet; selected by default.
- **`[overwrite]`**: already in the vault; not selected by default, so existing values stay untouched unless you pick them.
- **`[empty]`**: the value is empty; shown but can't be selected (empty values are never imported).

Use `↑`/`↓` to move, `Space` to toggle a key, `a` to select all or none, `Enter` to import, and `Esc` to cancel without changes. The picker and the password prompt use the terminal even when the `.env` data is piped on stdin.

After the import, it prints:

```text
Import complete: X added, Y overwritten, Z skipped (existing), W skipped (empty).
```

with `, V not selected` added when you left new keys unselected.

Passing `--on-conflict` skips the picker and imports every key using that policy. Non-interactive runs (CI, piped stdin with no terminal) always use it:

| Value | Behavior |
|-------|----------|
| `fail` (default) | Error out if any pre-existing key would be overwritten |
| `skip` | Import only new keys, silently skip pre-existing |
| `overwrite` | Import all keys, overwriting pre-existing values |

Without a picker, keys with empty values make the import fail; pass `--skip-empty` to skip them instead. In the picker, `--skip-empty` hides them.

```bash
cat secrets.env
# API_KEY=my-api-key
# DB_PASS=supersecret

obscuro import secrets.env
# Found 2 new secrets and 0 pre-existing secrets in secrets.env.
# Select keys to import (2 of 2 selected)
# › [x] API_KEY [new]
#   [x] DB_PASS [new]
# ↑/↓ move • space toggle • a all/none • enter confirm • esc cancel
```

In CI, resolve the password via `OBSCURO_PASSWORD` and pick a conflict strategy up front:

```bash
OBSCURO_PASSWORD=mypassword obscuro import secrets.env --on-conflict=skip --skip-empty
# Found 2 new secrets and 0 pre-existing secrets in secrets.env.
# Import complete: 2 added, 0 overwritten, 0 skipped (existing), 0 skipped (empty).
```

### `obscuro migrate`

Upgrades legacy `v1` ciphertexts to the authenticated `"v2:"` AAD format, binding each secret to its namespace and key name and upgrading `config.json`'s verification token.

```bash
# Audit vault format without a password or writing files
obscuro migrate --dry-run

# CI gate: JSON report + exit code 2 if any legacy v1 entries remain
obscuro migrate --dry-run --json --exit-code

# Migrate the entire vault and permanently enforce strict v2-only reads
obscuro migrate --enforce-v2

# Migrate a single namespace only (leaves config.json and other namespaces untouched)
obscuro migrate -n production
```

- `--enforce-v2` (vault-wide live runs only) persists `min_ciphertext_version: 2` in `.obscuro/config.json` after upgrading all entries, permanently rejecting legacy `v1` ciphertexts on future reads. Set `OBSCURO_STRICT_V2=1` to enforce strict v2-only mode from the environment (`obscuro migrate` remains exempt so legacy vaults can still be upgraded).
- Live migration validates and re-encrypts all legacy entries in memory before writing any file. Already-v2 entries are preserved untouched (zero nonce churn), and re-running `obscuro migrate` on an up-to-date vault modifies no files.

### `obscuro rekey`

Rotates the vault's master password and generates a fresh random 16-byte Argon2id salt, re-encrypting `verification_token` and every secret across all namespaces into `"v2:"` AAD format (invalidating historical Git ciphertexts encrypted under the previous key). Operates vault-wide only (rejects `-n`) and automatically syncs stored credentials in your configured `keychain` or managed `file` backend.

```bash
# Interactive rotation with double confirmation
obscuro rekey

# Non-interactive rotation via files or environment variables
obscuro rekey --password-file old.pw --new-password-file new.pw
OBSCURO_PASSWORD="$OLD_PW" OBSCURO_NEW_PASSWORD="$NEW_PW" obscuro rekey
```

### `obscuro version`

Prints the current version.

```bash
obscuro version
# Output: obscuro v1.16.0
```

### `obscuro upgrade`

Upgrades to the latest release. Downloads the matching prebuilt binary from GitHub, verifies its SHA-256 checksum and keyless [cosign](https://github.com/sigstore/cosign) signature (when `cosign` is on `PATH`, failing closed on invalid signatures or download errors), and atomically replaces the current binary. Pass `--require-signature` (or `OBSCURO_REQUIRE_COSIGN=1`) to require cosign verification. No Go toolchain required.

```bash
obscuro upgrade
obscuro upgrade --require-signature
```

### `obscuro auth`

Manage stored master password across the OS keychain (`keychain`) and managed password-file (`file`) backends.

```bash
obscuro auth doctor             # Probe available backends with verbose diagnostics (works pre-init)
obscuro auth store              # Interactive backend picker (or --backend=keychain|file)
obscuro auth clear              # Remove stored password from both backends and reset config
obscuro auth status             # Check configured backend and availability (no password needed)
obscuro auth status --json      # Machine-readable JSON status (add --verbose for diagnostics)
```

### Shell completions

Generate completion scripts for Bash, Zsh, Fish, or PowerShell:

```bash
source <(obscuro completion bash)          # Bash
source <(obscuro completion zsh)           # Zsh
obscuro completion fish | source           # Fish
obscuro completion powershell | Out-String | Invoke-Expression  # PowerShell
```

Dynamic completions are completely passwordless (never prompt or decrypt) and complete vault namespaces (`-n`, `--to-namespace`, `namespace delete`), secret key names (`get`, `set`, `edit`, `remove`, `mv`), and enum flags (`--backend`, `--on-conflict`, `--format`).

### Flags

| Flag | Short | Scope | Description |
|------|-------|-------|-------------|
| `--password` | `-p` | All commands | Master password (skips interactive prompt) |
| `--password-file` | | All commands | Read master password from file (use `-` for stdin) |
| `--namespace` | `-n` | Secret commands & `migrate` | Select a secret namespace (default: `default`) |
| `--value` | | `set` | Secret value (skips interactive prompt); `--value ""` stores an empty value |
| `--value-file` | | `set` | Read secret value from file (use `-` for stdin); trims one trailing newline |
| `--raw` | | `set` | With `--value-file`, store the file's bytes verbatim |
| `--multiline` | `-m` | `set` | Type or paste a multiline value inline |
| `--editor` | `-e` | `set` | Compose the value in `$VISUAL` / `$EDITOR` |
| `--no-overwrite` | | `set` | Fail if `KEY` already exists |
| `--generate` | | `set` | Generate a cryptographically random secret in-process (zero plaintext output) |
| `--bytes` | | `set` | Entropy in bytes for `--generate` (`1`–`4096`, default `32`) |
| `--format` | | `set` | Encoding for `--generate`: `base64url`, `base64`, `hex`, `alphanumeric` |
| `--to-namespace` | | `mv` | Destination namespace for cross-namespace moves |
| `--force` | `-f` | `set`, `mv`, `namespace delete` | Overwrite an existing key without asking, or delete a non-empty namespace |
| `--check` | | `inject` | Passwordless placeholder validation without decryption or stdout output |
| `--strict` | | `inject` | Fail on unresolved `__KEY__` placeholders (`OBSCURO_INJECT_STRICT=1`) |
| `--no-override` | | `run` | Keep existing inherited environment variables over matching vault secrets |
| `--on-conflict` | | `import` | Conflict strategy that skips the picker: `fail` (default), `skip`, or `overwrite` |
| `--skip-empty` | | `import` | Skip keys with empty values instead of failing |
| `--json` | | `list`, `namespace list`, `auth status`, `migrate` | Emit machine-readable JSON output to stdout |
| `--dry-run` | | `migrate` | Inspect vault format without decrypting, prompting, or writing files |
| `--exit-code` | | `migrate` | Exit with status `2` when legacy `v1` entries remain |
| `--enforce-v2` | | `migrate` | Persist `min_ciphertext_version: 2` in `config.json` (vault-wide live runs) |
| `--new-password` | | `rekey` | New master password inline (visible in process list) |
| `--new-password-file` | | `rekey` | Read new master password from file (or `-` for stdin) |
| `--backend` | | `auth store` | Select backend non-interactively (`keychain` or `file`) |
| `--verbose` | | `auth` | Show verbose backend probe diagnostics |
| `--require-signature` | | `upgrade` | Require keyless cosign signature verification (`OBSCURO_REQUIRE_COSIGN=1`) |

> **Security note:** `--password`, `--new-password`, and `--value` pass secrets as command-line arguments, which are visible to other users on the system via `ps` or `/proc`. Prefer `--password-file`, `--new-password-file`, `--value-file`, `--generate`, a stored backend (`keychain`/`file`), or environment variables on shared systems.

## Password resolution

The master password is resolved in this order:

1. `--password` / `-p` flag
2. `--password-file` flag (reads from file, or stdin with `-`)
3. Configured backend from `.obscuro/config.json` (`password_backend`):
   - `keychain` — OS keychain (macOS Keychain, Linux Secret Service, Windows Credential Manager)
   - `file` — managed mode `0600` password file (`${XDG_CONFIG_HOME:-~/.config}/obscuro/vaults/<hash>.pw` on Unix/macOS, `%APPDATA%\obscuro\vaults\<hash>.pw` on Windows)
   - `none` / unset — skipped
4. `OBSCURO_PASSWORD` environment variable
5. Interactive terminal prompt (masked; `Ctrl+R` shows or hides what you typed)

During interactive `obscuro init`, you'll be asked to store the password via the backend selector (`keychain` or managed `file`). Once stored, all subsequent commands (including `inject` as a Helm post-renderer) authenticate automatically with no flags, env vars, or prompts needed.

For CI/headless environments where no stored backend is configured, use the environment variable or `--password-file`:

```bash
export OBSCURO_PASSWORD=mypassword
helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject
```

## Helm post-renderer

Use `obscuro inject` as a Helm post-renderer to replace placeholders in rendered manifests with decrypted secrets.

In your templates, use placeholders:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: app-secrets
stringData:
  api-key: __API_KEY__
  db-password: __DB_PASS__
```

Then deploy with:

```bash
helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject
```

## What gets committed

The vault files in `.obscuro/` are safe to commit:

- **`config.json`** — Argon2id salt, `"v2:"` verification token, and optional vault policy/backend metadata (`schema_version`, `password_backend`, `min_ciphertext_version`). None of these fields contain secret values.
- **`secrets.json`** — The `default` namespace; all values are AES-256-GCM encrypted in `"v2:"` AAD format with random nonces.
- **`namespaces/<name>.json`** — Named namespaces, using the same encrypted flat-map format and master password.

## How it works

1. **`init`** generates a random 16-byte salt and derives a 256-bit key from your password using Argon2id. A `"v2:"` AAD-bound verification token (encrypted known string under domain `"obscuro:v2:verify"`) is stored so future commands can verify the password before touching secrets.
2. **`set` / `edit` / `import` / `mv`** derive the key, verify it, then encrypt values with AES-256-GCM using a fresh 12-byte random nonce and canonical length-prefixed AAD binding `(namespace, key)`. Each entry is stored as `"v2:<base64(nonce || ciphertext || tag)>"`.
3. **`get` / `inject` / `run`** derive the key, verify it, and decrypt while authenticating the `(namespace, key)` AAD (and enforcing `min_ciphertext_version: 2` / `OBSCURO_STRICT_V2=1` when enabled).
4. **`rekey`** rotates the master password and salt vault-wide, re-encrypting every namespace and `verification_token` in `"v2:"` format and syncing the configured password backend.

Identical values produce different ciphertexts each time due to random nonces, and swapping a `"v2:"` ciphertext to another key or namespace fails GCM authentication.

## Releases

Releases are automated with [release-please](https://github.com/googleapis/release-please) in [`.github/workflows/release.yml`](.github/workflows/release.yml). Commits on `main` follow [Conventional Commits](https://www.conventionalcommits.org/): `feat:` releases a minor version, `fix:` and `perf:` a patch, and `feat!:` or a `BREAKING CHANGE:` footer a major version. `docs:`, `ci:`, `chore:`, `test:` and `refactor:` commits don't release, and neither do commits that only change `website/` or `.github/workflows/` (release-please can only exclude whole directories, so all workflows are excluded along with the docs site's).

1. On every push to `main`, release-please opens or updates one release PR (`chore(main): release X.Y.Z`) with the next version in `.release-please-manifest.json` and the generated `CHANGELOG.md`. Because that PR is created by `GITHUB_TOKEN`, the workflow dispatches CI on its branch.
2. Merging the release PR is the approval to release. release-please creates the `vX.Y.Z` tag and a **draft** GitHub Release.
3. The full CI suite runs on that exact commit. Only if it passes are the binaries built from the same commit: `obscuro-vX.Y.Z-<os>-<arch>[.exe]` for Linux, macOS and Windows on amd64 and arm64 (`CGO_ENABLED=0`, `-trimpath`, version injected from the tag).
4. `checksums.txt` (SHA-256) is generated, every file is signed with [cosign](https://github.com/sigstore/cosign) keyless signing (`.sig` and `.pem` next to each file), and everything is uploaded to the draft.
5. Only then is the release published and marked latest, so `install.sh` and `obscuro upgrade` never see a release without its files.

Don't edit `CHANGELOG.md` or `.release-please-manifest.json` by hand, and don't push tags or create releases manually. If a release run fails, use "Re-run failed jobs" on it; the draft stays hidden until the run succeeds. If a workflow-only change (for example to the build flags in `release.yml`) needs its own release, set `"release-as": "X.Y.Z"` for `.` in `release-please-config.json` in a PR and remove it again after the release.

To verify a downloaded file:

```bash
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/guneet-xyz/obscuro/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature obscuro-vX.Y.Z-linux-amd64.sig \
  --certificate obscuro-vX.Y.Z-linux-amd64.pem \
  obscuro-vX.Y.Z-linux-amd64
```
