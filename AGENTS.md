# AGENTS.md

## What this is

Go 1.27.5 CLI (`cobra`) that encrypts secrets (Argon2id + AES-256-GCM) into `.obscuro/` at the **git repo root**. Positioned around use by AI coding agents: names are listable without a password, and `obscuro run` / `obscuro inject` hand values to processes or deploy tools without printing them (agent guide: `website/content/docs/agents.mdx`, served at `/docs/agents` and `/agents.md`). `inject` also works as a Helm post-renderer replacing `__KEY__` placeholders via stdin/stdout. Self-upgrades from `guneet-xyz/obscuro` GitHub Releases. Bundled Next.js docs site lives in `website/`.

## Structure

```
main.go              → 7-line entrypoint → cmd.Execute()
cmd/                 → cobra commands (one file per verb, incl. mv.go, rekey.go, migrate.go) + helpers
                       (completion.go, import*.go, namespace.go, doctor.go, backend_detect.go, backend_tui.go,
                       keychain_remediation.go, os_detect.go) + *_test.go (see cmd/AGENTS.md)
internal/crypto/     → Argon2id KDF + AES-256-GCM (see internal/crypto/AGENTS.md)
internal/store/      → .obscuro/ I/O, namespace storage + git-repo-root detection (see internal/store/AGENTS.md)
internal/keychain/   → thin wrapper around zalando/go-keyring; key=salt, service="obscuro"
internal/pwfile/     → atomic 0600 XDG/AppData managed password-file store keyed by sha256(salt)[:16]; rejects relative config dirs
internal/version/    → 1 var, set at link time via -ldflags (default "dev", with ReadBuildInfo fallback for go install)
.github/workflows/   → ci.yml (fmt/build/cross-OS vet/test on amd64 + arm64/actionlint) · release.yml (release-please + cross-compile + cosign) · website.yml
release-please-config.json, .release-please-manifest.json → release-please config; manifest holds the current version
install.sh           → curl|sh installer; downloads release asset from guneet-xyz/obscuro, verifies sha256, installs to ~/.local/bin
website/             → Next.js 16 + fumadocs docs site (its own AGENTS.md applies inside)
```

## Where to look

| Task                               | Location                                            |
| ---------------------------------- | --------------------------------------------------- |
| Add a new CLI command              | `cmd/<verb>.go` + register in its `init()`          |
| Change password resolution         | `cmd/root.go::getPassword`                          |
| Change managed password-file store | `internal/pwfile/pwfile.go`                         |
| Change on-disk format / namespaces | `internal/store/store.go`, `internal/store/namespace.go` |
| Tune Argon2 / ciphertext format    | `internal/crypto/crypto.go`                         |
| Add a release asset / target       | `.github/workflows/release.yml` `targets=(...)`     |
| Modify update-check / self-upgrade | `cmd/upgrade.go` + `cmd/root.go::PersistentPreRunE` |
| Docs content                       | `website/content/docs/*.mdx`                        |
| Agent-facing guide (`/agents.md`)  | `website/content/docs/agents.mdx`                   |

## Build

```bash
go build -ldflags "-X github.com/guneet-xyz/obscuro/internal/version.Version=$(git describe --tags --always)" -o obscuro .
```

The `-ldflags` injection is **required** — without it `obscuro version` prints `dev` AND `PersistentPreRunE` skips the update check (treats `version=="dev"` as a dev build).

## Test

```bash
go test ./...
```

Every test calls `t.TempDir()` → `os.Chdir` → `git init` → `store.ResetRoot()`. **`git` must be on PATH** — `store.RepoRoot()` shells out to `git rev-parse --show-toplevel` and caches via `sync.Once`. Forgetting `ResetRoot()` between tests leaks state across cases.

## CI checks (all must pass)

1. `gofmt -l .` — must be empty (run `gofmt -w .` before commit)
2. `go build ./...` and `go vet ./...`, plus `go vet ./...` for `linux/amd64`, `darwin/arm64`, `windows/amd64` (all in the `Build` job; vet compiles test files, so OS-specific tests must build on every target)
3. `go test ./...`, on amd64 (`Test`) and natively on arm64 (`Test (arm64)`; `x/crypto` runs different Argon2 code there)
4. `actionlint` on `.github/workflows/`

Website is built by a separate workflow. release-please ignores commits that only touch `website/` or `.github/workflows/` (`exclude-paths` matches whole directories, so `website.yml` can't be excluded alone), so they never bump the CLI version.

## Release

[release-please](https://github.com/googleapis/release-please) (`release.yml`, on every push to `main`) keeps one release PR open from Conventional Commits (`feat:` minor, `fix:`/`perf:` patch, `!`/`BREAKING CHANGE` major; `docs:`, `ci:`, `chore:`, `test:`, `refactor:` don't release). Merging a PR to `main` never releases by itself; **merging the release PR** does: it commits `CHANGELOG.md` and `.release-please-manifest.json`, creates the `vX.Y.Z` tag and a **draft** GitHub Release. The workflow then runs the full `ci.yml` (`workflow_call`) on that exact commit, cross-compiles 6 targets (linux/darwin/windows × amd64/arm64, `CGO_ENABLED=0`, `-trimpath`, version via `-ldflags`) from it, writes `checksums.txt`, cosign-signs every file (keyless, identity `release.yml@refs/heads/main`), uploads them, and only then publishes the release and marks it latest. `install.sh` and `cmd/upgrade.go` resolve `releases/latest` from `guneet-xyz/obscuro` and depend on the asset naming `obscuro-${VERSION}-${GOOS}-${GOARCH}[.exe]`. Don't edit `CHANGELOG.md` or the manifest by hand, and don't push tags. No manual trigger exists: recover a failed release with "Re-run failed jobs". Full process: README "Releases".

## Code map (top symbols)

| Symbol                                       | File                        | Role                                                                                                |
| -------------------------------------------- | --------------------------- | --------------------------------------------------------------------------------------------------- |
| `cmd.Execute`                                | `cmd/root.go`               | Sole exported entrypoint from `main`; translates `exitErr` to explicit OS exit codes                |
| `cmd.Stdout` (`io.Writer`)                   | `cmd/root.go`               | **Always write payload here, not `os.Stdout`** (tests)                                              |
| `cmd.authenticate` / `authenticateWithConfig` / `authenticateAllowLegacy` | `cmd/root.go` | Loads config, resolves key via password order, verifies token under effective ciphertext policy (`authenticateAllowLegacy` exempts `migrate` under `OBSCURO_STRICT_V2=1`) |
| `store.RepoRoot`                             | `internal/store/store.go`   | `git rev-parse`-cached; **all paths derive from this**                                              |
| `store.ResetRoot`                            | `internal/store/store.go`   | Test-only; clears the `sync.Once`                                                                   |
| `store.LoadNamespaceSecrets` / `Save...` / `DeleteNamespace` | `internal/store/namespace.go` | Per-namespace secret I/O (`default` → `secrets.json`, named → `namespaces/<name>.json`)           |
| `pwfile.Read` / `Write` / `Delete`           | `internal/pwfile/pwfile.go` | Atomic `0600` managed password-file backend (requires absolute config/home dir)                     |
| `crypto.DeriveKey`                           | `internal/crypto/crypto.go` | Argon2id(t=3, mem=64MiB, lanes=4, 16-byte salt) → 32-byte key                                       |
| `crypto.EncryptSecret` / `DecryptSecret` / `DecryptSecretWithPolicy` | `internal/crypto/crypto.go` | AES-256-GCM `"v2:"` AAD-bound secret encryption (binds namespace + key; `DecryptSecretWithPolicy` enforces `minVersion >= 2` with `ErrLegacyCiphertextRejected`; `"v2:"` never falls back to `nil` AAD) |
| `crypto.ClassifyCiphertext`                  | `internal/crypto/crypto.go` | Classifies ciphertext wire format (`FormatLegacyV1` / `FormatV2`) via shared `parseCiphertext` helper; rejects unknown version prefixes |
| `crypto.VerifyKey` / `VerifyKeyWithPolicy`   | `internal/crypto/crypto.go` | Decrypts `verification_token` (`"obscuro:v2:verify"` AAD on v2 tokens, optional legacy v1 fallback gated by `minVersion`) |

## Conventions

- Cobra: one command per file in `cmd/`, registered in that file's `init()` via `rootCmd.AddCommand`.
- Payload (the data the user asked for, e.g. `obscuro get`) → `cmd.Stdout`. Human messages → `os.Stderr` or `cmd.ErrOrStderr()`. Never mix.
- Password resolution order (do not reorder):
  `--password` flag → `--password-file` → configured `password_backend` from `.obscuro/config.json` (`"keychain"` → OS keychain keyed by salt; `"file"` → managed password file keyed by `sha256(salt)[:16]`; `""`/`"none"` skipped) → `OBSCURO_PASSWORD` env → interactive TTY prompt.
- `.obscuro/` is always at the git repo root; never resolve relative to CWD.
- Stored credentials (keychain entries and managed `.pw` files) are keyed by the **base64 salt string** (not a fixed key), so re-`init` invalidates old entries automatically.
- Errors returned from `RunE` are surfaced by cobra; do not call `os.Exit` from commands (return `&exitErr{code, msg}` when a specific exit status is required).

## Anti-patterns (forbidden here)

- **Do not** commit plaintext secrets or decrypted `obscuro inject` output (see `website/content/docs/guides/{docker-compose,kubernetes}.mdx`).
- **Do not** make `fetchChangelog` or the update-check fatal — they must always degrade silently (`cmd/upgrade.go::fetchChangelog`, `cmd/root.go` 2 s timeout).
- **Do not** weaken Argon2 parameters or shrink `SaltSize`/`NonceSize` without a migration path — old vaults must still decrypt.
- **Do not** write raw `os.Stdout` in commands; use the `cmd.Stdout` indirection.
- **Do not** assume CWD == repo root; always go through `store.RepoRoot()` / `store.Dir()`.
- **Do not** add CGO. Release pipeline builds with `CGO_ENABLED=0` for static cross-platform binaries.

## Commands

```bash
gofmt -w .                         # required pre-commit
go test ./...                      # full test suite
go build -ldflags "-X github.com/guneet-xyz/obscuro/internal/version.Version=$(git describe --tags --always)" -o obscuro .
OBSCURO_NO_UPDATE_CHECK=1 ./obscuro …   # silence the background self-update probe
pnpm --dir website dev             # docs site (Next.js 16 — see website/AGENTS.md)
```

## Notes

- `cmd/root.go` validates `--namespace` (skipped on `completion` / `help`) and fires a goroutine in `PersistentPreRunE` to check GitHub for a newer tag when `shouldCheckForUpdate(cmd)` is true (automatically skipped on `OBSCURO_NO_UPDATE_CHECK=1`, truthy `CI`, non-TTY stderr, `dev` builds, completion commands, and `upgrade`/`version`/`help`/`run`/`inject`/`get`/`list`); result is consumed in `PersistentPostRun` with a 2 s timeout.
- `inject` scans stdin for `__([A-Z][A-Z0-9_]*)__` placeholders, supports passwordless `--check` validation, skips authentication when zero placeholders exist, decrypts only referenced keys up-front, and performs single-pass substitution. Supports `--strict` / `OBSCURO_INJECT_STRICT=1`.
- Strict v2 enforcement is controlled via `config.json` `min_ciphertext_version: 2` (`obscuro migrate --enforce-v2`) or `OBSCURO_STRICT_V2=1`; `obscuro migrate` remains exempt via `authenticateAllowLegacy()`.
- Module path is `github.com/guneet-xyz/obscuro` — keep `-ldflags -X` target in sync if it ever moves.
