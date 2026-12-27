# Contributing to Obscuro

Thank you for your interest in contributing to Obscuro! This guide covers local setup, verification commands, commit conventions, and security rules.

## Prerequisites

- **Go `1.27.5+`** (matching [`go.mod`](go.mod))
- **`git` on `PATH`** (required at runtime and by `go test ./...`, since `internal/store` resolves the repository root via `git rev-parse --show-toplevel`)
- **Node.js `22` + `pnpm` (`10.33.2`)** if you are modifying the documentation site in `website/` (note: `website/package.json` enforces `pnpm` via `preinstall`)

## Local Development & Verification

### Go CLI

Run all CI-equivalent checks locally before opening a pull request:

```bash
# 1. Check Go formatting (must return empty output; run `gofmt -w .` to fix)
gofmt -l .

# 2. Static analysis and compilation
go vet ./...
go build ./...

# 3. Full test suite
go test ./...
```

To build a local binary with version metadata injected (required for `obscuro version` and update-check behavior):

```bash
go build -ldflags "-X github.com/guneet-xyz/obscuro/internal/version.Version=$(git describe --tags --always)" -o obscuro .
```

### Documentation Site (`website/`)

If your change touches `website/`, run from inside `website/`:

```bash
pnpm install --frozen-lockfile
pnpm lint
pnpm format:check
pnpm build
```

Run `pnpm format:write` to apply Prettier formatting (including import sorting). See [`website/AGENTS.md`](website/AGENTS.md) for stack pins and site conventions (for example, `fumadocs-core`, `fumadocs-ui`, `fumadocs-mdx`, and `@fumadocs/mdx-remote` must be bumped together).

### GitHub Actions Workflows

If you edit `.github/workflows/**`, CI lints workflows with `actionlint` and pins third-party actions to full commit SHAs.

## Conventional Commits & Releases

Obscuro uses [Conventional Commits](https://www.conventionalcommits.org/) with [release-please](https://github.com/googleapis/release-please) to automate versioning, changelogs, and signed releases:

| Prefix | Release impact |
| ------ | -------------- |
| `feat:` | Minor release (`v1.X.0`) |
| `fix:`, `perf:` | Patch release (`v1.x.Y`) |
| `feat!:` or `BREAKING CHANGE:` footer | Major release (`vX.0.0`) |
| `docs:`, `ci:`, `chore:`, `test:`, `refactor:` | No CLI release |

- Commits that only touch `website/` or `.github/workflows/` are excluded from CLI releases.
- **Do not hand-edit `CHANGELOG.md` or `.release-please-manifest.json`**, and **do not push release tags manually**. `release-please` manages both automatically via its release PR.

## Architecture, Security & Cryptography Rules

Before modifying Go packages or cryptographic code, review [`AGENTS.md`](AGENTS.md) and [`internal/crypto/AGENTS.md`](internal/crypto/AGENTS.md). Key invariants include:

- **No CGO:** Release binaries are built with `CGO_ENABLED=0` for static cross-platform portability.
- **Vault backward compatibility:** Never weaken Argon2id parameters or change `SaltSize`/`NonceSize` without a versioned migration path.
- **Strict `"v2:"` AAD discipline:** Never export AAD-less encrypt/decrypt helpers, never fall back from `"v2:"` to `nil` AAD on authentication failure, and never reuse a GCM nonce. Use `subtle.ConstantTimeCompare` for token checks.
- **Clean stdout/stderr separation:** Write command payload output to `cmd.Stdout` (never raw `os.Stdout`) and human diagnostics to stderr.
- **Repo-root paths & test isolation:** Always derive `.obscuro/` paths through `store.RepoRoot()` / `store.Dir()`, and call `store.ResetRoot()` between test cases.
- **Vulnerability disclosure:** Never open a public issue or PR for an unpatched security vulnerability—follow [`SECURITY.md`](SECURITY.md).

## Pull Request Process

1. Fork or branch off `main` with a clear, scoped branch name.
2. Keep pull requests focused and include unit tests for behavioral changes or bug fixes.
3. Run the local verification commands above and ensure all CI checks (`Format`, `Build`, `Test`, `Test (arm64)`, `Workflows`, plus `Lint, Format & Build` for `website/` changes) pass.
4. Fill out the pull request template and link any related issue.
