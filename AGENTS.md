# Agent instructions

## Overview

Nitor Vault is a set of command line tools and libraries for storing secrets in S3
with client-side encryption using [AWS KMS](https://aws.amazon.com/kms/) keys.
This monorepo holds several interoperable clients that read and write the same vault data.
See [README.md](README.md) for installation and usage.

The Rust and Python clients are the recommended CLIs.
The Python package wraps the Rust library, so both share one implementation.

## Planning

When Plan Mode is active or when creating or adjusting an implementation plan,
read and follow `.agents/skills/plan-workflow/SKILL.md`.

## Agent Commands and Rules

Reusable command prompts live in [`.agents/commands/`](.agents/commands/)
and scoped rules live in [`.agents/rules/`](.agents/rules/).
`.claude/commands`, `.cursor/commands`, and `.opencode/commands` link to `.agents/commands/`.
`.agents/skills/<name>/SKILL.md` links to `.agents/commands/<name>.md` for agents that discover slash commands as skills.
`.claude/rules` links to `.agents/rules/`,
the `.mdc` files in `.cursor/rules/` link to its files because Cursor reads only `.mdc` rules there,
and `opencode.json` loads them as opencode instructions.
`CLAUDE.md` is a symlink to `AGENTS.md` in every directory that has one.
Edit only the canonical files in `.agents/` and `AGENTS.md`.

- `/all-checks [scope] [check-only] [integration]` runs the applicable verification suite
  and fixes found issues by default. Add `check-only` to report without applying fixes.
- `/code-review [scope] [changes|base=<ref>] [focus]` reviews current project code without editing.
- `/guidelines-review [scope] [changes|path] [check-only]` applies small,
  behavior-preserving organization and style fixes.
- `/plan-workflow [goal or plan to adjust]` creates or adjusts an implementation plan
  with commit, test, guideline, and verification steps.
- `/update-deps [dependency|all] [version] [check-only]` updates dependencies
  and adapts the code to their release notes.
- `/commit` splits completed work into logical commits using
  [`.agents/rules/commit-messages.md`](.agents/rules/commit-messages.md).

Scopes default to `all` and accept `rust`, `python-pyo3`, `go`, `java`, `java-2`, `java-cli`, `nodejs`, and `tests`.

## Repository layout

- `rust/`: the `nitor-vault` crate, a Rust CLI (`vault`) and library published to crates.io.
- `python-pyo3/`: the `nitor-vault` Python package on PyPI.
  It exposes the Rust library as the `n_vault.nitor_vault_rs` extension module through PyO3,
  built with maturin, with the Python CLI and `Vault` wrapper in `python-pyo3/python/n_vault/`.
- `go/`: a Go CLI, with the vault client in `go/nvault/` and the CLI in `go/cli/`.
- `java/`: the `aws-vault` Java library for AWS SDK for Java v1.
- `java-2/`: the `aws-vault-2` Java library for AWS SDK for Java v2.
- `java-cli/`: a Java CLI built on the Java library.
- `nodejs/`: the `@nitor/aws-vault` TypeScript library and CLI.
- `tests/`: shell scripts for the cross-client integration tests run by `.github/workflows/integration.yml`.
- `nitor-vault-integration-testing/`: the CloudFormation stack used by the integration tests.
- The root `Cargo.toml` is a workspace for `rust` and `python-pyo3` that shares their version,
  edition, and minimum Rust version.
  The root `pom.xml` is the Maven parent for `java`, `java-2`, and `java-cli`.
- `common.sh` holds shared shell helpers, and `tag-release.sh` creates the `rust-x.y.z` and `python-x.y.z` release tags
  from the workspace version.

## Cross-client compatibility

All clients must stay interoperable with the same vault bucket, KMS key, and CloudFormation stack.
A secret stored by any client must be readable by every other client.

Each secret `<name>` is stored in the vault S3 bucket as three objects:

- `<name>.key`: an AES-256 data key encrypted with the vault KMS key.
- `<name>.aesgcm.encrypted`: the value encrypted with AES-GCM using that data key.
- `<name>.meta`: JSON metadata such as `{"alg": "AESGCM", "nonce": "<base64>"}`,
  used as the AES-GCM additional authenticated data.

Listing finds secrets by their `.key` objects.
The vault bucket and KMS key come from the outputs of the vault CloudFormation stack,
whose template and `VAULT_STACK_VERSION` live in `rust/src/template.rs`.

Treat the object names, the metadata JSON fields and their encoding, the encryption algorithm,
the stack outputs, and the CLI flags used by `tests/` as a shared contract.
A change to any of them must be applied to every client that reads or writes that part of the format,
and must keep reading data written by the existing clients.
The integration workflow stores a secret with each of the Python, Go, Rust, and Node.js CLIs
and checks that every CLI reads every secret with identical results (`tests/validate.sh`).

## Build and test

### Rust (`rust/` and `python-pyo3/`)

```shell
cargo fmt --check
cargo clippy --workspace --all-targets -- -Dwarnings
cargo test --workspace
```

`rust/build.sh` builds the release binary to `rust/vault`, and `rust/install.sh` installs it with `cargo install`.
Publishing runs from `.github/workflows/rust-publish.yml` when a `rust-x.y.z` tag is pushed.

### Python (`python-pyo3/`)

```shell
uv sync --all-extras
uv run maturin develop
uv run ruff format --check .
uv run ruff check .
uv run ty check
```

Wheels are built with maturin in `.github/workflows/python-wheel.yml`.

### Go (`go/`)

```shell
gofmt -s -l .
go build -v ./...
go test ./...
```

`go/build.sh` builds the `go/vault` binary and writes the version into `go/cli/version.go`,
and `go/update_version.sh` bumps that version.

### Java (`java/`, `java-2/`, `java-cli/`)

Build and test all three Maven modules from the repository root with `mvn -B verify`.
The modules target Java 8.

### Node.js (`nodejs/`)

```shell
pnpm install --frozen-lockfile
pnpm build
pnpm vault --help
```

`pnpm build` compiles TypeScript with `tsc` to `nodejs/dist/`.

### Integration tests

The integration tests need AWS credentials for the CI vault stack and run only in GitHub Actions.
They use the scripts in `tests/` with the built Python, Go, Rust, and Node.js CLIs.

## Code style

- Follow `.editorconfig`: UTF-8, LF line endings, and 2-space indents for shell, JSON, and YAML.
- Rust uses the 2024 edition with `rust/.rustfmt.toml`,
  forbids `unsafe_code`, and denies `unwrap_used` with Clippy `pedantic` and `nursery` warnings.
  Use `anyhow` in the binary and typed `thiserror` errors in the library.
- Python targets 3.9+, formatted and linted with ruff (line length 120) and type-checked with ty.
- Format Go with `gofmt -s`.
- Shell scripts start with `set -eo pipefail` and source `common.sh` for shared helpers and `BASH_PLATFORM`.
- Keep Markdown and comments in semantic line breaks.
- Hooks run with [prek](https://prek.j178.dev) or pre-commit from `.pre-commit-config.yaml`:
  generic file checks, ruff and ty for `python-pyo3/`, cargo fmt and clippy, gofmt, shfmt, and ShellCheck.
- Always pass `--locked` to `cargo install`, including in setup instructions and error messages.
