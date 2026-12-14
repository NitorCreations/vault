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

- `/all-checks [scope] [check-only] [mutants] [integration]` runs the applicable verification suite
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

Scopes default to `all` and accept `rust`, `python`, `go`, `java`, `java-2`, `java-cli`, `nodejs`, and `tests`.

## Repository layout

- `rust/`: the `nitor-vault` crate, a Rust CLI (`vault`) and library published to crates.io.
  `src/crypto.rs` holds the AES-GCM encryption without AWS calls, `src/vault.rs` the `Vault` client,
  and `tests/vault_property_tests.rs` the property tests.
- `fuzz/`: cargo-fuzz targets for the Rust library, a separate nightly workspace.
- `python/`: the `nitor-vault` Python package on PyPI.
  It exposes the Rust library as the `n_vault.nitor_vault_rs` extension module through PyO3,
  built with maturin, with the Python CLI and `Vault` wrapper in `python/n_vault/`.
- `go/`: a Go CLI, with the vault client in `go/nvault/` and the CLI in `go/cli/`.
- `java/`: the `aws-vault` Java library for AWS SDK for Java v1.
- `java-2/`: the `aws-vault-2` Java library for AWS SDK for Java v2.
- `java-cli/`: a Java CLI built on the Java library.
- `nodejs/`: the `@nitor/aws-vault` TypeScript library and CLI.
- `tests/`: shell scripts for the cross-client integration tests run by `.github/workflows/integration.yml`.
- `nitor-vault-integration-testing/`: the CloudFormation stack used by the integration tests.
- The root `Cargo.toml` is a workspace for `rust` and `python` that shares their version,
  edition, and minimum Rust version.
  The root `pom.xml` is the Maven parent for `java`, `java-2`, and `java-cli`.
- `fuzz.sh` runs the fuzz targets, `mutants.sh` runs `cargo-mutants` with `.cargo/mutants.toml`,
  and `clippy.toml` holds the Clippy settings for test code.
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

The Rust and Python clients also write an optional third field `name`,
the full secret name including the prefix, as in `{"alg":"AESGCM","nonce":"<base64>","name":"<name>"}`.
They reject an `alg` other than `AESGCM` and a `name` that differs from the secret being read,
so a stored value only decrypts under its own name.
A missing `name` is accepted, so secrets written without it stay readable.
The Go, Node.js, and Java clients do not write `name`.
They parse only `nonce` from the metadata and authenticate its raw bytes,
so they read secrets that carry the field.
Every reader must authenticate the raw metadata bytes as stored, never a re-serialized copy.

The Rust implementation of this encryption is `rust/src/crypto.rs`,
which known-answer tests pin to ciphertexts computed with the Python `cryptography` package,
for metadata both with and without the `name` field.

The Rust, Go, and Node.js clients list secrets by their `.aesgcm.encrypted` objects,
and the Java clients by their `.key` objects.
The vault bucket and KMS key come from the outputs of the vault CloudFormation stack,
whose template and `VAULT_STACK_VERSION` live in `rust/src/template.rs`.

Treat the object names, the metadata JSON fields and their encoding, the encryption algorithm,
the stack outputs, and the CLI flags used by `tests/` as a shared contract.
A change to any of them must be applied to every client that reads or writes that part of the format,
and must keep reading data written by the existing clients.
The integration workflow stores a secret with each of the Python, Go, Rust, and Node.js CLIs
and checks that every CLI reads every secret with identical results (`tests/validate.sh`).

## Build and test

### Rust (`rust/` and `python/`)

```shell
cargo fmt --check
cargo clippy --workspace --all-targets -- -Dwarnings
cargo test --workspace
```

Other Rust test tiers:

```shell
# Run the property tests with more generated cases
PROPTEST_CASES=20000 cargo test -p nitor-vault --test vault_property_tests

# Fuzz every target for 30 seconds, or one target for longer, with the nightly toolchain and cargo-fuzz
./fuzz.sh
./fuzz.sh -t 300 decrypt

# Run mutation testing on the pure library modules, or only on uncommitted changes
./mutants.sh
./mutants.sh --diff

# Check the dependencies for security advisories, banned crates, and unknown sources
cargo deny --locked check advisories bans sources
```

- Property tests in `rust/tests/vault_property_tests.rs` use `proptest` and run with `cargo test`.
  They check encryption round trips, tamper detection, decryption of arbitrary objects without panics,
  and the value, object name, and prefix helpers.
- Fuzz targets in `fuzz/fuzz_targets/` cover the same pure code with cargo-fuzz.
  `fuzz/` is its own nightly workspace with its own `Cargo.lock`. See `fuzz/README.md`.
- `./mutants.sh` runs `cargo-mutants` with `cargo-nextest` on the files listed in `.cargo/mutants.toml`.
  The `Vault` methods and CLI commands call AWS, so mutation testing leaves them to the integration tests.
- `cargo deny` uses the root `deny.toml` and needs `cargo install --locked cargo-deny`.
  It covers the root workspace but not `fuzz/`, which is not shipped.
  Duplicate crate versions from the AWS SDK are reported as warnings.
- Miri is not part of the checks.
  Both crates forbid unsafe code, so Miri could only find undefined behavior in dependencies.
  It runs the pure `crypto` and `value` tests, but through the software AES fallback instead of the hardware path,
  and it cannot run the AWS SDK or the `aws-lc-rs` FFI, which hold the unsafe code the vault actually executes.
  The property tests and fuzzing under AddressSanitizer already cover the pure code.
  Reconsider Miri if the workspace ever allows unsafe code.
  A manual run is `cargo +nightly miri test -p nitor-vault --lib crypto`.

`rust/build.sh` builds the release binary to `rust/vault`, and `rust/install.sh` installs it with `cargo install --locked`.
Publishing runs from `.github/workflows/rust-publish.yml` when a `rust-x.y.z` tag is pushed.

### Python (`python/`)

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
- Rust uses the 2024 edition with `rust/.rustfmt.toml`.
  Both crates inherit the workspace lints from the root `Cargo.toml`:
  `unsafe_code` is forbidden, Clippy `pedantic` and `nursery` are denied,
  and so are restriction lints such as `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`,
  `arithmetic_side_effects`, `unreachable`, `exit`, and `allow_attributes_without_reason`.
  `clippy.toml` relaxes the panicking lints in tests.
  Every `#[allow]` or `#[expect]` needs a `reason = "..."`, and `#[expect]` is preferred.
  Use `anyhow` in the binary and typed `thiserror` errors in the library.
- Python targets 3.9+, formatted and linted with ruff (line length 120) and type-checked with ty.
- Format Go with `gofmt -s`.
- Shell scripts start with `set -eo pipefail` and source `common.sh` for shared helpers and `BASH_PLATFORM`.
- Keep Markdown and comments in semantic line breaks.
- Hooks run with [prek](https://prek.j178.dev) or pre-commit from `.pre-commit-config.yaml`:
  generic file checks, ruff and ty for `python/`, cargo fmt and clippy, gofmt, shfmt, and ShellCheck.
- Always pass `--locked` to `cargo install`, including in setup instructions and error messages.
