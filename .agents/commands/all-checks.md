---
name: all-checks
description: Run the complete applicable Nitor Vault verification suite, fix issues, and report remaining coverage gaps.
argument-hint: "[all|rust|python|go|java|java-2|java-cli|nodejs|tests] [check-only] [mutants] [integration] [additional instructions]"
---

# Run all checks

Run the project's checks, not just a plan or a list of commands.
Arguments: $ARGUMENTS
Treat arguments or instructions appended to this command as the requested scope, mode, and constraints.
If the arguments line still shows a literal `$ARGUMENTS` placeholder, use the text the user wrote after the command.
Default to the whole repository, fixing issues found by the checks and rerunning affected validation.
`check-only` runs non-autofixing checks and reports issues
without editing tracked source, configuration, lockfiles, or test expectations.
Do not use autofixing commands in check-only mode.
State the selected scope, opt-in tiers, and mode before starting.

## Scope and preparation

Accept these scope selectors, case-insensitively:

- `all`, or no scope: every client, the shell scripts, and the workflows.
- `rust`: `rust/`, the root Cargo workspace, and the separate `fuzz/` workspace.
  Changes to `rust/` also check `python/`, which builds on the Rust library.
- `python`: `python/`, both its Rust extension crate and its Python package.
- `go`: `go/`.
- `java`, `java-2`, `java-cli`: the Maven module of that name, built through the root `pom.xml`.
  Changes to `java/` also check `java-cli/`, which depends on it.
- `nodejs`: `nodejs/`.
- `tests`: the integration scripts in `tests/`, `nitor-vault-integration-testing/`,
  and `.github/workflows/integration.yml`.

A change to the stored data format, the encryption, the CloudFormation stack outputs,
or a CLI flag used by `tests/` checks every client that implements it (see `AGENTS.md`).

Optional tier flags:

- `mutants`: mutation testing with `./mutants.sh` (or `./mutants.sh --diff` for uncommitted changes),
  which runs `cargo-mutants` on the files listed in `.cargo/mutants.toml`.
  Report surviving mutants as test gaps with the file, line, and mutation.

- `integration`: the cross-client integration tests in `.github/workflows/integration.yml`.
  They need AWS credentials for the CI vault stack, so do not run them locally against a real vault.
  Report them as not run, and list the workflow run to check when a pull request exists.

Read root `AGENTS.md`, `README.md`, the relevant client READMEs, the `build.sh` scripts,
the `.github/workflows/` files, and the pre-commit configuration before running commands.
The current scripts and workflows are authoritative if this checklist becomes stale.

1. Record `git status --short`, the host OS and architecture, and the available toolchain versions
   (`cargo`, `rustc`, the nightly toolchain, `cargo-deny`, `cargo-fuzz`, `cargo-nextest`, `cargo-mutants`,
   `uv`, `go`, `java`, `mvn`, `node`, `pnpm`).
   Preserve existing work.
   Do not stage, commit, or run destructive Git commands.
   Do not clean build directories unless a check requires it.
   Do not silently install global tools, modify `.env` or local configuration, or alter toolchain defaults.
2. Never run vault commands that store, delete, or initialize data against a real AWS account or vault stack.
   Do not use the user's AWS credentials or profiles from a check.
3. Make a checklist of every applicable tier below.
   Run independent checks separately so one failure does not hide later checks.
   Do not run competing Cargo builds in the same workspace concurrently.
   Preserve exit codes when capturing logs (use `set -o pipefail` when piping).
4. Wrapper warnings:
   `rust/build.sh` and `go/build.sh` replace the local `rust/vault` and `go/vault` binaries,
   and `go/build.sh` rewrites `go/cli/version.go`,
   so do not use `go/build.sh` in check-only mode.
   The pre-commit hooks for Python, Rust formatting, Go formatting, and shell formatting autofix.

## Formatting and shared tooling

Run from the repository root, scoped to the selected area:

- **Shell scripts**: `shfmt -d <scripts>` (check-only) or `shfmt -w <scripts>` (fix), using `.editorconfig`,
  and `shellcheck -x <scripts>`.
- Keep semantic line breaks in touched Markdown, and check `.agents/commands/` and `.agents/rules/` as well.
- Do not use autofixing pre-commit hooks in `check-only` mode.
  In fix mode, run `prek run --all-files` (or `pre-commit run --all-files`) as a final check
  and review any hook edits before finishing.

## Rust (`rust/` and the `python/` crate)

Run from the repository root:

1. `cargo fmt --all --check` (or `cargo fmt --all` when fixing).
2. `cargo clippy --workspace --all-targets --locked -- -Dwarnings`.
3. `cargo build --locked --workspace`.
4. `cargo test --locked --workspace`, which includes the property tests in `rust/tests/vault_property_tests.rs`.
   If the `python` crate cannot link its tests on this host, run `cargo test --locked -p nitor-vault`
   and report the workspace test run as blocked.
5. `cargo deny --locked check advisories bans sources`, configured by `deny.toml`.
   Report duplicate crate version warnings without failing.
   Report the check as blocked when `cargo-deny` is not installed.
6. In `fuzz/`: `cargo fmt --check` (or `cargo fmt` when fixing), then `./fuzz.sh` from the repository root.
   The script builds and runs every target for 30 seconds,
   and skips fuzzing with a notice when the nightly toolchain or `cargo-fuzz` is missing.
   Report that as blocked, not passed.
   A crash leaves its input in `fuzz/artifacts/<target>/`.
   Turn it into a unit test before fixing it.

## Python (`python/`)

Run from `python/`:

1. `uv sync --all-extras --frozen`.
2. `uv run --frozen ruff format --check .` (or `uv run --frozen ruff format .` when fixing).
3. `uv run --frozen ruff check .` (or `uv run --frozen ruff check --fix .` when fixing).
4. `uv run --frozen ty check`.
5. `uv run --frozen maturin develop`, then `uv run --frozen vault --help` to check that the extension module loads.

## Go (`go/`)

1. `gofmt -s -l .` must print nothing (or `gofmt -s -w .` when fixing).
2. `go vet ./...`.
3. `go build -v ./...`.
4. `go test ./...`.

## Java (`java/`, `java-2/`, `java-cli/`)

1. `mvn -B verify` from the repository root, or `mvn -B verify -pl <module> -am` for one module.
   Report the Java checks as blocked when Maven is not installed.

## Node.js (`nodejs/`)

1. `pnpm install --frozen-lockfile`.
2. `pnpm build` (type-checks and compiles with `tsc`).
3. `pnpm vault --help`.

## Integration scripts (`tests/`)

1. `shellcheck -x tests/*.sh` and `shfmt -d tests/*.sh`.
2. Check that every CLI flag the scripts use is still supported by the Python, Go, Rust, and Node.js CLIs,
   for example by comparing against each client's `--help` output.

Platform-specific checks that cannot run on this host are reported as unavailable, never as passed.

## Completion and reporting

Wait for every started check and record its exit status.
Keep passing, failing, blocked, skipped, and diagnostic-only outcomes distinct,
including exact commands and working directories.
Report a check that could not run because of a missing tool, service, or platform as blocked, not passed.
Do not claim validation for another OS or architecture than the one actually checked.

Unless `check-only` was requested, diagnose and fix issues found by the checks with minimal scoped changes.
Use applicable formatters where appropriate, and inspect every autofix carefully.
Rerun failed checks and validation affected by the changes until they pass or a concrete blocker remains.
In `check-only` mode, report findings and suggested fixes without applying them.
Never weaken tests, lints, tolerances, expectations, or security checks to obtain a pass.

Finish with a concise summary of failures first, validation gaps (including the integration tests),
the host OS and architecture actually checked,
any generated artifacts that were regenerated or replaced,
and a final `git status --short` comparison identifying any unexpected modifications.
