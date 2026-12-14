---
description: Code organization, module boundaries, and file structure for Nitor Vault
trigger: glob
globs: rust/**, python-pyo3/**, go/**, java/**, java-2/**, java-cli/**, nodejs/**, tests/**, fuzz/**, *.sh
paths:
  - "rust/**"
  - "python-pyo3/**"
  - "go/**"
  - "java/**"
  - "java-2/**"
  - "java-cli/**"
  - "nodejs/**"
  - "tests/**"
  - "fuzz/**"
  - "*.sh"
alwaysApply: false
---

# Code organization

These rules apply to first-party Rust, Python, Go, Java, TypeScript, and shell sources in Nitor Vault.
Never edit generated files or build outputs, such as `go/cli/version.go`, `nodejs/dist/`, or the lockfiles by hand.
Regenerate them with the repository scripts and package managers instead.

## Client boundaries and compatibility

- Every client reads and writes the same vault data:
  `<name>.key`, `<name>.aesgcm.encrypted`, and `<name>.meta` objects in the vault S3 bucket,
  with the bucket and KMS key from the vault CloudFormation stack outputs.
  Keep this format identical across clients, and see `AGENTS.md` for the full contract.
- `rust/` holds the shared vault implementation as the `nitor_vault` library (`src/lib.rs`, `src/vault.rs`,
  `src/crypto.rs`, `src/value.rs`, `src/cloudformation.rs`, `src/template.rs`, `src/errors.rs`),
  and the `vault` binary (`src/main.rs`, with arguments in `src/args.rs` and commands in `src/cli.rs`).
  Keep `main.rs` focused on startup and argument dispatch.
- Keep logic that needs no AWS call, such as the AES-GCM encryption and metadata in `src/crypto.rs`,
  object names, and value handling, in pure functions separate from the `Vault` methods that do the I/O,
  so unit tests, property tests, fuzz targets, and mutation testing can reach it.
- `python-pyo3/src/lib.rs` only exposes the Rust library to Python.
  Keep vault logic in `rust/`, and keep the Python CLI and `Vault` wrapper in `python-pyo3/python/n_vault/`
  in sync with the exported functions and the `nitor_vault_rs.pyi` stubs.
- `go/nvault/` holds the Go vault client and `go/cli/` the Go CLI.
- `java/` and `java-2/` are independent libraries for the AWS SDK for Java v1 and v2,
  and `java-cli/` is a CLI on top of `java/`.
- `nodejs/lib/` holds the Node.js client, `nodejs/cli/` the CLI, and `nodejs/index.ts` the package entry point.
- Keep data format constants, such as object name suffixes and the metadata algorithm name,
  defined once per client.

## Rust declaration order and modules

Keep `use` imports at the top of each file or module, never inside functions.
Place platform- or config-gated imports at file scope behind the same `#[cfg]` gate as the code that uses them.
Order items within a Rust file or module as follows:

1. Module-level constants and statics.
2. Structs (public before private).
3. Enums (public before private).
4. Trait implementations and inherent `impl` blocks, in the order their types are defined.
5. Public functions.
6. Private functions.
7. The `#[cfg(test)]` module.

Within an `impl` block, put constructors and factories first
(`new`, `default`, `from_*`, and builder-style `with_*` methods that return `Self`).
Order the remaining methods by visibility first, then by receiver:

1. Public instance methods.
2. Public associated functions (no `self` receiver).
3. Private instance methods.
4. Private associated functions.

Declaration sorting is subordinate to correctness and lifetime or initialization dependencies.

- Keep visibility as narrow as possible.
  A helper that only crosses into a sibling module of the same parent is `pub(crate)` or `pub(super)`, not `pub`.
- Prefer small structs with descriptive named fields over tuples in struct fields, return types,
  parameters, and collections, unless the tuple is genuinely trivial or immediately obvious.
- Use named constants instead of repeated or unexplained magic literals.
- Avoid shadowing variables in a way that hides meaning. Rename instead of suppressing the warning.

## Errors and lints

- Use typed `thiserror` errors (`rust/src/errors.rs`) in the library and `anyhow` in the binary and the PyO3 module.
- Respect the workspace lints in the root `Cargo.toml`, which both crates inherit with `[lints] workspace = true`:
  `unsafe_code` is forbidden, Clippy `pedantic` and `nursery` are denied,
  and so are the restriction lints that rule out runtime panics and silent failures,
  such as `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `string_slice`, `arithmetic_side_effects`,
  `unreachable`, `todo`, `exit`, and `allow_attributes_without_reason`.
  `clippy.toml` relaxes `unwrap`, `expect`, `panic`, and indexing inside test code,
  and integration test files in `rust/tests/` opt out of other lints with a file-level `#![expect(..., reason = "...")]`.
- Use `.get()`, `checked_*` or `saturating_*` arithmetic, and `?` with a typed error instead of the denied constructs.
  A `LazyLock` static that cannot work without its value may `expect` with an `#[expect(clippy::expect_used, reason = "...")]`.
- Give every `#[allow]` or `#[expect]` a `reason = "..."` and prefer `#[expect]` for intentional exceptions,
  so the attribute fails once it is no longer needed.
- Use `clap` derive macros for the Rust CLI, and keep flags, aliases, and environment variables
  compatible with the other clients' CLIs.
- Never include secret values or plaintext data keys in errors or log output.

## Other languages

- Python (`python-pyo3/`): Python 3.9+ managed with uv and built with maturin,
  formatted and linted with ruff (line length 120), and type-checked with ty.
- Go (`go/`): format with `gofmt -s`.
- Java (`java/`, `java-2/`, `java-cli/`): Maven modules under the root `pom.xml`, targeting Java 8,
  with JUnit tests in `src/test/java/`.
- TypeScript (`nodejs/`): pnpm, compiled with `tsc` (`nodejs/tsconfig.json`).

## Tests

- Keep Rust unit tests next to the code they exercise.
- Property tests use `proptest` and live in `rust/tests/vault_property_tests.rs`,
  or in a root-level `test_*_properties` module when they need private items.
  Turn every shrunk failure into an example unit test in the owning module.
- Fuzz targets live in `fuzz/fuzz_targets/`, a separate nightly workspace. See `fuzz/README.md`.
- Mutation testing uses `cargo-mutants` with `.cargo/mutants.toml`, run through `./mutants.sh`.
- Never nest modules inside test modules.
  Every test module is a separate root-level `#[cfg(test)]` module, and none is wrapped in a parent `mod tests`.
- Tests never access a real AWS account or vault stack.
  Cross-client behavior is tested by the scripts in `tests/`, which run in `.github/workflows/integration.yml`.

## File size and cohesion

- Keep substantial reusable types in cohesive files within their owning domain.
  Small related helper types and enums may remain together without mechanically demanding one type per file.
- Around 1000 lines of non-test code is a signal to inspect whether a file mixes separate concerns,
  not a hard limit or permission for arbitrary splits or tiny single-helper files.
  When splitting, split along the concerns the file has grown into, and give each new file its own module docs.
- Avoid very small files. Fold tiny helpers into the closest topic file in the same domain.

## Shell scripts

- Keep scripts in separate files rather than embedding them in configuration files,
  so they can be syntax-highlighted, formatted with `shfmt`, and linted with `shellcheck -x`.
- Start scripts with `set -eo pipefail` and source `common.sh` for shared platform detection, logging helpers,
  `run_command` dry-run support, and repository paths.
  Use `BASH_PLATFORM` (`mac`, `windows`, or `linux`) from `common.sh` for platform checks
  unless there is a clear reason for something else.
- Never define a `main` function in a shell script.
  Handle command-line arguments in a dedicated `parse_args` function called at the top level
  before running the script's work.
- Give every option defined by a shell script both a short and a long form, and list both in its help text.
  Use `-h` / `--help` for help and `-d` / `--dryrun` for dry runs.
- Always pass `--locked` to `cargo install`, including in setup instructions and error messages.
