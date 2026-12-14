---
name: update-deps
description: Update Nitor Vault dependencies, then adapt the code to their release notes.
argument-hint: "[dependency|all] [version] [check-only]"
---

# Update dependencies

Move the project to newer dependency releases and adapt the code to what changed.
Arguments: $ARGUMENTS
Treat arguments or instructions appended to this command as the dependency, target version, and options.
If the arguments line still shows a literal `$ARGUMENTS` placeholder, use the text the user wrote after the command.
Without a dependency, or with `all`, refresh every dependency in every client.
A client directory name such as `rust` or `nodejs` limits the update to that client.
A named dependency with a version such as `1.2.0` or `v1.2.0` selects that release.
A named dependency without a version selects its latest release.
`check-only` reports the available updates, the breaking changes, and the code they touch, without editing anything.

- Rust: `rust/Cargo.toml`, `python-pyo3/Cargo.toml`, and the workspace `Cargo.lock` at the repository root,
  plus `rust-version` in the root `Cargo.toml` when a dependency raises the minimum toolchain.
  The `aws-sdk-*` crates and `aws-config` are released together and should move together.
- Python: `python-pyo3/pyproject.toml` and `python-pyo3/uv.lock`,
  including the maturin version, which `.github/workflows/python-wheel.yml` and `integration.yml` also pin.
- Go: `go/go.mod` and `go/go.sum`.
- Node.js: `nodejs/package.json` and `nodejs/pnpm-lock.yaml`.
  The root `package.json` and `yarn.lock` only wrap the `nodejs/` package and hold no dependencies of their own.
- Java: the module `pom.xml` files (`java/`, `java-2/`, `java-cli/`) and the root `pom.xml` for plugins.
- GitHub Actions versions in `.github/workflows/` and hook revisions in `.pre-commit-config.yaml`.

Dependabot (`.github/dependabot.yml`) opens grouped update pull requests for Cargo, Go, npm, and GitHub Actions,
so check for open Dependabot pull requests that already cover the requested update.

## Find the releases

1. Read the current versions from the manifests.
2. List the available releases, for example with `cargo outdated`, `cargo search`, `uv tree --outdated`,
   `pnpm outdated`, `go list -m -u all`, `mvn versions:display-dependency-updates`,
   `gh release list -R <owner>/<repo>`, or the package registry.
   Stop and report if nothing newer than the current versions exists.
3. For each dependency with a major or otherwise breaking update, and for any named dependency,
   read the full notes of every release after the current one up to the target, not only the latest,
   because breaking changes accumulate across skipped releases.
4. Collect the breaking changes, deprecations, renamed or removed APIs, changed default features,
   and new minimum toolchain versions.

## Update the pins and lockfiles

1. Rust: set any named dependency to the target as a full `major.minor.patch` version in the crate `Cargo.toml`,
   run `cargo upgrade -i` from the repository root for all dependencies
   (`-i` is `--incompatible`, which also takes semver-breaking releases;
   requires `cargo install --locked cargo-edit`),
   then `cargo update` to refresh `Cargo.lock`.
   Keep the `pyo3` version compatible with the maturin version used for the wheels.
   The `fuzz/` crate is a separate workspace: run `cargo upgrade -i` and `cargo update` there as well,
   and check that `cargo +nightly fuzz build` still works.
2. Python: in `python-pyo3/`, run `uv lock --upgrade` (or `uv lock --upgrade-package <name>`),
   then `uv sync --all-extras`.
3. Go: in `go/`, run `go get -u ./...` (or `go get <module>@<version>`), then `go mod tidy` and `go mod verify`.
4. Node.js: in `nodejs/`, run `pnpm update --latest` (or `pnpm update <name>@<version>`).
5. Java: edit the versions in the module `pom.xml` files.

Summarize the results for the user:
list every dependency that changed version, and flag any major bump for review.

## Adapt the code

1. Build everything the update touches (`cargo build --workspace`, `uv run maturin develop` in `python-pyo3/`,
   `go build ./...`, `pnpm build`, or `mvn -B verify`).
   Fix each compile error at its cause, following the migration advice in the release notes.
2. Search the code for every API that the notes list as changed, removed, or renamed,
   because not every break is a compile error.
   Behavior changes in defaults, parsing, error types, and I/O can alter how the program or its tests behave.
3. Look for improvements the notes make possible, and apply the small ones that are clearly better:
   a new API that replaces a local workaround, a bug fix that makes a workaround unnecessary,
   or a new option that matches an existing custom implementation.
   List larger or debatable improvements for the user instead of doing them.
   Do not change user-visible behavior without asking, and report any such change the update forces.
4. Keep `AGENTS.md` and the READMEs accurate if the update changes what they state.
   Write them as current state, not as a changelog.

## Verify

1. Run the formatter, linter, and tests for every affected area, following `.agents/commands/all-checks.md`.
   Treat changes in cryptography, AWS SDK, or serialization dependencies as possible data format changes,
   and confirm that the stored objects stay compatible with the other clients.
2. Do not widen tolerances or edit expectations to make a test pass.
   A failing test after the update is either a real regression or a deliberate upstream change:
   find out which, and report it.

## Report

Do not commit unless the user asks.
When committing, follow `.agents/rules/commit-messages.md`:
a plain lockfile refresh uses the dependency refresh message, and code adaptations get their own area-prefixed commits.
Summarize:

- the old and new versions of each changed dependency, with major bumps called out,
- each code change and the release note that required it,
- improvements applied and improvements left for the user to decide,
- the verification that ran and its results, and anything that could not run.
