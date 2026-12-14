---
name: plan-workflow
description: Create or adjust implementation plans following Nitor Vault scope, commit, testing, coding guideline, and verification standards. Use whenever Plan Mode is active or when creating, updating, or refining an implementation plan.
argument-hint: "[goal or plan to adjust]"
---

# Plan implementation work

Apply these standards whenever Plan Mode is active, when authoring a new implementation plan,
or when adjusting an existing plan.
Arguments: $ARGUMENTS
Treat arguments or instructions appended to this command as the goal, scope, or plan to adjust.
If the arguments line still shows a literal `$ARGUMENTS` placeholder, use the text the user wrote after the command.

## Creating or adjusting a plan

- When creating a new plan, structure every task, test, commit, and verification step around the rules below.
- When adjusting an existing plan, preserve the requested scope and technical direction
  while adding any missing scope, commit, regression test, coding guideline, or verification steps.
- Keep plans proportional to the task complexity without omitting the required testing, commit, or verification steps.

## Scope

- Plan for the full scope the user asked for.
  Do not infer a narrower scope from the open file, the current directory, or the most recent discussion.
- All clients must stay interoperable: a secret stored by one client must be readable by every other client.
  When a task changes the stored data format, the encryption, the CloudFormation stack outputs,
  or CLI flags used by `tests/`, plan the change for every client that implements that part:
  `rust` (and through it `python-pyo3`), `go`, `nodejs`, `java`, and `java-2`.
- For such a change, plan a compatibility check that data written by each changed client
  is read correctly by the unchanged and older clients, and that existing secrets stay readable.
  Extend `tests/` and `.github/workflows/integration.yml` when the integration tests do not cover the change.
- Plan Rust library changes together with the PyO3 bindings, the `nitor_vault_rs.pyi` type stubs,
  and the Python `Vault` wrapper when the exposed API changes.
- When the user names one client, limit the plan to it unless the change affects the shared format.
- Read the agent instructions of every touched project before planning its changes:
  root `AGENTS.md` and the README of each touched client.

## Task and commit structure

- Structure each subitem or task as one or more logical, self-contained commits.
- Follow `.agents/rules/commit-messages.md` and `.agents/commands/commit.md` for commit splitting and message format.
- Use the area prefix when appropriate,
  such as `rust:`, `python-pyo3:`, `go:`, `java:`, `nodejs:`, `tests:`, `docs:`, `ci:`, or `build:`,
  and never use `feat:` or `chore:`.
- Include a concise commit body explaining what changed and why.
- Stage with explicit paths, and do not amend existing commits or push changes unless explicitly asked.

## Bugfix and shortcoming tests

- Whenever a task fixes an identified bug, issue, or shortcoming,
  plan test cases that reproduce the issue before implementing the fix.
- Confirm those tests fail against the existing behavior,
  then verify they pass after the fix to demonstrate the resolution and prevent future regressions.
- Follow the testing conventions in `AGENTS.md` and `.agents/rules/code-organization.md`.
- For Rust changes to pure logic, such as the encryption, metadata, value handling, or object names,
  plan property tests in `rust/tests/vault_property_tests.rs` alongside the example tests,
  extend or add a fuzz target in `fuzz/fuzz_targets/` when the code reads stored or user supplied data,
  and run `./mutants.sh --diff` to find changed lines that no test checks.
  Keep such logic in functions that need no AWS call, so these tests can reach it.
- Do not plan implementation-specific expected values or widened tolerances to make divergent results pass.
  When a fix changes fixtures or expected output, regenerate only the affected entries.

## Per-task lightweight verification

- Require lightweight, targeted checks and tests for each task and commit
  rather than deferring all validation to the end.
- Prefer fast scoped checks for the affected area,
  such as `cargo test -p nitor-vault`, `uv run ruff check .` and `uv run ty check` in `python-pyo3/`,
  `go build ./...` in `go/`, `pnpm build` in `nodejs/`, or `mvn -B verify -pl <module> -am`.
- Require running the repository pre-commit hooks (`prek` or `pre-commit`, configured in `.pre-commit-config.yaml`)
  for each commit.

## Coding guidelines

Plan for the repository's organization, style, and documentation conventions from the start
rather than deferring cleanup to the end:

- **Structure and boundaries**: keep vault logic in the `rust/` library and the CLI in `main.rs` and `cli.rs`,
  keep each other client self-contained, and follow `.agents/rules/code-organization.md`,
  including the Rust item order.
- **Style and APIs**: respect the workspace Clippy lints in the root `Cargo.toml`,
  which deny `pedantic`, `nursery`, and the panic-related restriction lints such as `unwrap_used` and `indexing_slicing`,
  typed `thiserror` errors in the library, and compatible CLI flags and environment variables across clients.
- **Security**: never log secrets or plaintext data keys, and never run tests against a real vault stack.
- **Docs, comments, and config**: current-state comments, semantic line breaks,
  and README usage updates when CLI options or library APIs change.
- **Guideline check for larger edits**: when a task adds modules, changes public APIs, or refactors existing code,
  include a lightweight guideline pass over the changed files matching `.agents/commands/guidelines-review.md`,
  using `AGENTS.md`, `.agents/rules/code-organization.md`, and `.agents/rules/comments.md` as authority.

## Final full verification

- Always include a final task after all implementation items are complete to run the full applicable checks,
  tests, builds, and lints, following `.agents/commands/all-checks.md`.
- Require fixing any findings, warnings, formatting issues, or test failures surfaced by the full run before finishing.

## Plan checklist

Before presenting or updating a plan, verify that it covers:

- [ ] The full requested scope, with compatibility checks across every client that shares the changed behavior
- [ ] Each subitem or task maps to one or more logical commits with area prefixes and a concise commit body
- [ ] Every bugfix or shortcoming task writes reproducing tests first, then verifies the fix and prevents regression
- [ ] Each task includes targeted lightweight checks, tests, and pre-commit hooks
- [ ] Implementation tasks explicitly adhere to repository coding and documentation guidelines
- [ ] A final task runs the full applicable checks, tests, builds, and lints and fixes any findings or errors
