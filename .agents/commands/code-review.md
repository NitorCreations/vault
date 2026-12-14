---
name: code-review
description: Review Nitor Vault correctness, safety, architecture, and tests, optionally limited to a subproject.
argument-hint: "[all|rust|python-pyo3|go|java|java-2|java-cli|nodejs|tests] [changes|base=<ref>] [focus]"
---

# Review the project

Perform an evidence-based code review.
Do not modify code unless the user explicitly requests fixes.
Arguments: $ARGUMENTS
Treat arguments or instructions appended to this command as scope, review target, and focus.
If the arguments line still shows a literal `$ARGUMENTS` placeholder, use the text the user wrote after the command.

## Select scope and target

Default to reviewing the current first-party code across the whole repository, not just the latest diff.
Do not infer a narrower scope from an open file, current directory, or recent conversation about one area.
Accept these scope selectors, case-insensitively:

- `all`, or no selector: the entire repository.
- `rust`: `rust/` and the root Cargo workspace.
- `python-pyo3`: `python-pyo3/`, both the PyO3 extension crate and the Python package.
- `go`: `go/`.
- `java`, `java-2`, or `java-cli`: that Maven module.
- `nodejs`: `nodejs/`.
- `tests`: `tests/`, `nitor-vault-integration-testing/`, and `.github/workflows/integration.yml`.

Shared support is in scope only where it affects the selected area.
Read callers, consumers, and counterpart implementations as needed to establish behavior,
but do not turn a limited review into an unrelated audit of the rest of the repository.
Exclude generated files, vendored code, and build outputs from routine review,
such as `target/`, `nodejs/dist/`, built `rust/vault` and `go/vault` binaries, lockfiles,
and the generated `go/cli/version.go`.
Review generator configuration and dependency manifests when relevant.

An explicit file or directory further narrows the selected scope.
`changes` selects staged, unstaged, and non-ignored untracked changes relative to `HEAD`.
`base=<ref>` selects branch changes from the merge base of that ref and `HEAD`, plus local changes.
Resolve the named ref without changing branches or fetching unless permitted.
If an explicitly requested ref is missing, ask rather than guessing a different comparison.
For either diff mode, read the full affected functions and callers and report issues introduced by the selected changes.
A clean diff is an empty change review, not permission to silently switch to a whole-project audit.
Do not interpolate arbitrary command arguments into shell commands.

## Load project guidance

1. Read root `AGENTS.md`, `README.md`, and record `git status --short`.
2. Read the READMEs, nested `AGENTS.md` files, and rules for the selected scopes:
   - The client's `README.md` and manifest (`rust/Cargo.toml`, `python-pyo3/pyproject.toml`, `go/go.mod`,
     the module `pom.xml`, or `nodejs/package.json`).
   - The other clients' code for the same operation when judging data format compatibility.
   - Applicable `.agents/rules/` files (`code-organization.md`, `comments.md`).
3. When a skill exists for a framework or domain in the selected scope, load it before judging that code.

Use repository instructions as the authority, not personal style preferences.
A focused style-and-organization cleanup belongs in `.agents/commands/guidelines-review.md`.
Do not invoke specialized Bugbot or security-review agents unless the user explicitly requests that kind of review.

## Review workflow

1. State the interpreted scope, target, and any requested focus before investigating.
   Map the selected domains and their tests so a default whole-project review does not become a diff-only review.
2. Inspect implementation, call sites, ownership, invariants, error paths, and the tests that establish the contract.
   Prioritize risky boundaries over mechanically reading repetitive or generated code.
3. Where useful, split independent domains among read-only reviewers with explicit scope and shared contracts.
   Reconcile findings centrally.
   Do not duplicate reports or let reviewers edit the working tree.
4. Validate each candidate finding against the actual API, platform behavior, and existing tests.
   Look for a concrete triggering input or sequence, then trace it to an observable failure.
   Run a focused existing test or a safe scratch reproduction where practical.
   Distinguish confirmed defects from hypotheses.
   Drop speculative findings instead of padding the report.
5. Run only checks needed to substantiate findings, using non-autofixing modes and isolated test runners.
   Read `.agents/commands/all-checks.md` for verification commands, but do not run the complete suite by default.
   Missing tools or unavailable platform coverage must be reported as limits, not converted into code defects.

### Project-specific checklist

- **Cross-client data format**: object names (`.key`, `.aesgcm.encrypted`, `.meta`), metadata JSON fields,
  base64 encodings, AES-GCM nonce and additional authenticated data, and KMS data key handling
  must match the other clients, so secrets written by one client stay readable by all of them.
- **Cryptography and secret handling**: random nonces from a secure source, no reuse of data keys or nonces,
  no secrets in logs, error messages, or debug output, and authenticated decryption failures surfaced as errors.
- **AWS error handling**: missing keys, missing or outdated CloudFormation stacks, permission errors,
  region and profile resolution, and partial failures when storing or deleting the three objects of a secret.
- **CLI contract**: flags, aliases, environment variables, exit codes, and quiet output must stay compatible
  with the integration scripts in `tests/` and the other clients' CLIs.
- **Python bindings**: the PyO3 module in `python-pyo3/src/lib.rs`, the type stubs in
  `python-pyo3/python/n_vault/nitor_vault_rs.pyi`, and the `Vault` wrapper must stay in sync.
- **Error handling in production code**: no `unwrap`, `expect`, indexing, unchecked arithmetic, panics,
  or unchecked exceptions on user input, stored objects, or AWS responses.
  Stored metadata and ciphertext come from a shared bucket, so malformed objects must surface as errors.
  Check that every Rust `#[allow]` or `#[expect]` has a reason that still holds.
- **Tests and isolation**: tests never touch a real AWS account or vault stack.
  Changes to `rust/src/crypto.rs`, `rust/src/value.rs`, or object naming need matching property tests
  in `rust/tests/vault_property_tests.rs`, and fuzz target updates in `fuzz/` when they read new stored data.
- **Architecture and guideline violations**:
  report violations when they create a concrete maintenance, safety, or dependency problem.
  Keep cosmetic preferences and broad speculative refactors out of the defect list.

## Report

Put actionable findings first, ordered by severity.
For each finding, give a concise title, repository-relative file and precise line range,
the triggering conditions, the observable consequence, and the evidence or reproduction.
Use priorities consistently: P0 for a release-blocking critical failure, P1 for a high-impact defect,
P2 for a normal defect, and P3 for a low-impact actionable issue.
Do not assign a high priority without explaining the impact and reach.

Then summarize the areas inspected, checks actually run, and remaining coverage gaps or open questions.
If there are no confirmed findings, say so explicitly and still state the review limits.
Do not imply the repository is bug-free, every platform was tested, or the whole scope was reviewed
when only a subset was inspected.
Verify that the review left existing work unchanged.
