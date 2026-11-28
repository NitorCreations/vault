---
description: Commit message format and prefix conventions
trigger: model_decision
alwaysApply: false
---

# Commit messages

- Start with the crate, project, or area prefix, followed by a colon and a concise imperative summary.
  Examples include `rust:`, `python-pyo3:`, `go:`, `java:`, `java-2:`, `java-cli:`, `nodejs:`, `tests:`,
  `docs:`, `ci:`, `build:`, and `pre-commit:`.
  Use the directory name, not a longer package name.
- Use `cargo update` as the whole message for a plain Rust dependency refresh commit,
  and the ecosystem command with its client prefix for others, such as `python-pyo3: uv lock --upgrade`.
- Choose the most specific applicable area. Omit a prefix when none of the established areas fits naturally.
- Never use `feat:` or `chore:`, and never use scoped forms such as `feat(area):` or `refactor(area):`.
- Write the body in the semantic line break style used by the project prose.
- Keep each commit focused on one logical unit of work.
