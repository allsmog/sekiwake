# Contributing to Sekiwake

Thank you for helping improve Sekiwake. Read [CLAUDE.md](CLAUDE.md) before starting work: it documents the project architecture, scope limits, safety boundaries, and working rules.

## Prerequisites

- Rust 1.96+ (`rustup toolchain install stable --profile minimal --component rustfmt,clippy`)
- Optional: Docker or Colima with local images from `docker/` when working on offline Digital Twin verification

## Local Verification Gate

Run `./verify` before opening or updating a pull request. CI runs the same script as the single required check:

```bash
./verify
```

`./verify` executes:

1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo test`

## Pull Request Guidelines

- **Focused changes:** One change, one branch, one pull request. Aim for under 400 changed lines (larger mechanical changes should explain how they were verified).
- **Real-path tests:** Ship tests in the same change as the behavior they cover, exercising the public CLI or core interfaces and extending the existing fake model rather than adding a second one.
- **Commit messages:** Include a short body explaining what changed and why. Do not include AI attribution or em dashes.
- **Safety review:** Changes touching the sandbox, command execution, URL or path scope checks, or API key handling require line-by-line review. Keep public wording defensive ("security review", "finding", "proof").
- **No secrets:** Never commit API keys, tokens, credentials, or private target data in code, tests, or fixtures.

## Reporting Security Issues

For vulnerabilities in Sekiwake itself, use GitHub Private Security Advisories as described in [SECURITY.md](SECURITY.md) rather than a public issue.
