## Summary

- What changed:
- Why:

## Verification

- [ ] `./verify` passes locally (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`)
- [ ] Tests cover the new or changed behavior through the public path

## Scope and Safety Checklist

- [ ] Change is focused on a single branch and aligns with [CLAUDE.md](CLAUDE.md) (aim under 400 changed lines; if larger and mechanical, describe how it was checked above)
- [ ] No API keys, tokens, credentials, or private target data are included in code, fixtures, or logs
- [ ] Public wording stays defensive (no offensive framing)
- [ ] If this PR touches the sandbox, command execution, URL/path scope checks, or key handling, those changes are explicitly called out above for line-by-line review
