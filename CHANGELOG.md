# Changelog

Each release gets an entry a user can read: what changed for them and why.

## v0.1.0

First tagged release of Sekiwake, a single-binary Rust security review tool with
embedded SQLite storage and code-grounded proof verification.

### Security Review Engine
- **One-command review:** Run `sekiwake <repo>` with a single provider API key
  (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`). Keys are checked before creating
  state and providers never fall back silently.
- **Planner and parallel workers:** PASTA threat modeling, semantic duplicate
  intent filtering, parallel worker rounds, single-shot sweep, and repo-wide
  variant analysis via embedded `ast-grep` (plus auto-detected CodeQL taint
  queries when installed).
- **15-language embedded `tree-sitter` navigation:** Fast symbol definitions,
  caller lookups, structural file ranking, and `.gitmodules`/codegen filtering.
- **Cost and context guardrails:** Hard `--max-tokens` and `--max-cost` caps
  with wrap-up reserve, tool-output spilling to disk with confined `read_spill`,
  and immutable SHA-256 evidence blobs with live on-disk staleness checks.

### Proof Verification
- **Live loopback verification (`--url`, `--verify-run`):** Promotes HTTP
  findings from `source_trace` to `executed` using pure-Rust 3/3 fresh-nonce
  differential oracles through a strict loopback-only gate that never follows
  redirects and redacts credentials.
- **Zero-cost deterministic replay (`--replay-run`):** Replays persisted
  declarative `ProofSpec` bundles (live `--url`) and offline Digital Twin
  harnesses (`--twin`: Foundry, C/ASan, Node) with no LLM calls and no API key.
- **Offline Digital Twin sandbox (`--twin`, `--twin-run`):** Runs C/C++ ASan
  harnesses, Foundry Solidity tests, and isolated Node module checks inside
  hardened `--network none --read-only --cap-drop ALL` containers staged via
  tar-over-stdin with symlinks stripped and zero host bind mounts.

### Interfaces and Export
- **SARIF 2.1.0 export (`--sarif`, `--sarif-run`, UI button):** Emits standard
  SARIF 2.1.0 JSON with deduplicated rules, code snippets, fingerprints, proof
  metadata, and accepted suppressions for `false_positive` findings.
- **Local web workbench (`--ui`):** Localhost-only (`127.0.0.1`) UI with CSRF
  header guards, finding triage, live policy gate, blindspot coverage explorer,
  on-disk retesting, read-only `/btw` snapshot Q&A, and one-click SARIF download.
- **Interactive TUI and plain/JSON modes:** Default `ratatui` terminal view
  with `--plain` and `--json` (structured benchmark JSON) alternatives.
