# Changelog

Each release gets an entry a user can read: what changed for them and why.

## v0.2.0

Closed-loop fix verification, native MCP server, interactive proof showcase UI,
PR-diff scoping, and verifiable GitHub Actions distribution.

### Closed-Loop Verification & MCP Integration
- **Native MCP stdio server (`sekiwake --mcp`):** Zero-daemon JSON-RPC 2.0
  server over stdin/stdout reading local SQLite directly. Exposes 7 tools
  (`list_runs`, `get_findings`, `get_evidence`, `export_sarif`,
  `export_markdown`, `replay_proof`, `triage_finding`) so coding agents can
  inspect findings, patch code, and verify fixes at $0.
- **`verified_fixed` verdict (`--assert-fixed <RUN_ID>`):** Deterministic $0
  replay now distinguishes a clean fix from an environment failure, marking
  findings `verified_fixed` when the negative control passes and the trigger no
  longer fires across HTTP, Foundry, C/C++ ASan/UBSan, and Node twins.
- **Zero-key first-60-seconds onboarding (`--demo`, `--check`, smart key hints):**
  Seed an instant local demo run (`sekiwake --demo --ui`) with zero API keys,
  inspect local readiness via `--check`, and receive actionable hints if an
  alternate provider key is set (without silent fallback).

### Workbench UI, TUI & Shareable Reports
- **Executed Proof Showcase Cards in `--ui`:** Side-by-side redacted HTTP
  Request/Response panes with Copy as `curl`, colorized Digital Twin terminal
  proof cards (`--network none`), line-numbered highlighted code slices, and
  split **Replay Proof ($0)** vs **LLM Retest** controls.
- **Zero-dependency SVG Proof-Chain Graph:** Layered DAG
  (`Goal -> Intent -> Fact -> Finding`) from `exploration_edges` with pan/zoom,
  node inspector, and highlighted executed proof paths.
- **Preflight bar, `Cmd+K` palette & Markdown/HTML reports:** Export shareable
  reports via `--markdown-run <ID>`, `--report-run <ID>`, or the in-app
  **Report** tab (with print-to-PDF CSS and automatic `false_positive`
  exclusion).
- **Ratatui TUI telemetry upgrade:** Live `$` estimated spend, cache-hit %,
  `1:Findings` / `2:Activity` tabs, and scrollable finding details.

### Team Workflows & Release Pipeline
- **PR-diff scoping (`--diff <RANGE>`, `--staged`):** Focus reviews on changed
  files while preserving full-repo `tree-sitter` symbol and caller resolution.
- **Repo-local rules & domain playbooks:** Auto-load `.sekiwake/rules.md` and
  five on-demand security review playbooks (`api-authz`, `smart-contract`,
  `c-memory`, `web-injection`, `ai-app`).
- **GitHub Action & verifiable releases:** Added reusable `action.yml`,
  `.github/workflows/release.yml` (multi-platform binaries, `SHA256SUMS`,
  Sigstore build provenance, and multi-arch GHCR Digital Twin images),
  `docker/` build files, `SECURITY.md`, and `CONTRIBUTING.md`.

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
