# Changelog

Each release gets an entry a user can read: what changed for them and why.

## Unreleased

### A review now reads far more of your code
- **The sweep sends up to 400 pieces of code, up from 48.** Before, a review of an
  app with 283 code files left about 200 of them unread. Now it reads all but 11,
  which are settings and data files. HTML templates are still not swept.
- **Up to 160 suspected bugs from the sweep are checked, up from 40.**
- **The default `--limit` is 600 turns, up from 300.** Extra planning rounds now
  start above 600.
- **Expect larger projects to cost and take more.** In our test on that app a
  review used almost three times the tokens, took twice as long, and reported more
  than twice as many findings. Small projects change less. Set `--max-cost` to cap
  spending, or a lower `--limit`.

## v0.3.0

Released on 2026-12-21.

Sekiwake is now a command line tool with short commands and a new terminal
view. Proofs and fix checks are stricter, and secrets are better protected.

### Read this first if you used v0.2.0
- **Do not rely on `verified_fixed` from v0.2.0.** It could report a live bug as
  fixed, for example when the data of the app had changed or a feature was
  broken. Replay those runs again with this version.
- **Commands replace the mode flags.** `--replay-run 1` is now
  `sekiwake replay 1`, and `--ui` is `sekiwake ui`. An old flag prints the new
  command.
- **Update the GitHub Action to `allsmog/sekiwake@v0.3.0`.** The v0.2.0 action
  installs the latest release and uses the old flags, so its replay mode stops
  working.
- **The default `--limit` is 300 turns**, up from 60. The limit now covers every
  step of a run. Set `--max-cost` to cap spending.
- **Costs of Claude Haiku 5.5 were shown ten times too high.**

### Commands and install
- New commands: `open`, `runs`, `verify`, `replay`, `report`, `ui`, `mcp`,
  `check`, and `demo`. `sekiwake <repo>` still starts a review.
- `install.sh` downloads a release, checks its SHA-256, and installs it without
  sudo.
- Releases are built for Linux and macOS, on Intel and ARM.

### Terminal view and web page
- The terminal view shows each finding with its code and proof. Replay a proof,
  record a decision, copy a finding, or open the file in your editor.
- `sekiwake open` shows saved runs in the same view.
- Closing the terminal window stops the review, so it no longer spends money.
- The web page is redesigned, works in light and dark, and can no longer run
  script from a hostile file name.
- `sekiwake ui --url` is used for replays. It was ignored before.

### Proofs and fix checks
- Each proof says what it showed. A proof that ran does not mean that the
  behavior is a bug: a person still decides.
- A fix check needs the saved proof to stop working and the normal behavior to
  keep working. When it cannot tell, it says so and why.
- Every saved proof of a finding is checked, and a replay never changes the
  status of a finding.
- Offline proofs must depend on the code of the finding.
- Some fixes stay undecided. Some proofs saved by v0.2.0 cannot show a fix.

### Runs, cost, and coverage
- A run ends as completed, partial, or failed, with the reason. A run whose
  process died is marked stopped.
- A provider error while a finding is being proved makes the run partial.
- Usage is saved during the run, and `--max-cost` covers every model call.
- OpenAI models have no price table yet, so `--max-cost` refuses them. Use
  `--max-tokens`.
- Reports show how many lines were read and which files were skipped.
- Findings merge only within the same function. Others are marked as possible
  duplicates.

### Secrets
- Ignored files, your own git excludes, and common secret files such as an
  untracked `.env` stay out of the review.
- A committed secret file that was edited or copied since git recorded it also
  stays out.
- Secrets in requests, responses, logs, and reports are masked. Masking cannot
  catch every format, so treat the data folder as private.
- Only you can open the folders that hold saved code and responses.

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
