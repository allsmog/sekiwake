# Changelog

Each release gets an entry a user can read: what changed for them and why.

## Unreleased

- **Choose where follow-up questions and code go.** `sekiwake ui` now searches
  saved runs locally. Pass `--profile` or `--model` to enable model calls for
  questions, rechecks and file reviews. A saved model name alone never selects
  a provider.
- **Keep custom prices when checking a saved run.** Standalone verification uses
  the selected rates and checks every configured fallback before accepting a
  cost limit. The workbench shows the saved run estimate and step token counts.
  It no longer guesses a price for each step.
- **A review that stopped early can go on.** Run the same command with `--continue`
  after Ctrl-C, a crash, a shutdown, a provider outage, or a limit. Finished checks, files
  already read, and findings stay, and only the rest is done. Work that was cut off starts
  over: at most the checks and requests that were running, and always the search for
  related findings. Files that changed since are read again. `--limit`, `--max-cost`, and
  `--max-tokens` count from there, and the totals show the whole run. Runs of earlier
  releases cannot go on.
- **Suspected bugs are saved as soon as the sweep finds them.** Before, a run that
  stopped during the sweep lost every suspect that was not checked yet, although their
  code counted as read.
- **The sweep no longer stalls on a model call that never answers.** The sweep and the
  search for related findings give up on a call after 30 minutes. The run goes on and
  counts the call as one without reported usage.
- **An answer that cannot be read is reported.** The search for related findings took
  such an answer for "nothing found". Now the run says so and ends as incomplete.
- **The missing-guard comparison is gone.** It looked for the one route handler of a
  folder that lacks a check. In 30 reviews of one app it found only four different real
  weaknesses that no other step had suspected, and each request of the sweep had to list
  its handlers for it. Without it a review of that app found as much for about 16% less.
- **Checking a suspected bug costs a third to a bit more than half of what it did.** One
  model call gets up to eight suspects with their code. On Juice Shop this keeps as many
  real bugs and lets no more wrong ones through. Up to 200 suspects of the sweep are
  checked, up from 40, and `sekiwake ui` shows why a check ruled one out.
- **The checks also read the places that call the code.** On Juice Shop this stopped
  about a quarter of the wrong findings that still got through. On a smaller contract
  project the new checks lost one or two real bugs a run.
- **A review now reads far more of your code.** The sweep sends up to 64 requests
  with up to 24 KB of code each. A request holds up to five files, or up to twelve when
  five would leave files out. Before, a review of an app with 283 code files read 68 of
  them in full. Now it reads 272. The other 11 hold settings, constants, and one function
  of a single line. A project with more than about 750 code files or 1 MB of code is
  still read in part, and the run says how many files were left out. Tests and HTML
  templates are still not swept.
- **On a larger project the model chooses what to read first.** It rates the files by path
  and function names, then the functions of the best files, and the sweep starts with the
  best rated code. Before, it started with the files that have the most functions and
  calls. In tests with a small model that is not the default one, the sweep of four large
  projects found 160 real weaknesses instead of 44, for about 1.6 times the price.
  A review of changes keeps the usual order.
- **Expect more findings and a higher cost on larger projects.** On that app, with
  another small model, a review found about 91 real weaknesses instead of 36, for about
  $0.16 instead of $0.10 at Claude Haiku 5.5 prices. The default model takes more turns
  and will cost more. Almost a third of the weaknesses it reported there were not real, so
  read the findings before you act. On a project with 79 code files it cost about the same
  as v0.3.0 and found as many real ones, about 17. More than half of what it reported
  there was not real.
- **`--limit 90` makes a cheaper review.** On the app with 283 code files it found about
  91 real weaknesses for about $0.14, as many as with the default limit. It read the same
  files, up to twelve in a request. It can end as incomplete, because the search for
  related findings comes last.
- **A small limit goes to what matters most.** The sweep leaves a third of what is left
  of the limit for the checks. When it has to hold files back, the run ends as
  incomplete and names the flag that ended it.
- **Proof steps and the search for related findings start with the most severe
  findings.** `sekiwake verify` also prints out of how many, for example `attempted: 20
  of 22`.
- **Pause (`p`) also works during the sweep.** Requests that are already out still
  finish.
- **"Ask about this run" in `sekiwake ui` starts with the findings your question names,**
  by number (`#12`) or by the path of their file.

## v0.4.0

Released on 2026-12-22.

Model profiles with local OpenAI-compatible endpoints and explicit failover,
allowlisted HTTPS staging verification with encrypted auth profiles, live run
steering, active MCP tools, CI severity gates, and Windows/Homebrew/SBOM
release packaging, plus the v0.3.1 security hardening fixes.

### Security hardening (v0.3.1 fixes)
- **Proof file confinement:** `RepoFile`, `second_file`, and `populate_jwt_session`
  only read non-symlink indexed repository files, blocking `.env`, `.git/`, and
  ignored files even inside the target directory.
- **CodeQL private staging:** Local CodeQL databases stage only indexed source
  files in owner-only (`0o700`) temporary directories instead of passing the
  raw repository root.
- **Target gate and framing hardening:** Outbound HTTP probes reject framing
  and host header overrides (`Host`, `Content-Length`, `Transfer-Encoding`,
  `Connection`, `Proxy-Connection`, `TE`), deny link-local, CGNAT, ULA, NAT64,
  IPv4-mapped, and metadata IPs, and untrusted-data framing neutralizes
  tab/newline/CR tag variants.
- **Web workbench and SQLite hardening:** `sekiwake ui` requires a per-launch
  `X-Sekiwake-Token` session token plus origin checks on mutating requests,
  caps `/btw` side questions at 8 turns, and delegates Markdown/HTML report
  generation to the core report engine. SQLite enables `busy_timeout = 5000`
  and applies `0o600` permissions to `-wal` and `-shm` sidecar files on Unix.

### Model profiles, local models, and pricing
- Added `~/.sekiwake/config.toml` (`SEKIWAKE_CONFIG` override) and `--profile <NAME>`
  supporting Anthropic, OpenAI, and OpenAI-compatible local endpoints (such as
  keyless loopback Ollama), operator-configured `fallback` chains for transient
  errors, and custom per-million-token pricing.
- Added built-in pricing for current OpenAI models so `--max-cost` works across
  Anthropic, OpenAI, and custom-priced profiles.
- Updated `sekiwake check` to display configured model profile health, Digital
  Twin GHCR/local-fallback readiness, and saved auth profile counts.

### Staging verification and encrypted auth profiles
- Added repeatable `--allow-host <HOST>` on review, `verify`, `replay`,
  `open`, and `ui` to permit authorized non-loopback and `https://` targets
  with pinned resolved socket addresses and verified `rustls` TLS/SNI.
- Added `sekiwake auth-profile set|list|delete` and `--auth-profile <NAME>` to
  store role headers and cookies encrypted at rest with AES-256-GCM (optional
  `SEKIWAKE_AUTH_PASSPHRASE` PBKDF2-HMAC-SHA256; without it the key is a file
  beside the profiles) and preload them into the
  opaque credential vault.

### Live steering and active MCP tools
- Added live worker visibility and steering controls: pause/resume (`p`), send
  operator steering guidance (`s`), and cancel an active worker (`x`) in the
  terminal UI or via the Live Control bar and `/api/live/*` endpoints in
  `sekiwake ui`.
- Added active MCP tools `review_changes` (diff-scoped security review) and
  `verify_finding` (`$0` replay or on-demand live/twin verification) to
  `sekiwake mcp`. Agents reach only loopback unless you start the server with
  `--allow-host <HOST>`.

### CI gates and distribution
- Added `--fail-on <SEVERITY>` (`critical`, `high`, `medium`, `low`, `info`) to
  `sekiwake <repo>` and `sekiwake verify`, printing full output/SARIF before
  returning a non-zero exit status on matching findings.
- Updated `action.yml` with `fail-on`, `allow-host`, and `profile` inputs,
  uploading SARIF to GitHub Code Scanning before failing the workflow step.
- Updated default Digital Twin images to multi-arch GHCR images
  (`ghcr.io/allsmog/sekiwake-c-asan:latest`,
  `ghcr.io/allsmog/sekiwake-foundry:latest`) with automatic fallback to local
  `:local` images when present.
- Added Windows (`x86_64-pc-windows-msvc`) release archives, deterministic
  CycloneDX 1.5 JSON SBOM generation, and Homebrew formula generation
  (`sekiwake.rb`) to the release workflow.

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
