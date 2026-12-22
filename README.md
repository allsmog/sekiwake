<p align="center">
  <img src="assets/sekiwake-banner.png" alt="Sekiwake, a single-binary Rust CLI for security review and proof verification" width="100%">
</p>
<p align="center">
  <a href="https://github.com/allsmog/sekiwake/actions/workflows/ci.yml"><img src="https://github.com/allsmog/sekiwake/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="CHANGELOG.md#v020"><img src="https://img.shields.io/badge/Release-v0.2.0-dc234b?style=flat-square" alt="Release v0.2.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-16a085?style=flat-square" alt="License MIT"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.96%2B-e07949?style=flat-square" alt="Rust 1.96+"></a>
  <a href="#export-sarif-for-github-code-scanning"><img src="https://img.shields.io/badge/SARIF-2.1.0-0891b2?style=flat-square" alt="SARIF 2.1.0"></a>
  <a href="#verify-in-the-offline-digital-twin"><img src="https://img.shields.io/badge/Sandbox-Offline-16a085?style=flat-square" alt="Offline Sandbox"></a>
</p>

# Sekiwake

Sekiwake is a Rust CLI for security review. Trace a finding to the lines of
code that caused it, verify the behavior in a local app or offline sandbox,
then **replay the proof after a fix for $0 in model costs**.

[Quickstart](#quickstart) · [Core workflows](#core-workflows) · [Benchmarks](#benchmark-highlights) · [Safety](#safety-boundaries) · [Options](#options) · [Development](#development)

## Quickstart

Install with Rust 1.96+ from a checkout of Sekiwake. Configure
`ANTHROPIC_API_KEY` in your environment for the default model
(`claude-haiku-5-5`). For OpenAI, set `OPENAI_API_KEY` and pass
`--model` with a supported model name.

Replace `../my-app` with a repository you have permission to review.
Starting a review sends code to the selected provider and incurs model charges.

```bash
cargo install --locked --path .
sekiwake --check          # Verify local keys, Docker twin images, and CodeQL
sekiwake --demo --ui      # Try the full workbench and proof cards with zero API keys
sekiwake ../my-app        # Run a security review (requires ANTHROPIC_API_KEY or OPENAI_API_KEY)
```

The first run reviews source only. In a terminal, Sekiwake opens an interactive
view. Add `--plain` for a summary with the run ID, file paths, line numbers,
and proof status. The default limit is 300 model turns for the whole run.

## How it works

Sekiwake uses **tree-sitter AST analysis across 15 languages** to index symbols,
find callers, and rank files for review. A planner and parallel workers trace
findings through the code. Optional CodeQL data flow queries look for related
paths when the CLI and matching language pack are available locally.

<details>
<summary>Supported languages</summary>

C, C++, C#, Go, Java, JavaScript, Kotlin, PHP, Python, Ruby, Rust, Solidity,
Swift, TypeScript, and Zig.

</details>

[![Sekiwake pipeline from source indexing through parallel review, live or offline verification, and SARIF export or replay](assets/sekiwake-architecture.png)](assets/sekiwake-architecture.png)

A `source_trace` points to evidence in the code. An `executed` proof means
a verification check reproduced the behavior. Sekiwake stores runs in local
SQLite and saves SHA-256 evidence snapshots so you can see when the code on
disk has changed.

## Core Workflows

Choose one command in each example. Pass a repository to start a review, or
replace `1` with an existing run ID. `--verify-run` and `--twin-run` use the
model to verify existing findings without repeating source review.
`--replay-run` repeats saved checks against the current target **without an API key**.

### Verify a loopback HTTP app

Start an isolated copy of the app first. Sekiwake uses deterministic HTTP
proof verification. Its Rust verifier compares a probe with a control and
requires all three trials to pass, each with new random values.

```bash
sekiwake ../my-app --url http://127.0.0.1:3000
sekiwake --verify-run 1 --url http://127.0.0.1:3000
sekiwake --replay-run 1 --url http://127.0.0.1:3000
sekiwake --assert-fixed 1 --url http://127.0.0.1:3000
```

### Verify in the offline Digital Twin

Use Docker or Colima with the relevant image already installed locally.
The Digital Twin runs target code in a zero-network container. Creating a
proof still calls the model provider. Replaying a saved offline proof does not.

| Target | Verification | Default local image |
| --- | --- | --- |
| Solidity | Foundry tests against repository contracts | `sekiwake-foundry:local` |
| C/C++ | ASan/UBSan checks for a source file or project build | `sekiwake-c-asan:local` |
| Node.js | Isolated module checks | `node:24-alpine` |

Build the local C/C++ and Solidity images once from `docker/`:

```bash
docker build -f docker/Dockerfile.c-asan -t sekiwake-c-asan:local docker
docker build -f docker/Dockerfile.foundry -t sekiwake-foundry:local docker
```

Run or replay offline verification:

```bash
sekiwake ../my-app --twin
sekiwake --twin-run 1
sekiwake --replay-run 1
```

Override the C/C++ or Solidity image with `--twin-c-image` or
`--twin-foundry-image`. Without `--url`, replay selects saved offline checks.

### Connect coding agents via MCP (`--mcp`)

Run Sekiwake as a native stdio MCP server reading local SQLite directly (zero
background daemons, zero API keys needed to inspect or replay):

```bash
sekiwake --mcp
```

Coding agents (Claude Code, Codex, Cursor) can call `list_runs`,
`get_findings`, `get_evidence`, `export_sarif`, `export_markdown`,
`triage_finding`, and `replay_proof` to patch a finding and verify the fix
deterministically at **$0**.

### Export SARIF, Markdown, and HTML reports

Write SARIF 2.1.0 to standard output during a review, or export any saved run
as SARIF, GitHub-flavored Markdown, or standalone print-to-PDF HTML without a
model call:

```bash
sekiwake ../my-app --sarif > results.sarif
sekiwake --sarif-run 1 > run-1.sarif
sekiwake --markdown-run 1 > report.md
sekiwake --report-run 1 > report.html
```

### Run in GitHub Actions

Use the included reusable action for PR-diff reviews with SARIF Code Scanning
upload or `$0` fix-assertion gates:

```yaml
- uses: allsmog/sekiwake@v0.2.0
  with:
    mode: review
    diff: origin/main..HEAD
    max-cost: "0.50"
    sarif-upload: "true"
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

### Triage in the local web workbench

Run `sekiwake --ui` and open [the workbench](http://127.0.0.1:7777) to read one
finding at a time: the code, what the proof sent, what came back, and how a
normal request differed. Replay a saved proof for free, record your decision,
and export Markdown, HTML, or SARIF. Files, activity, and the graph of a run are
under Run details.
Use `sekiwake ../my-app --ui` to start a review in the background, or
`sekiwake --demo --ui` to explore with zero API keys. Set a different port with
`--port`.

## Benchmark Highlights

The [scoreboard](ROADMAP.md#scoreboard) records these December 21, 2026 runs
with `claude-haiku-5-5`. Juice Shop includes source review and live verification.
The offline benchmarks report verification costs only.

| Benchmark | Result | Time | Model cost |
| --- | --- | ---: | ---: |
| OWASP Juice Shop v17.1.1 (`v0.1.0+`) | **5/8** known flaws credited by the strict judge, **4/8** matched directly by executed proofs | ~13.8 min | ~$2.18 |
| EVMbench `2023-10-nextgen` (Foundry) | **13/15** executed proofs (86.7%), 0 false proofs | 10.5 min | $1.15 |
| SEC-bench `mruby` (project ASan/UBSan) | **2/15** executed proofs, 0 false proofs | 8.4 min | $0.43 |
| Saved proof replay | **2/2** `mruby` proofs reproduced without an API key | Unreported | **$0** |

## Safety Boundaries

- Review only authorized targets. Use disposable test data because verification
  and replay can change application state.
- `--url` accepts loopback HTTP origins only, such as `http://127.0.0.1:3000`.
  The verifier never follows redirects.
- The sandbox uses `--network none`, a read-only root filesystem, dropped
  capabilities, and no host bind mounts. If the engine or image is unavailable,
  verification is blocked and target code never runs on the host.
- The workbench binds to `127.0.0.1`. Protect the local data directory because
  saved evidence can include source code and HTTP responses.

## Options

| Flag | Effect |
| --- | --- |
| `--model <MODEL>` | Select an Anthropic `claude-*` or OpenAI `gpt-*`, `o1*`, `o3*`, or `o4*` model. No automatic provider switch. |
| `--planner-model <MODEL>` | Choose a model for threat modeling and planning. Defaults to `--model`. |
| `--goal <TEXT>` | Focus the review on a specific question. |
| `--diff <RANGE>`, `--staged` | Focus review on files changed in a git diff range or staged changes while keeping full-repo symbol resolution. |
| `--assert-fixed <RUN_ID>` | Replay saved proofs at $0 and exit 0 only if all replayed proofs are `verified_fixed`. |
| `--mcp` | Start the native stdio MCP JSON-RPC 2.0 server (zero API keys required). |
| `--check`, `--demo` | Check local environment readiness, or seed a zero-key demo run (combine with `--ui`). |
| `--markdown-run <ID>`, `--report-run <ID>` | Export a saved run as Markdown or standalone print-to-PDF HTML at $0. |
| `--limit <TURNS>` | Cap model turns across the whole run, every phase included (default `300`). 5% is held back to save results. |
| `--workers <N>` | Run 1 to 8 workers in parallel (default `4`). A planning round has at most 4 investigations, so values above 4 only speed up the sweep and verification passes. |
| `--max-cost <USD>`, `--max-tokens <N>` | Cap estimated spend or token usage, checked before every model call, with a 5% reserve to save results. Calls already running can go slightly over. `--max-cost` needs a model with a known price, so use `--max-tokens` with OpenAI models. |
| `--threat-model <MODE>` | Use `pasta` (default) or `none`. |
| `--no-sweep`, `--no-variant-analysis` | Skip the file sweep or the repository-wide search for related findings. |
| `--plain`, `--json`, `--sarif` | Choose line-oriented output, benchmark JSON, or SARIF. `--json` and `--sarif` are mutually exclusive. |
| `--data-dir <PATH>` | Override `SEKIWAKE_HOME` or the default `~/.sekiwake` directory. |

## Development

Run `./verify` with rustfmt and Clippy installed. [CI](.github/workflows/ci.yml)
uses the same script for formatting, linting all targets with warnings denied,
and running the test suite.

[Working rules](CLAUDE.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
