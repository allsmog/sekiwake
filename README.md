<p align="center">
  <img src="assets/sekiwake-banner.png" alt="Sekiwake, a single-binary Rust CLI for security review and proof verification" width="100%">
</p>
<p align="center">
  <a href="https://github.com/allsmog/sekiwake/actions/workflows/ci.yml"><img src="https://github.com/allsmog/sekiwake/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="CHANGELOG.md#v010"><img src="https://img.shields.io/badge/Release-v0.1.0-dc234b?style=flat-square" alt="Release v0.1.0"></a>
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
sekiwake ../my-app
```

The first run reviews source only. In a terminal, Sekiwake opens an interactive
view. Add `--plain` for a summary with the run ID, file paths, line numbers,
and proof status. The default limit is 60 turns across the planner and workers.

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
requires all three trials to pass, each with a fresh nonce.

```bash
sekiwake ../my-app --url http://127.0.0.1:3000
sekiwake --verify-run 1 --url http://127.0.0.1:3000
sekiwake --replay-run 1 --url http://127.0.0.1:3000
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

### Export SARIF for GitHub Code Scanning

Write SARIF 2.1.0 to standard output during a review or export a saved run
without a model call. The report includes proof level, verification status,
staleness on disk, and suppressions for findings marked `false_positive`.

```bash
sekiwake ../my-app --sarif > results.sarif
sekiwake --sarif-run 1 > run-1.sarif
```

### Triage in the local web workbench

Run `sekiwake --ui` and open [the workbench](http://127.0.0.1:7777) to browse
saved runs, inspect evidence, mark findings as confirmed or fixed, and download
SARIF. Use `sekiwake ../my-app --ui` to start a review in the background.
Set a different port with `--port`.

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
| `--limit <TURNS>` | Set the shared turn limit (default `60`). |
| `--workers <N>` | Run 1 to 8 workers per round (default `4`). |
| `--max-cost <USD>`, `--max-tokens <N>` | Limit estimated spend or token usage with a 5% wrap-up reserve. |
| `--threat-model <MODE>` | Use `pasta` (default) or `none`. |
| `--no-sweep`, `--no-variant-analysis` | Skip the file sweep or the repository-wide search for related findings. |
| `--plain`, `--json`, `--sarif` | Choose line-oriented output, benchmark JSON, or SARIF. `--json` and `--sarif` are mutually exclusive. |
| `--data-dir <PATH>` | Override `SEKIWAKE_HOME` or the default `~/.sekiwake` directory. |

## Development

Run `./verify` with rustfmt and Clippy installed. [CI](.github/workflows/ci.yml)
uses the same script for formatting, linting all targets with warnings denied,
and running the test suite.

[Working rules](CLAUDE.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
