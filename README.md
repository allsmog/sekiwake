<p align="center">
  <img src="assets/sekiwake-banner.png" alt="Sekiwake, a single-binary Rust CLI for security review and proof verification" width="100%">
</p>
<p align="center">
  <a href="https://github.com/allsmog/sekiwake/actions/workflows/ci.yml"><img src="https://github.com/allsmog/sekiwake/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="CHANGELOG.md#v040"><img src="https://img.shields.io/badge/Release-v0.4.0-dc234b?style=flat-square" alt="Release v0.4.0"></a>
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

```bash
curl -fsSL https://raw.githubusercontent.com/allsmog/sekiwake/main/install.sh | sh
sekiwake demo             # Save a sample run and look around: free, no API key
sekiwake ../my-app        # Review a repository: paid, needs an API key
```

The installer supports macOS and Linux (glibc 2.31 or newer). It checks the
download against the release checksums and puts one program in `~/.local/bin`.
Run it again to upgrade. Set `SEKIWAKE_INSTALL_DIR` to use another folder, or
`SEKIWAKE_VERSION` to pick a release. Releases also publish Windows binaries
(`x86_64-pc-windows-msvc` `.zip`), a Homebrew formula (`sekiwake.rb`), a
CycloneDX 1.5 JSON SBOM (`sekiwake-<tag>.cdx.json`), and Sigstore provenance
attestations. With Rust 1.96+ you can build from source instead:

```bash
cargo install --locked --git https://github.com/allsmog/sekiwake
```

Before a review, set `ANTHROPIC_API_KEY` in your environment for the default
model (`claude-haiku-5-5`). For OpenAI, set `OPENAI_API_KEY` and pass `--model`
with a supported model name. For saved profiles, local Ollama models, or
operator-configured failover, add `~/.sekiwake/config.toml` and pass
`--profile <name>`. `sekiwake check` shows what is ready.

Replace `../my-app` with a repository you have permission to review.
Starting a review sends code to the selected provider and incurs model charges.

The first run reviews source only. In a terminal, Sekiwake opens an interactive
view where you can inspect active workers, pause (`p`), send steering guidance
(`s`), or cancel a worker (`x`). Add `--plain` for a summary with the run ID,
file paths, line numbers, and proof status. The default limit is 300 model turns
for the whole run.

If a review stops early, at its limit, with Ctrl-C, or because the computer shut
down, run the same command with `--continue`. It keeps what is done and does the rest.

## Commands

| Command | What it does |
| --- | --- |
| `sekiwake <repo>` | Review a repository (paid). |
| `sekiwake open [RUN]` | Open a saved run in the terminal UI. Without a number, the latest run. |
| `sekiwake runs` | List saved runs. |
| `sekiwake verify RUN` | Try to prove findings, with `--url` or `--twin` (paid). |
| `sekiwake replay RUN` | Recheck saved proofs (free). Add `--assert-fixed` to fail unless every bug is fixed. |
| `sekiwake report RUN` | Export as Markdown, or with `--format html` or `--format sarif`. |
| `sekiwake ui` | Open the web workbench. |
| `sekiwake mcp` | Serve saved runs, diff reviews, and proof checks to coding agents. |
| `sekiwake auth-profile` | Manage encrypted local auth profiles (`set`, `list`, `delete`). |
| `sekiwake check` | Show what is ready on this machine (keys, profiles, twin images, CodeQL). |
| `sekiwake demo` | Save a sample run (free). |

`sekiwake <command> --help` lists the options of one command. To review a folder
named like a command, write it as a path: `sekiwake ./open`.

## How it works

Sekiwake uses **tree-sitter AST analysis across 15 languages** to index symbols,
find callers, and rank files for review. A planner and parallel workers trace
findings through the code. A sweep then reads the code they left. On a large
project the model first rates files and functions by name, and the sweep starts
with the best rated ones. Optional CodeQL data flow queries look for related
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
replace `1` with an existing run ID. `sekiwake verify` uses the model to verify
existing findings without repeating source review. `sekiwake replay` repeats
saved checks against the current target **without an API key**.

### Model profiles, local models, and failover

Configure named profiles in `~/.sekiwake/config.toml` (override path with
`SEKIWAKE_CONFIG`) for OpenAI-compatible local models (such as Ollama), custom
pricing, or explicit failover on transient network and rate-limit errors.
Sekiwake never switches models or providers unless you configure `fallback`.

```toml
[defaults]
default_profile = "primary"

[profiles.primary]
provider = "anthropic"
model = "claude-haiku-5-5"
fallback = ["openai-backup"]

[profiles.openai-backup]
provider = "openai"
model = "gpt-5.4"

[profiles.ollama]
provider = "openai-compatible"
model = "qwen2.5-coder:32b"
base_url = "http://127.0.0.1:11434/v1"
price_input_per_mtok = 0.0
price_output_per_mtok = 0.0
```

Run a review or check profile health without exposing keys:

```bash
sekiwake ../my-app --profile ollama
sekiwake check
```

### Verify a live HTTP or HTTPS app

Start an isolated copy of the app first. Sekiwake uses deterministic HTTP
proof verification. Its Rust verifier compares a probe with a control and
requires all three trials to pass, each with new random values.

Loopback `http://` targets work out of the box with zero DNS resolution.
Authorized non-loopback or `https://` targets require an explicit
`--allow-host` entry (exact host, `host:port`, or origin; wildcards are
rejected) and use verified TLS/SNI pinned to the resolved socket address.

```bash
sekiwake ../my-app --url http://127.0.0.1:3000
sekiwake ../my-app --url https://staging.example.com --allow-host staging.example.com
sekiwake verify 1 --url http://127.0.0.1:3000
sekiwake replay 1 --url http://127.0.0.1:3000
sekiwake replay 1 --url http://127.0.0.1:3000 --assert-fixed
```

For authenticated staging reviews, store role headers and cookies in an
encrypted local profile (AES-256-GCM) and pass `--auth-profile`. Set
`SEKIWAKE_AUTH_PASSPHRASE` first to derive the key from your passphrase. Without
it, the key is a file in the same private folder as the profiles, so anyone who
can copy that folder can read the logins:

```bash
sekiwake auth-profile set staging --role user_a --header "Authorization: Bearer <token>"
sekiwake auth-profile list
sekiwake ../my-app --url https://staging.example.com --allow-host staging.example.com --auth-profile staging
```

### Verify in the offline Digital Twin

Use Docker or Colima with the relevant image available locally.
The Digital Twin runs target code in a zero-network container. Creating a
proof still calls the model provider. Replaying a saved offline proof does not.

| Target | Verification | Default image |
| --- | --- | --- |
| Solidity | Foundry tests against repository contracts | `ghcr.io/allsmog/sekiwake-foundry:latest` |
| C/C++ | ASan/UBSan checks for a source file or project build | `ghcr.io/allsmog/sekiwake-c-asan:latest` |
| Node.js | Isolated module checks | `node:24-alpine` |

Pull the prebuilt multi-arch GHCR images (or build locally from `docker/`,
which Sekiwake automatically detects via `sekiwake-c-asan:local` and
`sekiwake-foundry:local` when the GHCR image is absent):

```bash
docker pull ghcr.io/allsmog/sekiwake-c-asan:latest
docker pull ghcr.io/allsmog/sekiwake-foundry:latest
```

Run or replay offline verification:

```bash
sekiwake ../my-app --twin
sekiwake verify 1 --twin
sekiwake replay 1
```

Override the C/C++ or Solidity image with `--twin-c-image` or
`--twin-foundry-image`. Without `--url`, replay selects saved offline checks.

### Connect coding agents via MCP

Run Sekiwake as a native stdio MCP server reading local SQLite directly (zero
background daemons; zero API keys needed to inspect, triage, or replay):

```bash
sekiwake mcp
```

Coding agents (Claude Code, Codex, Cursor) can inspect and replay saved runs
with `list_runs`, `get_findings`, `get_evidence`, `export_sarif`,
`export_markdown`, `triage_finding`, and `replay_proof`, or trigger active
diff-scoped reviews and verification with `review_changes` and
`verify_finding`. Agents can only verify against loopback `http://` addresses.
To let them reach a staging host, allow it yourself when you start the server:

```bash
sekiwake mcp --allow-host staging.example.com
```

### Export SARIF, Markdown, and HTML reports

Write SARIF 2.1.0 to standard output during a review, or export any saved run
as SARIF, GitHub-flavored Markdown, or standalone print-to-PDF HTML without a
model call:

```bash
sekiwake ../my-app --sarif --fail-on high > results.sarif
sekiwake report 1 > report.md
sekiwake report 1 --format html --output report.html
sekiwake report 1 --format sarif --output run-1.sarif
```

### Run in GitHub Actions

This example runs manually on a trusted branch named `review`. Store
`ANTHROPIC_API_KEY` as a repository secret. The review sends code to the
provider and incurs model charges.

The diff needs both `origin/main` and `HEAD`, so the example
[fetches the full history](https://github.com/actions/checkout#fetch-all-history-for-all-tags-and-branches).
For [SARIF uploads to Code Scanning](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file),
grant `security-events: write` and `contents: read`. Private repositories also
need `actions: read`.

```yaml
on: workflow_dispatch

jobs:
  review:
    if: github.ref == 'refs/heads/review'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
      actions: read  # Private repositories only
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: allsmog/sekiwake@v0.4.0
        with:
          mode: review
          diff: origin/main..HEAD
          max-cost: "0.50"
          fail-on: high
          sarif-upload: "true"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

When a review produces SARIF and trips the severity gate, the action tries
to upload the report before returning the failure. Set `sarif-upload: "false"`
to skip the upload. The `sarif-file` output gives the file path on the runner.

The ref after `@` selects the action code. By default the action downloads
the binary for the version in its `Cargo.toml`. Use `version` to request a
different release or `latest`. If the action's own release or `latest` has
no binary for the runner, the action can build its own source with Cargo.
Check the **Install Sekiwake** step for the version that ran. The v0.4.0
binary counts every finding for `fail-on`, including fixed and dismissed ones.

If the runner already has a saved run, use `mode: replay` with `run-id`
and `assert-fixed: "true"` to check the fix without model charges.

### Triage and steer in the local web workbench

Run `sekiwake ui` and open [the workbench](http://127.0.0.1:7777) to read one
finding at a time: the code, what the proof sent, what came back, and how a
normal request differed. Replay a saved proof for free, record your decision,
and export Markdown, HTML, or SARIF. Files, activity, and the graph of a run are
under Run details. Add `--url` (and `--allow-host` for non-loopback or HTTPS
targets) to replay against a running copy of your app.
A review running in another terminal shows up there as it goes, and attached
live runs expose a Live Control bar to pause, resume, send steering guidance,
or stop a worker. Run `sekiwake demo` first to explore with zero API keys. Set
a different port with `--port`.

## Benchmark Highlights

The [scoreboard](ROADMAP.md#scoreboard) records these December 21, 2026 runs
with `claude-haiku-5-5`. Juice Shop includes source review and live verification.
The offline benchmarks report verification costs only. Each result is a single
run, and results vary between runs. The offline proofs were recorded with the
checks in v0.2.0 and earlier and need a rerun with the stricter ones.

| Benchmark | Result | Time | Model cost |
| --- | --- | ---: | ---: |
| OWASP Juice Shop v17.1.1 (`v0.1.0+`) | **5/8** known flaws credited by the strict judge, **4/8** matched directly by executed proofs | ~13.8 min | ~$0.22 |
| EVMbench `2023-10-nextgen` (Foundry) | **11/12** distinct findings with executed proofs, checked by hand | 10.5 min | $0.12 |
| SEC-bench `mruby` (project ASan/UBSan) | **2/15** executed proofs, checked by hand | 8.4 min | $0.04 |
| Saved proof replay | **2/2** `mruby` proofs reproduced without an API key | Unreported | **$0** |

## Safety Boundaries

- Review only authorized targets. Use disposable test data because verification
  and replay can change application state.
- `--url` accepts loopback `http://` origins by default. Non-loopback hosts and
  `https://` targets require explicit `--allow-host` entries (no wildcards),
  pin DNS to a verified non-denied IP, enforce TLS certificate and SNI checks,
  and never follow redirects.
- Credentials stored with `sekiwake auth-profile` are encrypted at rest with
  AES-256-GCM and injected by Rust via opaque role handles so raw tokens never
  enter model prompts or saved transcripts.
- The sandbox uses `--network none`, a read-only root filesystem, dropped
  capabilities, and no host bind mounts. If the engine or image is unavailable,
  verification is blocked and target code never runs on the host.
- The workbench binds to `127.0.0.1` and requires a per-launch session token
  (`X-Sekiwake-Token`) plus origin checks on mutating requests. Protect the
  local data directory because saved evidence can include source code and HTTP
  responses.

## Options

These belong to a review, `sekiwake <repo>`:

| Flag | Effect |
| --- | --- |
| `--model <MODEL>` | Select an Anthropic `claude-*` or OpenAI `gpt-*`, `o1*`, `o3*`, or `o4*` model. No automatic provider switch. |
| `--profile <NAME>` | Use a named model profile (and any configured `fallback` chain) from `~/.sekiwake/config.toml`. Cannot be combined with `--model`. |
| `--planner-model <MODEL>` | Choose a model for threat modeling and planning. Defaults to `--model` or `--profile`. |
| `--goal <TEXT>` | Focus the review on a specific question. |
| `--diff <RANGE>`, `--staged` | Focus review on files changed in a git diff range or staged changes while keeping full-repo symbol resolution. |
| `--allow-host <HOST>` | Allowlist an exact non-loopback or HTTPS target host for `--url` (repeatable; no wildcards). |
| `--auth-profile <NAME>` | Load encrypted role credentials from `sekiwake auth-profile` into the verification vault. |
| `--continue[=RUN]` | Go on with the last run of this command if it did not finish, or with the run of that number. Use the same options as before. The limits count from here, so each `--continue` can spend up to them again. Files that changed since are read again. |
| `--limit <TURNS>` | Cap model turns across the whole run, every phase included (default `300`). 5% is held back to save results. When the sweep starts, it leaves a third of what is left for the checks, also under `--max-cost` and `--max-tokens`. |
| `--workers <N>` | Run 1 to 8 workers in parallel (default `4`). A planning round has at most 4 investigations, so values above 4 only speed up the sweep and verification passes. |
| `--max-cost <USD>`, `--max-tokens <N>` | Cap estimated spend or token usage, checked before every model call, with a 5% reserve to save results. Calls already running can go slightly over. `--max-cost` works with priced Anthropic/OpenAI models and profiles with custom per-million-token prices; use `--max-tokens` for unpriced models. |
| `--fail-on <SEVERITY>` | Exit non-zero after printing output/SARIF when any finding meets or exceeds `critical`, `high`, `medium`, `low`, or `info` (also supported on `sekiwake verify`). |
| `--threat-model <MODE>` | Use `pasta` (default) or `none`. |
| `--no-sweep`, `--no-variant-analysis` | Skip the file sweep or the repository-wide search for related findings. |
| `--plain`, `--json`, `--sarif` | Choose line-oriented output, benchmark JSON, or SARIF. `--json` and `--sarif` are mutually exclusive. |
| `--data-dir <PATH>` | Override `SEKIWAKE_HOME` or the default `~/.sekiwake` directory. Every command that uses saved runs takes it. |

## Development

Run `./verify` with rustfmt and Clippy installed. [CI](.github/workflows/ci.yml)
uses the same script for formatting, linting all targets with warnings denied,
and running the test suite.

[Working rules](CLAUDE.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
