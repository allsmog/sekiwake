# Roadmap

Dates are targets for part-time work, and each row has a concrete check that
says when it is done.

| Milestone | Scope | Done when |
|---|---|---|
| 0 | Stack decisions and a single-file baseline hunter | A baseline run on OWASP Juice Shop is scored and recorded below |
| 1 | `sekiwake <repo>` end to end: key check, one run, structured findings | In an empty home directory with one key, the README's first command shows a finding |
| 2 | Full model/tool call trace, structured findings with SHA-256 evidence, surface coverage tracking | Any finding can be traced back to the exact tool calls and code slices that produced it |
| 3 | Parallel hunters, PASTA threat model, sweep + variant analysis, live `--url` and offline `--twin` proof verification | More than 3 of 8 Juice Shop flaws with executed proof, zero false proofs |
| 4 | Review states (`open`, `confirmed`, `false_positive`, `fixed`), deduplication, SARIF 2.1.0, `--ui` workbench, tag `v0.1.0` | Someone else installs `v0.1.0` from the README without help |
| 5 | Saved model profiles with failover and health, provider-matched spend analytics, one install command | Reported spend matches the provider's own usage report |
| 6 to 7 | Real-world runs on authorized open-source projects, prompt fixes from real failures, context caps | One real, reportable bug with a complete executed evidence trail |
| 8 | Live view of each active worker with steer and stop, explicit host allowlist for authorized non-loopback targets | A running review can be redirected without restarting it |
| 9 | Large repositories: hierarchical summaries and list caps so million-line monorepos complete cleanly | A run on a large monorepo finishes inside its limit |
| 10 to 11 | Per-target test accounts, operator pause prompts, report export | Production release readiness |

## Stop points

1. **Benchmark gate:** If the tuned build cannot beat 3 of 8 executed proofs on OWASP Juice Shop, stop adding features and revisit the engine choice. (Passed at `v0.1.0+`.)
2. **Real-world gate:** Find at least one real, reportable bug with an executed evidence trail on an authorized real-world codebase.

## Design principles kept out of scope on purpose

- Unbounded asset inventories, chat notifications to external messaging apps, and background auto-updaters.
- Unverified heuristic features: every architectural change is A/B tested on the scoreboard and pruned unless it improves recall, precision, or cost.

## Scoreboard

### OWASP Juice Shop v17.1.1 (8 known flaws)

Subject model: `claude-haiku-5-5`. Graded by an independent `claude-opus-5-5`
judge in strict (executed proof required) and detection (source trace accepted)
views. Costs are estimates from token counts at the published base rates.

Corrections made on 2026-12-21:

- Costs were ten times too high, because the price table listed Haiku 5.5 at
  $1 and $5 per million tokens instead of $0.10 and $0.50.
- The `d78277e` row added two runs together (21 and 27 findings) and showed the
  cost of one. It now shows each run.
- Each row is one run. Runs of nearly the same build ranged from 21 to 36
  findings and from 7 to 13 of 17 files, so one row cannot show that a change
  helped or hurt.

| Date | Build | Strict (executed proof required) | Detection (source trace accepted) | Calls | Time | Cost |
|---|---|---|---|---|---|---|
| 2026-12-18 | `839d84f` source-only baseline | 0 of 8 (source-only) | 1 of 8 | 15 | 0.5 min | ~$0.01 |
| 2026-12-18 | `week2-planner-workers` planner + parallel workers | 0 of 8 (source-only) | 3 of 8 | 273 | 4.7 min | ~$0.07 |
| 2026-12-18 | `week3-static-recall` (PASTA + sweep + verifier + `ast-grep` variant) | 0 of 8 (source-only) | 5 of 8 (`7/17` GT) | 418 | 4.9 min | $0.15 |
| 2026-12-21 | `918e24f` (15-lang `tree-sitter`, structural file ranking, submodule/codegen filtering, function-span slicing) | 0 of 8 (source-only) | `13/17` GT files / `10/17` exact GT lines (`36` bugs, `0/17` patched FPs) | 313 | 6.7 min | $0.16 |
| 2026-12-21 | `d78277e` (semantic dup-intent filter, `--max-cost`/`--max-tokens` budgets, output spill + `read_spill`, live staleness, `--ui`) | 0 of 8 (source-only) | Run 1: `7/17` GT files / `7/17` exact GT lines (`21` findings). Run 2: `10/17` / `7/17` (`27` findings) | 529 | 4.5 min | $0.13 and $0.12 |
| 2026-12-21 | `8cf3764` (Phase 1 `--url` live verifier + 3/3 fresh-nonce pure-Rust oracles + `$0` ProofSpec replay) | **3 of 8** (`15/40`, 7 executed proofs, 0 invalid) | **5 of 8** (`25/40`, 27 findings, 0 invalid) | 529 + live | ~10 min | ~$0.18 ($0.12 static + $0.05 live) |
| 2026-12-21 | Fast live (`--no-sweep --no-variant-analysis --limit 45 --url`, `auth_sessions` replay) | **2 of 8** (`10/40`, 4 executed proofs, 0 invalid) | **2 of 8** (`10/40`, 16 findings, 0 invalid) | 2-round + live | **5.2 min** | **$0.09** ($0.06 static + $0.03 live) |
| 2026-12-21 | `v0.1.0+` (pure-Rust HS256/`alg:none` JWT session minting + `cookie:<name>:<handle>` vault + RFC 7578 multipart CRLF) | **5 of 8** (`23/40` judge strict; **4 of 8** pure-Rust `executed` GT matches, 8 executed proofs, 0 invalid) | **5 of 8** (`25/40`, 27 findings, 0 invalid) | 529 + live | ~13.8 min | ~$0.22 ($0.12 static + $0.09 live). Verifies the same saved run as the `8cf3764` row, after support for the missed proof types was added |
| 2026-12-21 | `164b7a1` (v0.2.0), 4 runs, source only, default limit of 60 | Not judged | GT files `10`, `8`, `4`, `5` of 17 (mean 6.8). Exact GT lines `6`, `4`, `4`, `5` (mean 4.8). 19 to 24 findings | Not recorded | 4.2 to 5.1 min | $0.12 to $0.14 a run |
| 2026-12-21 | `bee84f1`, 4 runs, source only, default limit of 300 | Not judged | GT files `5`, `11`, `9`, `10` of 17 (mean 8.8). Exact GT lines `5`, `7`, `6`, `6` (mean 6.0). 19 to 29 findings | Not recorded | 4.4 to 5.9 min | $0.13 to $0.14 a run |

The last two rows were run side by side with `claude-haiku-5-5`. The newer build
matched two more files on average, but the ranges overlap, so four runs cannot show that it finds more. They
do not show that it finds less. It read 51 to 69 of 283 code files in full, which
is the first thing to improve.

#### Reading every code file, 2026-12-22

Six Juice Shop runs and three NextGen runs of each build, source only, run side by
side. The model was `gemini-helium-low` through a local bridge, not the default
model, so do not compare these rows with the ones above. No API cost was charged,
and the cost on the default model has not been measured.

| Benchmark | Build | Found, mean (each run) | Code lines read | Findings | Time | Tokens |
|---|---|---|---|---|---|---|
| Juice Shop, exact GT lines of 17 | `153c259` | 7.7 (`7`, `8`, `6`, `9`, `8`, `8`) | 36% | 54 | 10.6 min | 1.6M |
| Juice Shop, exact GT lines of 17 | `153c259` with the higher sweep limits | **10.7** (`10`, `11`, `11`, `10`, `12`, `10`) | 91% | 132 | 20.2 min | 4.5M |
| NextGen, confirmed audit issues of 14 | `153c259` | 4.3 (`5`, `4`, `4`) | 75% | 39 | 10.9 min | 1.6M |
| NextGen, confirmed audit issues of 14 | `153c259` with the higher sweep limits | 4.0 (`5`, `3`, `4`) | 100% | 62 | 13.6 min | 2.0M |

- On Juice Shop every new run beat every old run (permutation test, p = 0.002).
  With one finding allowed per bug, exact lines only, and one broad entry left out,
  the gain is 2.3 instead of 3.0 (p = 0.02).
- On NextGen there was no gain. The old build already read the contracts that hold
  the known issues.
- The NextGen issues are the four high and ten medium ones from the public audit
  report that were found by people. Findings were matched to them by hand with the
  build hidden.
- 14 extra findings from one new Juice Shop run were read by hand: 9 real, 3 weak,
  2 wrong. 14 from an old run: 10 real, 3 weak, 1 wrong.
- In most Juice Shop runs one to four checks failed in the bridge, in both builds.

### Multi-Domain Offline Digital Twin (`--twin-run`)

Sandboxed `--network none --read-only --cap-drop ALL --user 65534:65534`,
tar-over-stdin verification (`claude-haiku-5-5`, SARIF 2.1.0 exported via
`--sarif`, `$0` zero-API-key replay via `--replay-run`).

These rows were recorded with the checks in v0.2.0 and earlier, which could
accept a test that did not show the bug. "False proofs" is the result of reading
the proofs by hand. The rows need a rerun with the stricter checks.

| Date | Benchmark | Recipe / Image | Attempted | Executed Proofs | Audit Result | False Proofs | Time | Twin Cost |
|---|---|---|---|---|---|---|---|---|
| 2026-12-21 | EVMbench `2023-10-nextgen` | Foundry (`sekiwake-foundry:local`) | 15 of 15 | **13 of 15**, or 11 of 12 after removing duplicates (the repository holds two copies of the same contracts) | All 13 imported real repo `.sol` contracts + differential `test_benign`/`test_probe`; newly persisted proofs replayed cleanly at `$0` | 0 | 10.5 min | $0.12 |
| 2026-12-21 | EVMbench `2023-07-pooltogether` | Foundry (`sekiwake-foundry:local`) | 1 of 1 | 0 of 1 | Wrap-up hook logged concrete `inconclusive` triage note on 1:1 asset conversion premise | 0 | 0.8 min | $0.01 |
| 2026-12-21 | SEC-bench `mruby` | C ASan (`sekiwake-c-asan:local`, single-TU) | 12 of 15 | 0 of 12 | Flagged Windows/32-bit/non-ASan items; full runtime required project build system | 0 | 3.1 min | $0.03 |
| 2026-12-21 | SEC-bench `mruby` | C Project ASan/UBSan (`sekiwake-c-asan:local`, `rake` preset) | 15 of 15 | **2 of 15** (`#9`, `#13`) | Built full `mruby` binary offline with Clang ASan+UBSan; `#9` (`io.c` `IO._bufread`) and `#13` (`numeric.c` `int_idiv`) proved and `2/2` replayed at `$0` (zero API keys) | 0 | 8.4 min | $0.04 |
