# Roadmap

Dates are targets for part-time work, and each row has a concrete check that
says when it is done.

| Milestone | Scope | Done when | Status |
|---|---|---|---|
| 0 | Stack decisions and a single-file baseline hunter | A baseline run on OWASP Juice Shop is scored and recorded below | Done |
| 1 | `sekiwake <repo>` end to end: key check, one run, structured findings | In an empty home directory with one key, the README's first command shows a finding | Done (`v0.1.0`) |
| 2 | Full model/tool call trace, structured findings with SHA-256 evidence, surface coverage tracking | Any finding can be traced back to the exact tool calls and code slices that produced it | Done (`v0.1.0`) |
| 3 | Parallel hunters, PASTA threat model, sweep + variant analysis, live `--url` and offline `--twin` proof verification | More than 3 of 8 Juice Shop flaws with executed proof, zero false proofs | Done (`v0.1.0+`) |
| 4 | Review states (`open`, `confirmed`, `false_positive`, `fixed`), deduplication, SARIF 2.1.0, `--ui` workbench, tag `v0.1.0` | Someone else installs `v0.1.0` from the README without help | Done (`v0.1.0` to `v0.3.0`) |
| 5 | Saved model profiles with failover and health, provider-matched spend analytics, one install command | Reported spend matches the provider's own usage report | Shipped in `v0.4.0` (`config.toml`, `--profile`, failover, `sekiwake check` health, OpenAI + custom pricing, `install.sh` + Homebrew + Windows + SBOM) |
| 6 to 7 | Real-world runs on authorized open-source projects, prompt fixes from real failures, context caps | One real, reportable bug with a complete executed evidence trail | In progress (real-world gate open) |
| 8 | Live view of each active worker with steer and stop, explicit host allowlist for authorized non-loopback targets | A running review can be redirected without restarting it | Terminal controls and `--allow-host` shipped in `v0.4.0`. Steering from a separate workbench process is deferred. |
| 9 | Large repositories: hierarchical summaries and list caps so million-line monorepos complete cleanly | A run on a large monorepo finishes inside its limit | Planned |
| 10 to 11 | Per-target test accounts, operator pause prompts, report export | Production release readiness | In progress (`sekiwake auth-profile`, pause/steer, Markdown/HTML/SARIF export, `--fail-on`, active MCP tools shipped in `v0.4.0`) |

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
do not show that it finds less. It read 51 to 69 of 283 code files in full.

#### One call for each group of suspects, 2026-12-23

472 suspects from three Juice Shop sweeps. Blind graders marked 201 as real. The
model was `gemini-helium-low` through a local bridge, not the default one. Costs
are estimates at Claude Haiku 5.5 prices with prompt caching, which the default
model uses, and without it in brackets.

| Checks | Real ones kept | Others let through | Cost for 157 suspects |
|---|---|---|---|
| `6094f0e`: an agent with tools for every 4 suspects | 81% | 51% | $0.14 ($0.20) |
| `6094f0e` with one call for up to 8 suspects and their code | 85% | 48% | $0.04 ($0.04) |
| the same with the places that call the code | 84% | 35% | $0.05 ($0.04) |

All three keep about the same share of the real ones. The old checks run twice on
160 suspects differed by 7 points there and by 1 point in the others. Before its
last change of wording, the last form run twice on 150 NextGen suspects kept 31
and 36 of 40 real ones and let 34 and 38 of 110 others through. The final wording
kept 38 and let 38 through. The places that call the code stop about a quarter of
the wrong ones. On four large code bases (DSpace in two releases, njs, and mruby,
507 suspects) the last row kept 83% and let 38% through. The old checks, there in
groups of up to 8 by file, kept 78% and let 48% through, for 1.7 times the cost
(2.7 times without prompt caching).

#### Reading every code file, 2026-12-23

Whole reviews, source only, each build with its default limit unless the row names
one. Blind graders, models too, counted the different real weaknesses of each run.
The model was `gemini-helium-low` through a local bridge, not the default one.
Costs are estimates at Claude Haiku 5.5 prices with prompt caching, which the
default model uses, and without it in brackets.

| Juice Shop, 283 code files | Runs | Known weak places with a finding within 20 lines, of 17 | Real weaknesses (high impact) | Reported, not real | Files read in full | Turns | Cost a run |
|---|---|---|---|---|---|---|---|
| `153c259` (v0.3.0) | 6 | 7.7 (`7`, `8`, `6`, `9`, `8`, `8`) | 40 (23) | 19 | 70 | 93 | $0.10 ($0.13) |
| `6094f0e` (v0.4.0) | 3 | 5.3 (`4`, `7`, `5`) | 36 (22) | 20 | 68 | 93 | $0.10 ($0.12) |
| `153c259` with 400 sweep slices, up to 160 suspects checked by agents, and a limit of 600 | 6 | 10.7 (`10`, `11`, `11`, `10`, `12`, `10`) | 86 (36) | 59 | 272 | 257 | $0.28 ($0.34) |
| `6094f0e` with one-call checks and 64 sweep requests | 9 | 11.1 (`12`, `13`, `10`, `9`, `11`, `13`, `13`, `11`, `8`) | **93** (39) | 41 | 272 | 121 | $0.20 ($0.19) |
| the same with `--limit 90` | 3 | 10.7 (`9`, `11`, `12`) | 84 (37) | 31 | 269 | 85 | $0.15 ($0.16) |
| `6094f0e` with one-call checks and 64 sweep requests, without the guard comparison and its handler list | 3 | 10.3 (`8`, `12`, `11`) | 91 (39) | 43 | 272 | 115 | $0.16 ($0.17) |
| the same with `--limit 90` | 3 | 9.3 (`9`, `9`, `10`) | 91 (39) | 41 | 272 | 84 | **$0.14** ($0.13) |

| NextGen contracts, 79 code files | Runs | Audit issues of 14 | Real weaknesses (high impact) | Reported, not real | Files read in full | Turns | Cost a run |
|---|---|---|---|---|---|---|---|
| `153c259` (v0.3.0) | 3 | 4.3 | 16.7 (2.3) | 21 | 48 | 85 | $0.10 ($0.13) |
| `153c259` with 400 sweep slices, up to 160 suspects checked by agents, and a limit of 600 | 3 | 4.7 | 20.3 (3.7) | 37 | 79 | 108 | $0.13 ($0.16) |
| `6094f0e` with one-call checks and 64 sweep requests | 6 | 4.2 | 14.0 (2.5) | 22 | 79 | 73 | $0.11 ($0.12) |
| the same without the guard comparison and its handler list | 3 | 3.7 | 17.3 (2.3) | 25 | 79 | 71 | $0.09 ($0.11) |

- The row with 400 slices is the first form of this change. On Juice Shop the form with
  one-call checks finds at least as much, with about 30% fewer reports that are not real,
  for 70% of the cost. Its nine runs come from three builds with small changes to the
  check prompt (NextGen: two builds). The last build alone found 96 real ones.
- With `--limit 90` the sweep sends up to twelve files in a request. The search for related
  findings comes last and runs only when turns are left.
- The guard comparison looked for the one route handler of a folder that lacks a check, from
  a list of handlers that every request of the sweep had to return. In 30 reviews of Juice
  Shop with older builds it found four different real weaknesses that no other step had
  suspected. Without it a review finds about as much there for 16% less, and no less on
  NextGen.
- Without the comparison `--limit 90` finds as much on Juice Shop as the default limit, for
  another 17% less. These are the most real weaknesses for each dollar of all rows (671).
- On NextGen the row with the comparison finds as many audit issues and fewer real
  weaknesses. The checks drop one or two real ones a run there. The rest comes from the main
  review, which found 9.5 here. It is the same in the first two rows and still found 11 and
  15 there.
- "Not real" is mostly a correct report without a real security effect. False reports a run
  on Juice Shop: 1 with `153c259`, 2 with `6094f0e`, 4 in the first form and with
  64 sweep requests, 3 without the guard comparison. On NextGen: 3 with `153c259`, then 8
  and 10.
- The default model was not run with these builds. It takes more turns than the test
  model: `bee84f1`, nearly the same code as `153c259`, cost $0.13 to $0.14 with it. An
  earlier form of this change did not pass its test with the default model, see below.
- The sweep keeps its 64 requests because of larger projects. On eight large code bases
  requests 31 to 60 brought more real suspects than the first 30 (about 85 against 57,
  estimated from a sample), but fewer with high impact (12 against 17).
- In every Juice Shop run with one-call checks one to three workers of the main review
  failed in the bridge. The older rows had similar failures.

#### Choosing what to read first on large projects, 2026-12-23

When the unread code does not fit into the 64 requests of the sweep, the model rates files by
path and function names, then the functions of the best files, and the sweep starts with the
best rated code. Same model and prices as above. Blind graders, models too, counted the
different real weaknesses. First, only the sweep and its checks on four large code bases:

| Repository | Most functions and calls first | Not real | Cost | Best rated first | Not real | Cost |
|---|---|---|---|---|---|---|
| DSpace | 13 (1) | 34 | $0.14 | **42** (18) | 37 | $0.19 |
| OpenClaw | 14 (2) | 45 | $0.13 | **22** (7) | 62 | $0.21 |
| Airflow | 4 (0) | 11 | $0.10 | **14** (3) | 55 | $0.20 |
| GPAC | 13 (6) | 69 | $0.17 | **82** (30) | 68 | $0.28 |
| All four | 44 (9) | 159 | $0.54 | **160** (58) | 222 | $0.87 |

Second, five mid-sized code bases (mruby, njs, Trivy, one module of DSpace, the extensions of
OpenClaw) were read in full once, and graders found 226 real weaknesses. Then the order was
replayed with fewer requests. A weakness counts when its lines would have been sent. Averages
of two rounds of ratings, high impact in brackets:

| Requests | Most functions and calls first | The same pieces of code without ratings | Best rated first |
|---|---|---|---|
| 64 | 117 (15) | 132 (15) | **175** (29) |
| 34 | 63 (10) | 55 (8) | **116** (20) |
| 12 | 14 (3) | 16 (3) | **58** (7) |

- Pieces of code cut at functions fill a request better, which gives 13% more. The ratings give
  another 33%.
- By size, for four of the code bases replayed with fewer and fewer requests: with 1.2 times the
  code that fits, 156 against 139 in the usual order, and the same pieces without ratings find
  156 too. With 1.5 times 157 against 116 (137 without ratings), with 2 times 139 against 90
  (102), with 4 times 86 against 40 (39). So the ratings add something from about 1.35 times on.
- In the real runs rating first finds 3.6 times as many real weaknesses for 1.6 times the price,
  so each one costs 44% of what it did. GPAC gives about half of the sum. Without it the three
  others go from 31 to 78, and each one costs 62%. On OpenClaw the price for each stays the same.
- A whole review also has the main review, which is the same for both, so its gain is smaller.
- One run for each repository and order, with a test build from shortly before the last fixes.
  They changed how failed ratings are reported and how ratings are planned under a cost limit.
- An earlier grading of the same DSpace findings counted 18 real ones in the usual order, not 13.
- Each of the four repositories has one published bug. Neither order named it, because its code
  was almost never among the code that was sent.

#### Reading every code file with the default model, 2026-12-21

60 reviews with `claude-haiku-5-5` for $13.50, three of each project and build on
the original code and three on a copy with the known weak places fixed. The score
is the share of known weak places with a finding within 20 lines in the original,
minus the same share in the fixed copy. The rule, set before the runs: keep the
full read only if its mean score is higher than that of the short read and not
below that of three short reads taken together.

| Project, known weak places | `874e0a9`: found in the original, score, cost a run | Draft of the full read, on `006faa3`: the same |
|---|---|---|
| Juice Shop, 17 | 5.3, +0.06, $0.13 | 8.3, **+0.20**, $0.32 |
| NextGen, 4 | 1.7, +0.08, $0.19 | 1.3, 0.00, $0.24 |
| Creditguild, 3 | 2.3, **+0.78**, $0.11 | 1.3, +0.33, $0.11 |
| njs, 4 | 0, 0.00, $0.17 | 0, 0.00, $0.39 |
| mruby, 1 | 0, 0.00, $0.18 | 0, 0.00, $0.41 |
| Mean | **+0.18**, $0.16 | +0.11, $0.29 |

- The draft missed the rule (three short reads together: +0.22). Only Juice Shop gained. Both
  builds read Creditguild in full, so the difference there is probably chance, and without it
  the means are +0.04 and +0.05.
- The draft left code unread in 15 of its 30 runs: all on njs and mruby, three of six on
  Juice Shop.
- The draft still checked at most 40 suspects of a sweep and left up to 30 a run unchecked.
  One-call checks, the calling places, and the higher cap for suspects came later. The default
  model has not run them.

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
