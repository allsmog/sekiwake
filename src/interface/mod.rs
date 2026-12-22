mod mcp;
mod tui;
mod web;

use std::fmt::Write as _;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use rusqlite::params;
use serde_json::json;

use crate::finding::{
    NewFinding, ProofBaseline, ProofOracle, ProofRunResult, ProofSpec, assert_fixed_proofs,
    commit_http_proof, format_quality_badge, list_findings, list_findings_detailed,
    load_saved_proof, record_finding, replay_saved_proof, to_html_report,
    to_judge_findings_with_store, to_markdown_report, to_sarif_json,
};
use crate::governance::{
    ProbeRequest, RawExchange, ScopedTarget, TwinOutput, admit_url, git_diff_changed_files,
    has_local_image,
};
use crate::investigation::{
    DEFAULT_LIMIT_TURNS, DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, DEFAULT_TWIN_NODE_IMAGE,
    LiveHandle, LiveState, RunBudget, RunConfig, RunSummary, ThreatModelMode, TwinVerifyConfig,
    assert_fixed_twins, commit_twin_proof, default_goal, replay_run_twins, run_review_with_diff,
    stop_run, verify_existing_run_live, verify_existing_run_twin,
};
use crate::platform::{Store, default_data_dir};
use crate::runtime::{DEFAULT_MODEL, build_live_model};
use crate::surface::{index_repo, mark_lines_read};

pub use mcp::{handle_mcp_request, serve_mcp};
pub use tui::{BrowseContext, browse, run_tui};
pub use web::{
    HttpResponse, handle_api_request, handle_api_request_for, serve_ui, validate_ui_request_headers,
};

/// Shown for `sekiwake` alone: the first four things to try.
const FIRST_STEPS: &str = "\
Sekiwake reviews code you are authorized to test and shows proof for what it finds.

Try these first:
  sekiwake demo        look around a sample run (free, no API key)
  sekiwake check       see what is ready on this machine
  sekiwake ./my-app    review a repository (paid, needs an API key)
  sekiwake open        open your latest run

Every command and option: sekiwake --help
";

/// Flags of earlier releases that are commands now. `RUN` stands for the number typed.
const MOVED_FLAGS: &[(&str, &str)] = &[
    ("--ui", "sekiwake ui"),
    ("--port", "sekiwake ui --port PORT"),
    ("--mcp", "sekiwake mcp"),
    ("--check", "sekiwake check"),
    ("--demo", "sekiwake demo"),
    ("--verify-run", "sekiwake verify RUN --url URL"),
    ("--twin-run", "sekiwake verify RUN --twin"),
    ("--replay-run", "sekiwake replay RUN"),
    ("--assert-fixed", "sekiwake replay RUN --assert-fixed"),
    ("--markdown-run", "sekiwake report RUN"),
    ("--report-run", "sekiwake report RUN --format html"),
    ("--sarif-run", "sekiwake report RUN --format sarif"),
];

#[derive(Parser)]
#[command(
    name = "sekiwake",
    version,
    about = "Security review for code you are authorized to test.",
    override_usage = "sekiwake <REPO> [OPTIONS]\n       sekiwake <COMMAND>",
    after_help = "To review a folder named like a command, write it as a path: sekiwake ./open",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    review: ReviewArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Open a saved run in the terminal UI (the latest run without a number).
    Open {
        /// Run number, as listed by `sekiwake runs`.
        run: Option<i64>,
        /// Running copy of the app to replay proofs against, for example http://127.0.0.1:3000.
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        data: DataArgs,
    },
    /// List saved runs, one line each.
    Runs {
        #[command(flatten)]
        data: DataArgs,
    },
    /// Try to prove the findings of a saved run (paid).
    Verify(VerifyArgs),
    /// Recheck the saved proofs of a run (free, no API key).
    Replay(ReplayArgs),
    /// Export a saved run as Markdown, HTML, or SARIF.
    Report {
        /// Run number, as listed by `sekiwake runs`.
        run: i64,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Markdown)]
        format: ReportFormat,
        /// Write the report to this file instead of standard output.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
        #[command(flatten)]
        data: DataArgs,
    },
    /// Open the local web workbench on 127.0.0.1.
    Ui {
        /// Port to listen on.
        #[arg(long, default_value_t = 7777)]
        port: u16,
        /// Running copy of the app to replay proofs against, for example http://127.0.0.1:3000.
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        data: DataArgs,
    },
    /// Serve saved runs to coding agents over MCP (stdin and stdout, no API key).
    Mcp {
        #[command(flatten)]
        data: DataArgs,
    },
    /// Show what is ready here: version, API keys, Digital Twin images, CodeQL.
    Check,
    /// Save a sample run to look around in (free, no API key).
    Demo {
        #[command(flatten)]
        data: DataArgs,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Markdown,
    Html,
    Sarif,
}

#[derive(Args)]
struct ReviewArgs {
    /// Folder of the repository to review.
    repo: Option<PathBuf>,

    /// Custom security review goal.
    #[arg(long, help_heading = "What to review")]
    goal: Option<String>,

    /// Focus on files changed in a git diff range (for example main..HEAD), while keeping full-repo symbol resolution.
    #[arg(long, value_name = "RANGE", help_heading = "What to review")]
    diff: Option<String>,

    /// Focus on staged git changes, while keeping full-repo symbol resolution.
    #[arg(long, help_heading = "What to review")]
    staged: bool,

    #[command(flatten)]
    limits: LimitArgs,

    /// Maximum parallel workers (1 to 8). A planning round has at most 4 investigations,
    /// so values above 4 only speed up the sweep and verification passes.
    #[arg(long, default_value_t = 4, help_heading = "Limits")]
    workers: usize,

    #[command(flatten)]
    proof: ProofArgs,

    #[command(flatten)]
    model: ModelArgs,

    /// Optional stronger model for threat modeling and planning (defaults to --model).
    #[arg(long, value_name = "MODEL", help_heading = "Model and method")]
    planner_model: Option<String>,

    /// Threat model before planning: pasta or none.
    #[arg(
        long,
        value_name = "MODE",
        default_value = "pasta",
        help_heading = "Model and method"
    )]
    threat_model: String,

    /// Skip the single-shot file sweep, the missing-guard comparison, and the fresh verifier.
    #[arg(long, help_heading = "Model and method")]
    no_sweep: bool,

    /// Skip the repo-wide search for variants of confirmed findings.
    #[arg(long, help_heading = "Model and method")]
    no_variant_analysis: bool,

    /// Print plain lines instead of opening the terminal UI.
    #[arg(long, help_heading = "Output")]
    plain: bool,

    #[command(flatten)]
    output: OutputArgs,

    #[command(flatten)]
    data: DataArgs,
}

#[derive(Args)]
struct VerifyArgs {
    /// Run number, as listed by `sekiwake runs`.
    run: i64,

    #[command(flatten)]
    proof: ProofArgs,

    #[command(flatten)]
    source: SourceArgs,

    #[command(flatten)]
    model: ModelArgs,

    #[command(flatten)]
    limits: LimitArgs,

    #[command(flatten)]
    output: OutputArgs,

    #[command(flatten)]
    data: DataArgs,
}

#[derive(Args)]
struct ReplayArgs {
    /// Run number, as listed by `sekiwake runs`.
    run: i64,

    /// Fail unless every saved proof now shows its bug as fixed.
    #[arg(long)]
    assert_fixed: bool,

    #[command(flatten)]
    proof: ProofArgs,

    #[command(flatten)]
    source: SourceArgs,

    #[command(flatten)]
    data: DataArgs,
}

#[derive(Args)]
struct LimitArgs {
    /// Maximum model turns for the whole run, shared by every phase.
    #[arg(long, value_name = "TURNS", default_value_t = DEFAULT_LIMIT_TURNS, help_heading = "Limits")]
    limit: u64,

    /// Hard cap on estimated spend in USD (holds a 5% wrap-up reserve).
    #[arg(
        long,
        value_name = "USD",
        allow_negative_numbers = true,
        help_heading = "Limits"
    )]
    max_cost: Option<f64>,

    /// Hard cap on tokens (holds a 5% wrap-up reserve).
    #[arg(long, value_name = "N", help_heading = "Limits")]
    max_tokens: Option<u64>,
}

impl LimitArgs {
    fn budget(&self) -> RunBudget {
        RunBudget {
            max_turns: Some(self.limit),
            max_tokens: self.max_tokens,
            max_cost_usd: self.max_cost,
        }
    }
}

#[derive(Args)]
struct ProofArgs {
    /// Address of a running copy of the app on this machine, for example http://127.0.0.1:3000.
    #[arg(long, help_heading = "Proof")]
    url: Option<String>,

    /// Use the offline Digital Twin sandbox (Docker, no network).
    #[arg(long, help_heading = "Proof")]
    twin: bool,

    /// Local Docker image for C/C++ Digital Twin checks.
    #[arg(long, value_name = "IMAGE", default_value = DEFAULT_TWIN_C_IMAGE, help_heading = "Proof")]
    twin_c_image: String,

    /// Local Docker image for Solidity Digital Twin checks.
    #[arg(long, value_name = "IMAGE", default_value = DEFAULT_TWIN_FOUNDRY_IMAGE, help_heading = "Proof")]
    twin_foundry_image: String,
}

impl ProofArgs {
    fn twin_config(&self) -> TwinVerifyConfig {
        TwinVerifyConfig {
            c_image: self.twin_c_image.clone(),
            foundry_image: self.twin_foundry_image.clone(),
            ..TwinVerifyConfig::default()
        }
    }

    fn live_url(&self) -> Result<Option<ScopedTarget>, String> {
        live_url(self.url.as_deref())
    }
}

/// Admits --url BEFORE any API key check or DB work so invalid/non-loopback URLs fail at $0.
fn live_url(raw: Option<&str>) -> Result<Option<ScopedTarget>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let admitted = admit_url(raw, &[])?;
    eprintln!(
        "warning: --url sends verification probes to {}; run the target inside Docker/OrbStack if testing code/command injection.",
        admitted.origin()
    );
    Ok(Some(admitted))
}

#[derive(Args)]
struct SourceArgs {
    /// Folder that holds the code now (defaults to the folder the run reviewed).
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
}

impl SourceArgs {
    fn path(self, store: &Store, run_id: i64) -> Result<PathBuf, String> {
        match self.repo {
            Some(repo) => Ok(repo),
            None => store.with_conn(|conn| {
                conn.query_row(
                    "SELECT t.repo_path FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                    [run_id],
                    |r| r.get::<_, String>(0),
                )
                .map(PathBuf::from)
                .map_err(|_| format!("run #{run_id} not found"))
            }),
        }
    }
}

#[derive(Args)]
struct ModelArgs {
    /// Model name (Anthropic claude-* or OpenAI gpt-*/o*).
    #[arg(long, default_value = DEFAULT_MODEL, help_heading = "Model and method")]
    model: String,
}

#[derive(Args)]
struct OutputArgs {
    /// Print findings as benchmark JSON.
    #[arg(long, help_heading = "Output")]
    json: bool,

    /// Print findings as SARIF 2.1.0 JSON.
    #[arg(long, help_heading = "Output")]
    sarif: bool,
}

impl OutputArgs {
    fn check(&self) -> Result<(), String> {
        if self.json && self.sarif {
            return Err(
                "--json and --sarif cannot be combined; choose one output format".to_owned(),
            );
        }
        Ok(())
    }

    /// Prints the findings of a run in the format asked for, if any.
    fn print(&self, store: &Store, run_id: i64) -> Result<(), String> {
        if self.sarif {
            println!("{}", sarif_text(store, run_id)?);
        } else if self.json {
            let judge_rows = to_judge_findings_with_store(store, &list_findings(store, run_id)?);
            let text = serde_json::to_string_pretty(&judge_rows)
                .map_err(|e| format!("cannot serialize findings: {e}"))?;
            println!("{text}");
        }
        Ok(())
    }
}

#[derive(Args)]
struct DataArgs {
    /// Folder for saved runs (defaults to ~/.sekiwake).
    #[arg(long, value_name = "PATH")]
    data_dir: Option<PathBuf>,
}

impl DataArgs {
    fn path(self) -> Result<PathBuf, String> {
        self.data_dir.map_or_else(default_data_dir, Ok)
    }

    fn store(self) -> Result<Store, String> {
        Store::open(&self.path()?)
    }
}

/// Thin CLI adapter: parses arguments, delegates all decisions to core contexts,
/// and formats output for TUI, plain CLI, or structured JSON.
pub async fn run_cli() -> Result<(), String> {
    if std::env::args_os().len() == 1 {
        print!("{FIRST_STEPS}");
        return Ok(());
    }
    let cli = Cli::try_parse().unwrap_or_else(|err| {
        if let Some(hint) = moved_flag_hint(&err) {
            eprintln!("error: {hint}");
            std::process::exit(2);
        }
        err.exit()
    });
    let Some(command) = cli.command else {
        return review(cli.review).await;
    };
    match command {
        Command::Open { run, url, data } => {
            // Checked here so a wrong address is an error before the screen opens.
            live_url(url.as_deref())?;
            let store = data.store()?;
            let run_id = match run {
                Some(id) => {
                    mcp::ensure_run_exists(&store, id)?;
                    id
                }
                None => mcp::tool_list_runs(&store, 1)?["runs"][0]["id"]
                    .as_i64()
                    .ok_or_else(|| format!("no saved runs yet. {FIRST_RUN}"))?,
            };
            if !std::io::stdout().is_terminal() {
                return Err(format!(
                    "`sekiwake open` needs a terminal. For text, run `sekiwake report {run_id}`"
                ));
            }
            browse(BrowseContext { store, url }, run_id).await
        }
        Command::Runs { data } => print_runs(&data.store()?),
        Command::Verify(args) => verify(args).await,
        Command::Replay(args) if args.assert_fixed => assert_fixed(args).await,
        Command::Replay(args) => replay(args).await,
        Command::Report {
            run,
            format,
            output,
            data,
        } => {
            let store = data.store()?;
            let text = match format {
                ReportFormat::Markdown => to_markdown_report(&store, run)?,
                ReportFormat::Html => to_html_report(&store, run)?,
                ReportFormat::Sarif => {
                    mcp::ensure_run_exists(&store, run)?;
                    sarif_text(&store, run)? + "\n"
                }
            };
            match output {
                Some(file) => {
                    fs::write(&file, text)
                        .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
                    eprintln!("wrote {}", file.display());
                }
                None => print!("{text}"),
            }
            Ok(())
        }
        Command::Ui { port, url, data } => {
            let target = live_url(url.as_deref())?;
            serve_ui(data.store()?, port, target).await
        }
        Command::Mcp { data } => serve_mcp(data.store()?).await,
        Command::Check => {
            print!("{}", format_environment_check());
            Ok(())
        }
        Command::Demo { data } => demo(&data.path()?),
    }
}

const FIRST_RUN: &str =
    "Review a repository with `sekiwake <repo>`, or save a sample run with `sekiwake demo`";

/// One sentence naming the command that replaced a flag of an earlier release.
fn moved_flag_hint(err: &clap::Error) -> Option<String> {
    if err.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    let ContextValue::String(unknown) = err.get(ContextKind::InvalidArg)? else {
        return None;
    };
    let (flag, command) = MOVED_FLAGS.iter().find(|(flag, _)| flag == unknown)?;
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let run = args
        .iter()
        .enumerate()
        .find_map(|(i, arg)| match arg.split_once('=') {
            Some((name, value)) if name == *flag => Some(value.to_owned()),
            _ if arg == flag => args.get(i + 1).cloned(),
            _ => None,
        })
        .filter(|value| value.parse::<i64>().is_ok())
        .unwrap_or_else(|| "RUN".to_owned());
    Some(format!(
        "{flag} is now a command: run `{}`",
        command.replace("RUN", &run)
    ))
}

fn sarif_text(store: &Store, run_id: i64) -> Result<String, String> {
    let detailed = list_findings_detailed(store, run_id)?;
    serde_json::to_string_pretty(&to_sarif_json(store, run_id, &detailed))
        .map_err(|e| format!("cannot serialize SARIF findings: {e}"))
}

fn print_runs(store: &Store) -> Result<(), String> {
    let listed = mcp::tool_list_runs(store, i64::MAX)?;
    let runs = listed["runs"].as_array().map_or(&[][..], Vec::as_slice);
    if runs.is_empty() {
        println!("No saved runs yet. {FIRST_RUN}");
    }
    for run in runs {
        let text = |key: &str| run[key].as_str().unwrap_or_default();
        println!(
            "#{:<4} {} UTC  {:<9}  {:>3} finding(s), {} open  {}",
            run["id"].as_i64().unwrap_or_default(),
            text("created_at").replace('T', " ").get(..16).unwrap_or(""),
            text("status"),
            run["findings_total"].as_i64().unwrap_or_default(),
            run["findings_active"],
            text("repo_path")
        );
    }
    Ok(())
}

/// ` --data-dir <path>` for a printed command, or nothing when the default folder is used.
fn data_dir_flag(data_dir: &Path) -> String {
    if default_data_dir().is_ok_and(|default| default == data_dir) {
        return String::new();
    }
    let path = data_dir.display().to_string();
    if path.contains(|c: char| !(c.is_alphanumeric() || "/._-".contains(c))) {
        return format!(" --data-dir '{}'", path.replace('\'', r"'\''"));
    }
    format!(" --data-dir {path}")
}

fn demo(data_dir: &Path) -> Result<(), String> {
    let seeded = seed_demo_run(data_dir)?;
    let store = Store::open(data_dir)?;
    println!(
        "Sekiwake demo seeded (run #{}, $0 API keys) -> {}",
        seeded.run_id,
        seeded.repo_dir.display()
    );
    for f in &list_findings_detailed(&store, seeded.run_id)? {
        println!(
            "- [#{} {}] {} ({}:{}-{}) [{}]",
            f.id,
            f.severity,
            f.name,
            f.file_path,
            f.line_start,
            f.line_end,
            format_quality_badge(&f.quality)
        );
    }
    let (run, dir) = (seeded.run_id, data_dir_flag(data_dir));
    println!();
    println!("Next steps:");
    println!("  sekiwake open {run}{dir}");
    println!("  sekiwake report {run}{dir}");
    println!("  sekiwake report {run} --format html --output report.html{dir}");
    println!("  sekiwake ui{dir}");
    Ok(())
}

/// Tries to prove the findings of a saved run, live or in the Digital Twin.
async fn verify(args: VerifyArgs) -> Result<(), String> {
    args.output.check()?;
    let run_id = args.run;
    if args.proof.url.is_some() == args.proof.twin {
        return Err(format!(
            "choose one way to verify: `sekiwake verify {run_id} --url http://127.0.0.1:3000` for a running copy of the app, or `sekiwake verify {run_id} --twin` for the offline sandbox"
        ));
    }
    let model_id = args.model.model;
    let budget = args.limits.budget();
    budget.validate(&[&model_id])?;
    let live_url = args.proof.live_url()?;
    let (_, model) = build_live_model(&model_id)?;
    let store = args.data.store()?;
    let repo_path = args.source.path(&store, run_id)?;
    if let Some(target_url) = &live_url {
        let lv = verify_existing_run_live(
            &store, run_id, &repo_path, &model_id, model, target_url, budget,
        )
        .await?;
        eprintln!(
            "live verify run #{run_id} | attempted: {} | executed_proofs: {} | skipped_static_only: {} | tokens: {} in / {} out (cache: {}r / {}w)",
            lv.attempted,
            lv.executed_proofs,
            lv.skipped_static_only,
            lv.usage.input_tokens,
            lv.usage.output_tokens,
            lv.usage.cache_read_tokens,
            lv.usage.cache_write_tokens
        );
        warn_failed_proofs(lv.attempted, &lv.failures);
    } else {
        let twin_cfg = args.proof.twin_config();
        let tv = verify_existing_run_twin(
            &store, run_id, &repo_path, &model_id, model, &twin_cfg, budget,
        )
        .await?;
        eprintln!(
            "digital twin run #{run_id} | attempted: {} | executed_proofs: {} | blocked: {} | skipped_static_only: {} | tokens: {} in / {} out (cache: {}r / {}w)",
            tv.attempted,
            tv.executed_proofs,
            tv.blocked,
            tv.skipped_static_only,
            tv.usage.input_tokens,
            tv.usage.output_tokens,
            tv.usage.cache_read_tokens,
            tv.usage.cache_write_tokens
        );
        warn_failed_proofs(tv.attempted, &tv.failures);
    }
    args.output.print(&store, run_id)
}

fn warn_failed_proofs(attempted: usize, failures: &[String]) {
    if let Some(first) = failures.first() {
        eprintln!(
            "warning: {} of {attempted} proof attempts failed (first error: {first}). Run the same command again.",
            failures.len()
        );
    }
}

/// Replays the saved proofs of a run without a model.
async fn replay(args: ReplayArgs) -> Result<(), String> {
    let replay_id = args.run;
    let twin_cfg = args.proof.twin_config();
    let live_url = args.proof.live_url()?;
    let store = args.data.store()?;
    let repo_path = args.source.path(&store, replay_id)?;
    let findings = list_findings(&store, replay_id)?;
    let mut replayed = 0usize;
    let mut passed = 0usize;
    let mut fixed = 0usize;
    let mut errors = 0usize;
    for f in &findings {
        let (label, reason) =
            match replay_http_proof(&store, f.id, live_url.as_ref(), &repo_path).await {
                None => continue,
                Some(Err(e)) => {
                    errors += 1;
                    ("ERROR", e)
                }
                Some(Ok(res)) => {
                    replayed += 1;
                    let label = if res.reproduced {
                        passed += 1;
                        "REPRODUCED"
                    } else if res.verified_fixed {
                        fixed += 1;
                        "VERIFIED_FIXED"
                    } else {
                        "INCONCLUSIVE"
                    };
                    (label, res.reason)
                }
            };
        println!("replay finding #{} ({}): {label} ({reason})", f.id, f.name);
    }
    if args.proof.twin || live_url.is_none() {
        let outcomes = replay_run_twins(&store, replay_id, &repo_path, &twin_cfg).await?;
        for res in outcomes {
            replayed += 1;
            if res.reproduced {
                passed += 1;
            } else if res.verified_fixed {
                fixed += 1;
            }
            let fname = findings
                .iter()
                .find(|f| f.id == res.finding_id)
                .map(|f| f.name.as_str())
                .unwrap_or("finding");
            let label = if res.reproduced {
                "EXECUTED"
            } else if res.verified_fixed {
                "VERIFIED_FIXED"
            } else {
                "INCONCLUSIVE"
            };
            println!(
                "replay twin finding #{} [{}] ({}): {} ({})",
                res.finding_id, res.recipe, fname, label, res.reason
            );
        }
    }
    println!(
        "replayed {replayed} saved proof(s): {passed} still vulnerable, {fixed} verified_fixed ($0 LLM cost)"
    );
    if errors > 0 {
        eprintln!("warning: {errors} saved HTTP proof(s) could not be replayed");
    }
    if errors > 0 && replayed == 0 {
        return Err(format!(
            "no saved proof of run #{replay_id} could be replayed"
        ));
    }
    Ok(())
}

/// Replays the saved proofs of a run and fails unless every one is verified_fixed.
async fn assert_fixed(args: ReplayArgs) -> Result<(), String> {
    let assert_id = args.run;
    let twin_cfg = args.proof.twin_config();
    let live_url = args.proof.live_url()?;
    let store = args.data.store()?;
    let repo_path = args.source.path(&store, assert_id)?;
    let findings = list_findings(&store, assert_id)?;
    let mut replayed = 0usize;
    let mut fixed_count = 0usize;
    let run_twins = args.proof.twin || live_url.is_none();
    for f in &findings {
        let results =
            assert_fixed_proofs(&store, f, live_url.as_ref(), &repo_path, run_twins).await?;
        for res in results {
            let (label, reason) = match res {
                Ok(res) if res.verified_fixed => {
                    fixed_count += 1;
                    ("VERIFIED_FIXED", res.reason)
                }
                Ok(res) if res.reproduced => ("STILL_VULNERABLE", res.reason),
                Ok(res) => ("INCONCLUSIVE", res.reason),
                Err(e) => ("ERROR", e),
            };
            replayed += 1;
            println!(
                "assert-fixed finding #{} ({}): {label} ({reason})",
                f.id, f.name
            );
        }
    }
    if run_twins {
        let outcomes = assert_fixed_twins(&store, assert_id, &repo_path, &twin_cfg).await?;
        for res in outcomes {
            replayed += 1;
            let label = if res.verified_fixed {
                fixed_count += 1;
                "VERIFIED_FIXED"
            } else if res.reproduced {
                "STILL_VULNERABLE"
            } else {
                "INCONCLUSIVE"
            };
            let fname = findings
                .iter()
                .find(|f| f.id == res.finding_id)
                .map(|f| f.name.as_str())
                .unwrap_or("finding");
            println!(
                "assert-fixed twin finding #{} [{}] ({}): {} ({})",
                res.finding_id, res.recipe, fname, label, res.reason
            );
        }
    }
    println!(
        "assert-fixed run #{assert_id}: {fixed_count}/{replayed} VERIFIED_FIXED ($0 LLM cost)"
    );
    if replayed == 0 {
        return Err(format!(
            "assert-fixed failed for run #{assert_id}: 0 saved proofs were replayed"
        ));
    }
    if fixed_count < replayed {
        return Err(format!(
            "assert-fixed failed for run #{assert_id}: {fixed_count}/{replayed} proofs verified_fixed"
        ));
    }
    Ok(())
}

/// Reviews a repository.
async fn review(cli: ReviewArgs) -> Result<(), String> {
    let data_dir = cli.data.path()?;
    cli.output.check()?;
    let budget = cli.limits.budget();
    budget.validate(&[
        &cli.model.model,
        cli.planner_model.as_deref().unwrap_or(&cli.model.model),
    ])?;
    let live_url = cli.proof.live_url()?;
    let twin = cli.proof.twin.then(|| cli.proof.twin_config());
    let Some(repo) = cli.repo else {
        return Err("name the repository to review, for example `sekiwake ./my-app`".to_owned());
    };
    let named = repo.to_string_lossy();
    if Cli::command().find_subcommand(named.as_ref()).is_some() {
        return Err(format!(
            "put the command first, as in `sekiwake {named} --help`, or write ./{named} to review the folder of that name"
        ));
    }
    if !repo.is_dir() {
        return Err(format!(
            "target repository not found: {named}. For the list of commands, run `sekiwake --help`"
        ));
    }

    let threat_model = ThreatModelMode::parse(&cli.threat_model)?;

    // Check provider key(s) before opening DB or starting any work.
    let (provider, model) = build_live_model(&cli.model.model)?;
    let planner_model = match cli.planner_model.as_deref() {
        Some(pm) if pm.trim() != cli.model.model.trim() => Some(build_live_model(pm)?.1),
        _ => None,
    };

    let diff_scope = if cli.diff.is_some() || cli.staged {
        Some(git_diff_changed_files(
            &repo,
            cli.diff.as_deref(),
            cli.staged,
        )?)
    } else {
        None
    };

    let store = Store::open(&data_dir)?;
    let goal = cli.goal.unwrap_or_else(|| default_goal(&repo));
    let use_tui =
        !cli.output.json && !cli.output.sarif && !cli.plain && std::io::stdout().is_terminal();

    if use_tui {
        let live = Arc::new(Mutex::new(LiveState {
            status: "starting".to_owned(),
            ..Default::default()
        }));
        let target_name = repo
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| repo.display().to_string());
        let model_id = cli.model.model.clone();
        let cfg = RunConfig {
            repo_root: repo,
            goal,
            model_id: cli.model.model,
            provider_name: provider.as_str().to_owned(),
            model,
            planner_model,
            threat_model,
            enable_sweep: !cli.no_sweep,
            enable_variant_analysis: !cli.no_variant_analysis,
            max_parallel_workers: cli.workers,
            limit_turns: cli.limits.limit,
            budget,
            live_url: live_url.clone(),
            twin: twin.clone(),
            live: Some(live.clone()),
        };
        let run_store = store.clone();
        let review =
            tokio::spawn(async move { run_review_with_diff(&run_store, cfg, diff_scope).await });
        let tui_live = live.clone();
        let ctx = BrowseContext {
            store: store.clone(),
            url: live_url.as_ref().map(|u| u.origin().to_owned()),
        };
        let tui_res =
            tokio::task::spawn_blocking(move || run_tui(ctx, &target_name, &model_id, tui_live))
                .await
                .map_err(|e| format!("tui task failed: {e}"));
        let closing = close_tui_run(&store, &live, review, &data_dir).await?;
        println!("{closing}");
        return tui_res?;
    }

    let summary = run_until_ctrl_c(
        &store,
        RunConfig {
            repo_root: repo,
            goal,
            model_id: cli.model.model,
            provider_name: provider.as_str().to_owned(),
            model,
            planner_model,
            threat_model,
            enable_sweep: !cli.no_sweep,
            enable_variant_analysis: !cli.no_variant_analysis,
            max_parallel_workers: cli.workers,
            limit_turns: cli.limits.limit,
            budget,
            live_url,
            twin,
            live: None,
        },
        diff_scope,
    )
    .await?;
    print_warning(&summary);

    if !summary.skipped.is_empty() {
        eprintln!("not reviewed: {}", summary.skipped.join("; "));
    }
    if cli.output.sarif {
        eprintln!(
            "run #{} | files: {} | {} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | {} | stop: {}",
            summary.run_id,
            summary.indexed_files,
            summary.coverage,
            summary.findings.len(),
            summary.usage.input_tokens,
            summary.usage.output_tokens,
            summary.usage.cache_read_tokens,
            summary.usage.cache_write_tokens,
            summary.spend,
            summary.stop_reason
        );
        let detailed = list_findings_detailed(&store, summary.run_id)?;
        let sarif = to_sarif_json(&store, summary.run_id, &detailed);
        let text = serde_json::to_string_pretty(&sarif)
            .map_err(|e| format!("cannot serialize SARIF findings: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    if cli.output.json {
        eprintln!(
            "run #{} | files: {} | {} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | {} | stop: {}",
            summary.run_id,
            summary.indexed_files,
            summary.coverage,
            summary.findings.len(),
            summary.usage.input_tokens,
            summary.usage.output_tokens,
            summary.usage.cache_read_tokens,
            summary.usage.cache_write_tokens,
            summary.spend,
            summary.stop_reason
        );
        let judge_rows = to_judge_findings_with_store(&store, &summary.findings);
        let text = serde_json::to_string_pretty(&judge_rows)
            .map_err(|e| format!("cannot serialize findings: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    println!(
        "run #{} | files: {} | {} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | {} | stop: {}",
        summary.run_id,
        summary.indexed_files,
        summary.coverage,
        summary.findings.len(),
        summary.usage.input_tokens,
        summary.usage.output_tokens,
        summary.usage.cache_read_tokens,
        summary.usage.cache_write_tokens,
        summary.spend,
        summary.stop_reason
    );
    let detailed = list_findings_detailed(&store, summary.run_id)?;
    for f in &detailed {
        println!(
            "- [#{} {}] {} ({}:{}-{}) [{}]{}\n  {}",
            f.id,
            f.severity,
            f.name,
            f.file_path,
            f.line_start,
            f.line_end,
            format_quality_badge(&f.quality),
            f.possible_duplicate_of
                .map(|id| format!(" [possible duplicate of #{id}]"))
                .unwrap_or_default(),
            f.summary
        );
    }
    Ok(())
}

/// Runs a review without a live view. Ctrl-C ends the run now: dropping the review settles
/// its record, so the next command does not find a run that looks alive.
pub async fn run_until_ctrl_c(
    store: &Store,
    cfg: RunConfig,
    diff_scope: Option<Vec<String>>,
) -> Result<RunSummary, String> {
    tokio::select! {
        res = run_review_with_diff(store, cfg, diff_scope) => res,
        Ok(()) = tokio::signal::ctrl_c() => Err(
            "stopped by Ctrl-C. Findings recorded so far are kept; open them with `sekiwake open`".to_owned(),
        ),
    }
}

fn print_warning(summary: &RunSummary) {
    if let Some(warning) = &summary.warning {
        eprintln!("warning: {warning}");
    }
}

/// Ends the review once the terminal UI has closed. Returns the closing message, or
/// the error that failed the run. A run that was still going is recorded as stopped.
pub async fn close_tui_run(
    store: &Store,
    live: &LiveHandle,
    review: tokio::task::JoinHandle<Result<RunSummary, String>>,
    data_dir: &Path,
) -> Result<String, String> {
    review.abort();
    let (run_id, ending, warning) = match review.await {
        Ok(res) => {
            let summary = res?;
            (summary.run_id, summary.status, summary.warning)
        }
        Err(join) => {
            if join.is_panic() {
                let msg = format!("the review crashed: {join}. Run the same command again.");
                stop_run(store, live, Some(&msg))?;
                return Err(msg);
            }
            match stop_run(store, live, None)? {
                Some(id) => (id, "stopped".to_owned(), None),
                None => return Ok("Stopped before the run started. Nothing was saved.".to_owned()),
            }
        }
    };
    let mut out = String::new();
    if let Some(warning) = warning {
        let _ = writeln!(out, "warning: {warning}");
    }
    let count = list_findings(store, run_id)?.len();
    let _ = write!(
        out,
        "Run #{run_id} {ending}, {count} finding(s) recorded. View them with:\n  sekiwake open {run_id}{}",
        data_dir_flag(data_dir)
    );
    Ok(out)
}

/// Result returned by `seed_demo_run` for CLI and integration tests.
#[derive(Debug, Clone)]
pub struct DemoSeedResult {
    pub run_id: i64,
    pub repo_dir: PathBuf,
    pub finding_ids: Vec<i64>,
}

/// Detects local CodeQL CLI availability via `CODEQL_HOME` / `PATH` and checks
/// cached `$HOME/.codeql/packages/codeql` language packs without spawning processes.
pub fn detect_codeql() -> Option<(PathBuf, Vec<String>)> {
    let mut bin_path = None;
    if let Some(home) = std::env::var_os("CODEQL_HOME") {
        let cand = PathBuf::from(home).join("codeql");
        if cand.is_file() {
            bin_path = Some(cand);
        }
    }
    if bin_path.is_none()
        && let Some(path_var) = std::env::var_os("PATH")
    {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("codeql");
            if cand.is_file() {
                bin_path = Some(cand);
                break;
            }
        }
    }
    let bin = bin_path?;
    let mut packs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let pkg_dir = PathBuf::from(home).join(".codeql/packages/codeql");
        for lang in ["javascript", "python"] {
            let pack_name = format!("{lang}-all");
            if pkg_dir.join(&pack_name).is_dir() {
                packs.push(pack_name);
            }
        }
    }
    Some((bin, packs))
}

fn env_key_present(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// Formats the zero-key `sekiwake check` environment readiness report.
/// Reports ONLY `set`/`unset` for API keys (never key values).
pub fn format_environment_check() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "sekiwake {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out);

    let anth_set = env_key_present("ANTHROPIC_API_KEY");
    let oai_set = env_key_present("OPENAI_API_KEY");
    let _ = writeln!(out, "Provider API keys:");
    let _ = writeln!(
        out,
        "  ANTHROPIC_API_KEY: {}",
        if anth_set { "set" } else { "unset" }
    );
    let _ = writeln!(
        out,
        "  OPENAI_API_KEY:    {}",
        if oai_set { "set" } else { "unset" }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "Offline Digital Twin images (local Docker):");
    for img in [
        DEFAULT_TWIN_C_IMAGE,
        DEFAULT_TWIN_FOUNDRY_IMAGE,
        DEFAULT_TWIN_NODE_IMAGE,
    ] {
        let status = if has_local_image(img) {
            "available"
        } else {
            "not found"
        };
        let _ = writeln!(out, "  {img}: {status}");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "Optional static analyzers:");
    match detect_codeql() {
        Some((path, packs)) => {
            let pack_info = if packs.is_empty() {
                "no cached packs".to_owned()
            } else {
                format!("packs: {}", packs.join(", "))
            };
            let _ = writeln!(out, "  codeql: available ({}, {pack_info})", path.display());
        }
        None => {
            let _ = writeln!(
                out,
                "  codeql: not found (optional; tree-sitter and ast-grep variant analysis work without it)"
            );
        }
    }

    if !anth_set && !oai_set {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Tip: run `sekiwake demo` for a sample run that needs no API key."
        );
    }
    out
}

/// Replays the saved HTTP proof of one finding. `None` means it never had one; a
/// proof that exists but cannot be replayed is an error, so no caller loses count of it.
async fn replay_http_proof(
    store: &Store,
    finding_id: i64,
    target: Option<&ScopedTarget>,
    repo_root: &Path,
) -> Option<Result<ProofRunResult, String>> {
    match (load_saved_proof(store, finding_id), target) {
        (Ok(None), _) => None,
        (Err(e), _) => Some(Err(e)),
        (Ok(Some(_)), Some(t)) => Some(replay_saved_proof(store, finding_id, t, repo_root).await),
        (Ok(Some(_)), None) => Some(Err(
            "this HTTP proof needs --url, for example --url http://127.0.0.1:3000".to_owned(),
        )),
    }
}

/// Seeds a realistic, self-contained local demo repository and SQLite run
/// inside `data_dir` with zero API keys, zero network traffic, and zero Docker calls.
pub fn seed_demo_run(data_dir: &Path) -> Result<DemoSeedResult, String> {
    let repo_dir = data_dir.join("demo-repo");
    fs::create_dir_all(repo_dir.join("routes"))
        .map_err(|e| format!("cannot create demo routes dir: {e}"))?;
    fs::create_dir_all(repo_dir.join("src"))
        .map_err(|e| format!("cannot create demo src dir: {e}"))?;
    fs::create_dir_all(repo_dir.join("lib"))
        .map_err(|e| format!("cannot create demo lib dir: {e}"))?;

    fs::write(
        repo_dir.join("routes/search.js"),
        "export async function searchCatalog(req, res, db) {\n  const term = req.query.q || '';\n  const sql = \"SELECT id, title FROM items WHERE title LIKE '%\" + term + \"%'\";\n  const rows = await db.query(sql);\n  return res.json({ items: rows });\n}\n",
    )
    .map_err(|e| format!("cannot write demo routes/search.js: {e}"))?;
    fs::write(
        repo_dir.join("routes/eval.js"),
        "export function calcPreview(req, res) {\n  const expr = String(req.query.expr || '0');\n  const value = Function('return (' + expr + ')')();\n  return res.json({ result: value });\n}\n",
    )
    .map_err(|e| format!("cannot write demo routes/eval.js: {e}"))?;
    fs::write(
        repo_dir.join("src/parser.c"),
        "#include <string.h>\n\nint parse_header_tag(const char *input) {\n    char tag[16];\n    strcpy(tag, input);\n    return (int)strlen(tag);\n}\n",
    )
    .map_err(|e| format!("cannot write demo src/parser.c: {e}"))?;
    fs::write(
        repo_dir.join("lib/auth.js"),
        "import crypto from 'node:crypto';\n\nexport function verifySessionMac(expected, provided) {\n  const a = Buffer.from(String(expected));\n  const b = Buffer.from(String(provided));\n  if (a.length !== b.length) return false;\n  return crypto.timingSafeEqual(a, b);\n}\n",
    )
    .map_err(|e| format!("cannot write demo lib/auth.js: {e}"))?;

    let store = Store::open(data_dir)?;
    let indexed = index_repo(&store, &repo_dir)?;

    let (run_id, goal_id, intent_http_id, intent_c_id): (i64, i64, i64, i64) =
        store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO runs(
                    target_id, commit_sha, goal, model, provider, limit_turns,
                    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
                    status, stop_reason, finished_at
                 ) VALUES (
                    ?1, 'demo-local-0001',
                    'Zero-key local security review demonstration across HTTP, JS, and C trust boundaries',
                    'demo-offline', 'demo', 24, 0, 0, 0, 0,
                    'completed', 'demo_seeded', strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 )",
                params![indexed.target_id],
            )
            .map_err(|e| format!("insert demo run failed: {e}"))?;
            let rid = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'begin', 'open', 'core', '{\"demo\":true}')",
                params![rid],
            )
            .map_err(|e| format!("insert demo begin node failed: {e}"))?;
            let begin_id = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'goal', 'met', 'planner', '{\"summary\":\"Review demo API routes and native parser\"}')",
                params![rid],
            )
            .map_err(|e| format!("insert demo goal node failed: {e}"))?;
            let gid = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                params![rid, begin_id, gid],
            )
            .map_err(|e| format!("insert demo begin->goal edge failed: {e}"))?;

            let digest_payload = json!({
                "content": "Demo threat model: untrusted query parameters enter routes/search.js and routes/eval.js; untrusted header strings enter src/parser.c; lib/auth.js uses constant-time MAC comparison."
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'digest', 'active', 'threat-model', ?2)",
                params![rid, digest_payload],
            )
            .map_err(|e| format!("insert demo digest node failed: {e}"))?;
            let digest_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'derived_from')",
                params![rid, gid, digest_id],
            )
            .map_err(|e| format!("insert demo digest edge failed: {e}"))?;

            let intent_http_payload = json!({
                "summary": "Audit SQL and dynamic expression sinks in routes/search.js and routes/eval.js",
                "scope_paths": "routes/search.js, routes/eval.js",
                "rationale": "HTTP query inputs flow directly into database and evaluator calls."
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'intent', 'done', 'worker-1', ?2)",
                params![rid, intent_http_payload],
            )
            .map_err(|e| format!("insert demo http intent failed: {e}"))?;
            let i_http = conn.last_insert_rowid();

            let intent_c_payload = json!({
                "summary": "Audit stack buffer bounds in src/parser.c",
                "scope_paths": "src/parser.c",
                "rationale": "Fixed stack buffer receives unbounded header string."
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'intent', 'done', 'worker-2', ?2)",
                params![rid, intent_c_payload],
            )
            .map_err(|e| format!("insert demo c intent failed: {e}"))?;
            let i_c = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                params![rid, gid, i_http],
            )
            .map_err(|e| format!("insert demo intent edge failed: {e}"))?;
            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                params![rid, gid, i_c],
            )
            .map_err(|e| format!("insert demo intent edge failed: {e}"))?;

            let fact_payload = json!({
                "summary": "verifySessionMac uses crypto.timingSafeEqual after length check",
                "file_path": "lib/auth.js",
                "untested_dimensions": "key_rotation"
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'fact', 'guard_verified', 'worker-1', ?2)",
                params![rid, fact_payload],
            )
            .map_err(|e| format!("insert demo fact failed: {e}"))?;
            let fact_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'yields')",
                params![rid, i_http, fact_id],
            )
            .map_err(|e| format!("insert demo fact edge failed: {e}"))?;

            conn.execute(
                "INSERT INTO activity(run_id, node_id, worker, kind, tool, is_error, summary)
                 VALUES (?1, ?2, 'demo-seeder', 'tool_use', 'demo_seed', 0, 'Seeded local demo repository and verified proof artifacts at $0')",
                params![rid, gid],
            )
            .map_err(|e| format!("insert demo activity failed: {e}"))?;

            Ok((rid, gid, i_http, i_c))
        })?;

    mark_lines_read(
        &store,
        indexed.target_id,
        goal_id,
        "lib/auth.js",
        1,
        i64::MAX,
    )?;

    // Finding 1: Critical SQLi with executed HTTP proof + redacted http_exchange + replayable ProofSpec.
    let f1 = record_finding(
        &store,
        NewFinding {
            run_id,
            target_id: indexed.target_id,
            parent_node_id: intent_http_id,
            worker: "worker-1",
            repo_root: &repo_dir,
            vuln_class: "sql_injection",
            name: "Unsanitized SQL interpolation in catalog search",
            severity: "critical",
            summary: "req.query.q is concatenated directly into a raw SQL LIKE statement.",
            counterevidence: "Checked routes/search.js lines 1-6; no parameterized query or escaping is applied.",
            file_path: "routes/search.js",
            line_start: 2,
            line_end: 4,
            report_md: "User input from `req.query.q` is concatenated directly into `db.query(sql)` without bound parameters. Replace string concatenation with parameterized placeholders.",
            force_register: true,
        },
    )?;

    let demo_http_spec = ProofSpec {
        oracle: ProofOracle::Computed,
        auth_sessions: vec![],
        jwt_sessions: vec![],
        setup: None,
        control: ProbeRequest {
            method: "GET".to_owned(),
            path: "/api/search?q=widgets".to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: String::new(),
            cred_ref: None,
        },
        probe: ProbeRequest {
            method: "GET".to_owned(),
            path: "/api/search?q=%27%20UNION%20SELECT%20{{A}}*{{B}},%27x%27--".to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: String::new(),
            cred_ref: None,
        },
        witness: None,
        rationale: "Differential negative-control query returns normal catalog items while the UNION probe returns a product that only the database computed.".to_owned(),
    };
    let probe_ex = RawExchange {
        method: "GET".to_owned(),
        path: "/api/search?q=%27%20UNION%20SELECT%201009*1013,%27x%27--".to_owned(),
        url: "http://127.0.0.1:3000/api/search?q=%27%20UNION%20SELECT%201009*1013,%27x%27--".to_owned(),
        peer_addr: "127.0.0.1:3000".to_owned(),
        status: 200,
        location: String::new(),
        req_head_redacted: "GET /api/search?q=%27%20UNION%20SELECT%201009*1013,%27x%27-- HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nAuthorization: [REDACTED]\r\nAccept: application/json\r\n".to_owned(),
        resp_head_redacted: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: [REDACTED]\r\n".to_owned(),
        req_body_bytes: Vec::new(),
        resp_body: "{\"items\":[{\"id\":1,\"title\":\"widgets\"},{\"id\":1022117,\"title\":\"x\"}]}".to_owned(),
        resp_body_bytes: b"{\"items\":[{\"id\":1,\"title\":\"widgets\"},{\"id\":1022117,\"title\":\"x\"}]}".to_vec(),
        set_cookies: Vec::new(),
    };
    let ctrl_ex = RawExchange {
        method: "GET".to_owned(),
        path: "/api/search?q=widgets".to_owned(),
        url: "http://127.0.0.1:3000/api/search?q=widgets".to_owned(),
        peer_addr: "127.0.0.1:3000".to_owned(),
        status: 200,
        location: String::new(),
        req_head_redacted: "GET /api/search?q=widgets HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nAuthorization: [REDACTED]\r\nAccept: application/json\r\n".to_owned(),
        resp_head_redacted: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".to_owned(),
        req_body_bytes: Vec::new(),
        resp_body: "{\"items\":[{\"id\":1,\"title\":\"widgets\"}]}".to_owned(),
        resp_body_bytes: b"{\"items\":[{\"id\":1,\"title\":\"widgets\"}]}".to_vec(),
        set_cookies: Vec::new(),
    };
    let baseline = ProofBaseline::of(None, &ctrl_ex);
    commit_http_proof(
        &store,
        f1.id,
        &demo_http_spec,
        &ProofRunResult {
            reproduced: true,
            verified_fixed: false,
            passed_replays: 3,
            total_replays: 3,
            reason: "The proof worked 3 out of 3 times".to_owned(),
            audit_log: vec![
                "trial 1/3: computed 1019*1031=1050589: probe_hit=true (status 200), ctrl_hit=false (status 200)".to_owned(),
                "trial 2/3: computed 1021*1033=1054693: probe_hit=true (status 200), ctrl_hit=false (status 200)".to_owned(),
                "trial 3/3: computed 1009*1013=1022117: probe_hit=true (status 200), ctrl_hit=false (status 200)".to_owned(),
            ],
            last_probe: Some(probe_ex),
            last_control: Some(ctrl_ex),
            baseline: Some(baseline),
        },
    )?;

    // Finding 2: High C stack buffer overflow with offline Digital Twin ASan log + replayable twin_spec.
    let f2 = record_finding(
        &store,
        NewFinding {
            run_id,
            target_id: indexed.target_id,
            parent_node_id: intent_c_id,
            worker: "worker-2",
            repo_root: &repo_dir,
            vuln_class: "buffer_overflow",
            name: "Unbounded strcpy into 16-byte stack buffer in parse_header_tag",
            severity: "high",
            summary: "strcpy copies caller-supplied header input into a fixed 16-byte stack array without length validation.",
            counterevidence: "Checked src/parser.c lines 3-7; no bounds check or strnlen guard before strcpy.",
            file_path: "src/parser.c",
            line_start: 3,
            line_end: 6,
            report_md: "Replacing `strcpy(tag, input)` with bounded `snprintf(tag, sizeof(tag), \"%s\", input)` or explicit length validation eliminates the stack buffer overflow.",
            force_register: true,
        },
    )?;

    let twin_spec = json!({
        "recipe": "c_harness",
        "image": DEFAULT_TWIN_C_IMAGE,
        "target_files": ["src/parser.c"],
        "harness_c": "#include <stdio.h>\nint parse_header_tag(const char *input);\nint main(int argc, char **argv) {\n  FILE *f = fopen(argv[1], \"rb\");\n  if (!f) return 2;\n  char buf[128] = {0};\n  size_t n = fread(buf, 1, sizeof(buf) - 1, f);\n  buf[n] = '\\0';\n  fclose(f);\n  return parse_header_tag(buf) < 0;\n}\n",
        "probe_input": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "control_input": "demo-tag",
        "rationale": "32-byte input overflows 16-byte stack buffer in src/parser.c while 8-byte control exits 0 cleanly.",
        "reproduced": true,
        "reason": "The sanitizer reported the overflow in parser.c. The normal input ran without a report"
    })
    .to_string();
    let twin_probe_out = TwinOutput {
        exit_code: 1,
        timed_out: false,
        stdout: String::new(),
        stderr: "ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff00001010\nWRITE of size 33 at 0x7fff00001010 thread T0\n    #0 parse_header_tag /work/src/parser.c:5\n".to_owned(),
    };
    let twin_ctrl_out = TwinOutput {
        exit_code: 0,
        timed_out: false,
        stdout: String::new(),
        stderr: String::new(),
    };
    commit_twin_proof(
        &store,
        f2.id,
        "c_harness",
        &twin_spec,
        &twin_probe_out,
        &twin_ctrl_out,
        true,
        "The sanitizer reported the overflow in parser.c. The normal input ran without a report",
    )?;

    // Finding 3: Medium static source_trace finding in routes/eval.js.
    let f3 = record_finding(
        &store,
        NewFinding {
            run_id,
            target_id: indexed.target_id,
            parent_node_id: intent_http_id,
            worker: "worker-1",
            repo_root: &repo_dir,
            vuln_class: "code_injection",
            name: "Dynamic Function evaluation on query parameter expr",
            severity: "medium",
            summary: "req.query.expr is evaluated dynamically via the Function constructor.",
            counterevidence: "Checked routes/eval.js lines 1-5; no allowlist parser restricts expression syntax.",
            file_path: "routes/eval.js",
            line_start: 2,
            line_end: 4,
            report_md: "Replace dynamic `Function(...)` evaluation with a strict numeric arithmetic parser.",
            force_register: true,
        },
    )?;

    Ok(DemoSeedResult {
        run_id,
        repo_dir,
        finding_ids: vec![f1.id, f2.id, f3.id],
    })
}
