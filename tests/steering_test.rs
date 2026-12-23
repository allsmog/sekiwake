use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use strands::ContentBlock;
use strands::testing::MockTurn;
use strands::types::ToolUseBlock;

use sekiwake::interface::handle_api_request;
use sekiwake::investigation::{
    LiveHandle, LiveState, RunBudget, RunConfig, ThreatModelMode, cancel_live_run,
    cancel_live_worker, is_worker_cancelled, pause_live, push_live_steering, resume_live,
    run_review, take_pending_steering, wait_if_paused,
};
use sekiwake::platform::Store;
use sekiwake::runtime::fake_model;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sekiwake-steering-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn request_text(req: &strands::models::ModelRequest) -> String {
    let mut out = String::new();
    for msg in &req.messages {
        for block in &msg.content {
            match block {
                ContentBlock::Text(t) => {
                    out.push_str(&t.text);
                    out.push('\n');
                }
                ContentBlock::ToolResult(tr) => {
                    for c in &tr.content {
                        if let strands::types::ToolResultContent::Text(t) = c {
                            out.push_str(&t.text);
                            out.push('\n');
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

#[tokio::test]
async fn pause_resume_and_cancel_unblock_wait_if_paused_cleanly() {
    assert!(wait_if_paused(&None, None).await);

    let live: LiveHandle = Arc::new(Mutex::new(LiveState::default()));
    pause_live(&live);
    let waiter = {
        let h = Some(live.clone());
        tokio::spawn(async move { wait_if_paused(&h, None).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished(), "waiter must stay paused");
    resume_live(&live);
    let resumed = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("resumed waiter should unblock")
        .unwrap();
    assert!(resumed);

    pause_live(&live);
    let w1 = {
        let h = Some(live.clone());
        tokio::spawn(async move { wait_if_paused(&h, Some("worker-r1-1")).await })
    };
    let w2 = {
        let h = Some(live.clone());
        tokio::spawn(async move { wait_if_paused(&h, Some("worker-r1-2")).await })
    };
    tokio::time::sleep(Duration::from_millis(90)).await;
    cancel_live_worker(&live, "worker-r1-1");
    assert!(is_worker_cancelled(&Some(live.clone()), "worker-r1-1"));
    assert!(!is_worker_cancelled(&Some(live.clone()), "worker-r1-2"));
    let r1 = tokio::time::timeout(Duration::from_secs(2), w1)
        .await
        .expect("cancelled worker waiter should unblock")
        .unwrap();
    assert!(!r1, "cancelled worker must get false");
    assert!(!w2.is_finished(), "uncancelled worker must stay paused");
    cancel_live_run(&live);
    let r2 = tokio::time::timeout(Duration::from_secs(2), w2)
        .await
        .expect("run cancel must unblock all paused waiters")
        .unwrap();
    assert!(!r2);
}

#[tokio::test]
async fn push_live_steering_reaches_planner_prompt_unframed_and_drains_queue() {
    let root = temp_dir("planner-steer");
    let repo = root.join("repo");
    let data = root.join("data");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/auth.js"),
        "function login(req, db) { return db.query('SELECT * FROM u WHERE e=' + req.body.email); }\n",
    )
    .unwrap();

    let live: LiveHandle = Arc::new(Mutex::new(LiveState::default()));
    push_live_steering(&live, "Prioritize auth bypass in src/auth.js first");

    let model = fake_model([
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "add_intent",
            "p1",
            json!({
                "summary": "Audit auth login query",
                "scope_paths": "src/auth.js",
                "rationale": "Operator steering priority"
            }),
        ))]),
        MockTurn::text("Dispatched."),
        MockTurn::text("Done."),
        MockTurn::text(
            r#"{"candidates":[{"vuln_class":"sqli","name":"SQL","file_path":"src/auth.js"}]}"#,
        ),
        MockTurn::text(r#"{"checks":[{"id":1,"real":false}]}"#),
    ]);
    let spy = model.clone();

    let store = Store::open(&data).unwrap();
    let summary = run_review(
        &store,
        RunConfig {
            repo_root: repo,
            goal: "Review auth".to_owned(),
            model_id: "claude-haiku-5-5".to_owned(),
            provider_name: "anthropic".to_owned(),
            model,
            planner_model: None,
            threat_model: ThreatModelMode::None,
            enable_sweep: true,
            enable_variant_analysis: false,
            max_parallel_workers: 1,
            limit_turns: 16,
            budget: RunBudget::default(),
            live_url: None,
            twin: None,
            live: Some(live.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(summary.status, "completed");

    let reqs = spy.requests();
    assert!(!reqs.is_empty());
    let planner_prompt = request_text(&reqs[0]);
    let heading_pos = planner_prompt
        .find("## Operator Steering Guidance")
        .expect("planner prompt must contain Operator Steering Guidance heading");
    assert!(
        planner_prompt.contains("Prioritize auth bypass in src/auth.js first"),
        "steering note missing from planner prompt:\n{planner_prompt}"
    );
    if let Some(untrusted_pos) = planner_prompt.find("<untrusted_data") {
        assert!(
            heading_pos < untrusted_pos,
            "operator steering must appear above untrusted_data framing"
        );
    }
    let check = request_text(reqs.last().unwrap());
    let note = "Operator guidance:\n- Prioritize auth bypass in src/auth.js first";
    assert!(check.contains(note), "{check}");
    assert!(
        take_pending_steering(&Some(live.clone())).is_empty(),
        "pending_steering queue must be drained by planner"
    );
    assert_eq!(
        live.lock().unwrap().steering_notes,
        vec!["Prioritize auth bypass in src/auth.js first"]
    );
    assert!(live.lock().unwrap().active_workers.is_empty());
    assert!(live.lock().unwrap().done);

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn mid_worker_steering_appends_guidance_outside_untrusted_frame() {
    let root = temp_dir("worker-steer");
    let repo = root.join("repo");
    let data = root.join("data");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/token.js"),
        "function verify(tok) { return jwt.decode(tok); }\n",
    )
    .unwrap();

    let live: LiveHandle = Arc::new(Mutex::new(LiveState::default()));
    let model = fake_model([
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "add_intent",
            "p1",
            json!({
                "summary": "Audit JWT verification",
                "scope_paths": "src/token.js",
                "rationale": "Token validation"
            }),
        ))]),
        MockTurn::text("Planned."),
        // Worker turn 1 waits briefly so the watcher pushes a note after the worker has started.
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "read_file",
            "w1",
            json!({"file_path": "src/token.js", "line_start": 1, "line_end": 5}),
        ))])
        .with_delay(Duration::from_millis(160)),
        MockTurn::text("Inspected guidance."),
    ]);
    let spy = model.clone();

    let live_watch = live.clone();
    let watcher = tokio::spawn(async move {
        for _ in 0..80 {
            if !live_watch.lock().unwrap().active_workers.is_empty() {
                tokio::time::sleep(Duration::from_millis(40)).await;
                push_live_steering(&live_watch, "Check jwt.decode vs jwt.verify");
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let store = Store::open(&data).unwrap();
    let summary = run_review(
        &store,
        RunConfig {
            repo_root: repo,
            goal: "Review JWT".to_owned(),
            model_id: "claude-haiku-5-5".to_owned(),
            provider_name: "anthropic".to_owned(),
            model,
            planner_model: None,
            threat_model: ThreatModelMode::None,
            enable_sweep: false,
            enable_variant_analysis: false,
            max_parallel_workers: 1,
            limit_turns: 16,
            budget: RunBudget::default(),
            live_url: None,
            twin: None,
            live: Some(live.clone()),
        },
    )
    .await
    .unwrap();
    watcher.await.unwrap();
    assert_eq!(summary.status, "completed");

    let reqs = spy.requests();
    let last_req = request_text(reqs.last().expect("worker turn 2 request"));
    let close_tag = last_req
        .find("</untrusted_data ")
        .expect("read_file result must preserve untrusted_data closing tag");
    let guidance_pos = last_req
        .find("[Operator guidance]: Check jwt.decode vs jwt.verify")
        .expect("mid-worker steering note must reach worker turn 2");
    assert!(
        guidance_pos > close_tag,
        "operator guidance must appear outside untrusted_data framing"
    );

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn cancel_live_run_stops_cleanly_and_preserves_saved_findings() {
    let root = temp_dir("cancel-run");
    let repo = root.join("repo");
    let data = root.join("data");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/login.js"),
        "function login(req, db) { return db.query('SELECT * FROM users WHERE u=' + req.body.u); }\n",
    )
    .unwrap();

    let live: LiveHandle = Arc::new(Mutex::new(LiveState::default()));
    let model = fake_model([
        // Round 1 planner dispatches 1 intent (limit_turns=30 => 2 rounds normally).
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "add_intent",
            "p1",
            json!({
                "summary": "Audit login SQL",
                "scope_paths": "src/login.js",
                "rationale": "SQL sink"
            }),
        ))]),
        MockTurn::text("Planned round 1."),
        // Worker records a finding, then pauses briefly before calling read_file.
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "record_finding",
            "w1",
            json!({
                "vuln_class": "sql_injection",
                "name": "SQLi in login",
                "severity": "critical",
                "file_path": "src/login.js",
                "line_start": 1,
                "line_end": 1,
                "counterevidence": "Checked src/login.js; no parameterization or validation.",
                "summary": "req.body.u concatenated directly into SQL query",
                "report_md": "Unsanitized req.body.u reaches db.query."
            }),
        ))]),
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "read_file",
            "w2",
            json!({"file_path": "src/login.js"}),
        ))])
        .with_delay(Duration::from_millis(160)),
        MockTurn::text("Should not execute."),
        // Extra round 2 turn that must never be reached once cancelled.
        MockTurn::text("Round 2 should never run."),
    ]);

    let live_watch = live.clone();
    let watcher = tokio::spawn(async move {
        for _ in 0..100 {
            if !live_watch.lock().unwrap().findings.is_empty() {
                cancel_live_run(&live_watch);
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let store = Store::open(&data).unwrap();
    let summary = run_review(
        &store,
        RunConfig {
            repo_root: repo,
            goal: "Cancel mid-run".to_owned(),
            model_id: "claude-haiku-5-5".to_owned(),
            provider_name: "anthropic".to_owned(),
            model,
            planner_model: None,
            threat_model: ThreatModelMode::None,
            enable_sweep: false,
            enable_variant_analysis: false,
            max_parallel_workers: 1,
            limit_turns: 30,
            budget: RunBudget::default(),
            live_url: None,
            twin: None,
            live: Some(live.clone()),
        },
    )
    .await
    .unwrap();
    watcher.await.unwrap();

    assert_eq!(summary.stop_reason, "stopped_by_user");
    assert_eq!(summary.status, "stopped");
    assert_eq!(summary.findings.len(), 1);
    assert_eq!(summary.findings[0].name, "SQLi in login");
    assert!(live.lock().unwrap().active_workers.is_empty());
    assert!(live.lock().unwrap().done);

    let _ = fs::remove_dir_all(&root);
}

/// Reviews small files one request at a time and stops the run at the request after `sweep`.
/// Returns how many requests went out and what the summary lists as skipped.
async fn review_until_stop(tag: &str, files: usize, sweep: Vec<MockTurn>) -> (usize, String) {
    let root = temp_dir(tag);
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    for i in 0..files {
        let body = format!("eval(req.query.q{i});\n");
        fs::write(repo.join(format!("src/f{i}.js")), body).unwrap();
    }
    let live: LiveHandle = Arc::new(Mutex::new(LiveState::default()));
    let stopped = live.clone();
    let intent = json!({"summary": "Audit", "scope_paths": "src/f0.js", "rationale": "r"});
    let intent = ContentBlock::from(ToolUseBlock::new("add_intent", "p1", intent));
    let mut turns = vec![
        MockTurn::content([intent]),
        MockTurn::text("Planned."),
        MockTurn::text("Nothing found."),
    ];
    turns.extend(sweep);
    turns.push(MockTurn::error(move || {
        cancel_live_run(&stopped);
        strands::Error::other("connection closed")
    }));
    turns.extend([MockTurn::text("{}"), MockTurn::text("{}")]);
    let model = fake_model(turns);
    let store = Store::open(&root.join("data")).unwrap();
    let review = RunConfig {
        repo_root: repo,
        goal: "Stop in the middle".to_owned(),
        model_id: "claude-haiku-5-5".to_owned(),
        provider_name: "anthropic".to_owned(),
        model: model.clone(),
        planner_model: None,
        threat_model: ThreatModelMode::None,
        enable_sweep: true,
        enable_variant_analysis: false,
        max_parallel_workers: 1,
        limit_turns: 16,
        budget: RunBudget::default(),
        live_url: None,
        twin: None,
        live: Some(live),
    };
    let summary = run_review(&store, review).await.unwrap();
    assert_eq!(summary.stop_reason, "stopped_by_user");
    let _ = fs::remove_dir_all(&root);
    (model.requests().len(), summary.skipped.join("; "))
}

#[tokio::test]
async fn a_stop_during_the_checks_keeps_the_others_back() {
    let candidates: Vec<_> = (0..9)
        .map(|i| json!({"vuln_class": "x", "name": "eval", "file_path": format!("src/f{i}.js")}))
        .collect();
    let found = MockTurn::text(json!({"candidates": candidates}).to_string());
    // Three requests before the sweep, two for its nine files, and the first of two checks.
    let sweep = vec![found, MockTurn::text("{}")];
    let (requests, _) = review_until_stop("check-stop", 9, sweep).await;
    assert_eq!(requests, 6);
}

#[tokio::test]
async fn a_stop_during_the_sweep_keeps_the_other_requests_back() {
    // Three requests before the sweep, and the first of its three.
    let (requests, skipped) = review_until_stop("sweep-stop", 12, Vec::new()).await;
    assert_eq!(requests, 4);
    assert!(!skipped.contains("run limit"), "{skipped}");
}

#[tokio::test]
async fn cancel_live_worker_stops_only_target_worker_and_preserves_findings() {
    let root = temp_dir("cancel-worker");
    let repo = root.join("repo");
    let data = root.join("data");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.js"), "eval(req.query.a);\n").unwrap();
    fs::write(repo.join("src/b.js"), "eval(req.query.b);\n").unwrap();

    let live: LiveHandle = Arc::new(Mutex::new(LiveState::default()));
    let model = fake_model([
        MockTurn::content([
            ContentBlock::from(ToolUseBlock::new(
                "add_intent",
                "p1",
                json!({
                    "summary": "Audit file a",
                    "scope_paths": "src/a.js",
                    "rationale": "Eval in a"
                }),
            )),
            ContentBlock::from(ToolUseBlock::new(
                "add_intent",
                "p2",
                json!({
                    "summary": "Audit file b",
                    "scope_paths": "src/b.js",
                    "rationale": "Eval in b"
                }),
            )),
        ]),
        MockTurn::text("Planned two intents."),
        // Worker 1 saves finding 1, then delays so cancel_live_worker cancels only worker-r1-1.
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "record_finding",
            "w1a",
            json!({
                "vuln_class": "code_injection",
                "name": "Eval in a.js",
                "severity": "critical",
                "file_path": "src/a.js",
                "line_start": 1,
                "line_end": 1,
                "counterevidence": "Checked src/a.js; no validation before eval.",
                "summary": "eval on req.query.a",
                "report_md": "Direct eval on req.query.a."
            }),
        ))]),
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "read_file",
            "w1b",
            json!({"file_path": "src/a.js"}),
        ))])
        .with_delay(Duration::from_millis(160)),
        // Worker 2 runs unaffected and records finding 2.
        MockTurn::content([ContentBlock::from(ToolUseBlock::new(
            "record_finding",
            "w2a",
            json!({
                "vuln_class": "code_injection",
                "name": "Eval in b.js",
                "severity": "high",
                "file_path": "src/b.js",
                "line_start": 1,
                "line_end": 1,
                "counterevidence": "Checked src/b.js; no validation before eval.",
                "summary": "eval on req.query.b",
                "report_md": "Direct eval on req.query.b."
            }),
        ))]),
        MockTurn::text("Worker 2 done."),
    ]);

    let live_watch = live.clone();
    let watcher = tokio::spawn(async move {
        for _ in 0..100 {
            if !live_watch.lock().unwrap().findings.is_empty() {
                cancel_live_worker(&live_watch, "worker-r1-1");
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let store = Store::open(&data).unwrap();
    let summary = run_review(
        &store,
        RunConfig {
            repo_root: repo,
            goal: "Cancel single worker".to_owned(),
            model_id: "claude-haiku-5-5".to_owned(),
            provider_name: "anthropic".to_owned(),
            model,
            planner_model: None,
            threat_model: ThreatModelMode::None,
            enable_sweep: false,
            enable_variant_analysis: false,
            max_parallel_workers: 1,
            limit_turns: 16,
            budget: RunBudget::default(),
            live_url: None,
            twin: None,
            live: Some(live.clone()),
        },
    )
    .await
    .unwrap();
    watcher.await.unwrap();

    assert_eq!(summary.status, "completed");
    assert_eq!(summary.findings.len(), 2);
    let states: Vec<(String, String)> = store
        .with_conn(|conn| {
            let mut st = conn
                .prepare(
                    "SELECT owner, state FROM exploration_nodes
                     WHERE run_id = ?1 AND kind = 'intent' ORDER BY id ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = st
                .query_map([summary.run_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
        })
        .unwrap();
    assert_eq!(
        states,
        vec![
            ("worker-r1-1".to_owned(), "stopped".to_owned()),
            ("worker-r1-2".to_owned(), "done".to_owned()),
        ]
    );
    assert!(live.lock().unwrap().active_workers.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn public_web_api_live_reports_inactive_and_rejects_mutations_when_detached() {
    let root = temp_dir("web-detached");
    let store = Store::open(&root.join("data")).unwrap();

    let status = handle_api_request(&store, "GET", "/api/live", "").await;
    assert_eq!(status.status, 200);
    let body: Value = serde_json::from_str(&status.body).unwrap();
    assert_eq!(body["active"], false);
    assert_eq!(body["paused"], false);
    assert_eq!(body["cancel_run"], false);

    for endpoint in [
        "/api/live/pause",
        "/api/live/resume",
        "/api/live/steer",
        "/api/live/cancel",
    ] {
        let resp = handle_api_request(&store, "POST", endpoint, "{}").await;
        assert_eq!(resp.status, 409, "detached {endpoint} must return 409");
    }

    let _ = fs::remove_dir_all(&root);
}
