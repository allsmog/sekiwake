use std::io::{self, Stdout};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::investigation::{LiveHandle, LiveState, TokenUsage, estimate_usage_cost_usd};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Findings,
    Activity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusPane {
    List,
    Detail,
}

#[derive(Debug, Clone, Copy)]
struct TuiViewState {
    tab: ActiveTab,
    focus: FocusPane,
    selected: usize,
    detail_scroll: u16,
    activity_scroll: u16,
    follow_activity: bool,
}

impl Default for TuiViewState {
    fn default() -> Self {
        Self {
            tab: ActiveTab::Findings,
            focus: FocusPane::List,
            selected: 0,
            detail_scroll: 0,
            activity_scroll: 0,
            follow_activity: true,
        }
    }
}

impl TuiViewState {
    fn clamp_for(&mut self, snap: &LiveState) {
        if snap.findings.is_empty() {
            self.selected = 0;
        } else if self.selected >= snap.findings.len() {
            self.selected = snap.findings.len() - 1;
        }
    }

    /// Processes a single keypress. Returns `true` when the operator quits.
    fn handle_key(&mut self, code: KeyCode, snap: &LiveState) -> bool {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char('1') => {
                self.tab = ActiveTab::Findings;
            }
            KeyCode::Char('2') => {
                self.tab = ActiveTab::Activity;
            }
            KeyCode::Tab => {
                self.tab = match self.tab {
                    ActiveTab::Findings => ActiveTab::Activity,
                    ActiveTab::Activity => ActiveTab::Findings,
                };
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if self.tab == ActiveTab::Findings {
                    self.focus = FocusPane::List;
                }
            }
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter => {
                if self.tab == ActiveTab::Findings {
                    self.focus = FocusPane::Detail;
                }
            }
            KeyCode::PageDown => match self.tab {
                ActiveTab::Findings => {
                    self.detail_scroll = self.detail_scroll.saturating_add(8);
                }
                ActiveTab::Activity => {
                    self.follow_activity = false;
                    self.activity_scroll = self.activity_scroll.saturating_add(8);
                }
            },
            KeyCode::PageUp => match self.tab {
                ActiveTab::Findings => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(8);
                }
                ActiveTab::Activity => {
                    self.follow_activity = false;
                    self.activity_scroll = self.activity_scroll.saturating_sub(8);
                }
            },
            KeyCode::Char('J') => {
                if self.tab == ActiveTab::Findings {
                    self.detail_scroll = self.detail_scroll.saturating_add(3);
                }
            }
            KeyCode::Char('K') => {
                if self.tab == ActiveTab::Findings {
                    self.detail_scroll = self.detail_scroll.saturating_sub(3);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => match self.tab {
                ActiveTab::Findings => match self.focus {
                    FocusPane::List => {
                        if !snap.findings.is_empty() && self.selected + 1 < snap.findings.len() {
                            self.selected += 1;
                            self.detail_scroll = 0;
                        }
                    }
                    FocusPane::Detail => {
                        self.detail_scroll = self.detail_scroll.saturating_add(1);
                    }
                },
                ActiveTab::Activity => {
                    self.follow_activity = false;
                    self.activity_scroll = self.activity_scroll.saturating_add(1);
                }
            },
            KeyCode::Up | KeyCode::Char('k') => match self.tab {
                ActiveTab::Findings => match self.focus {
                    FocusPane::List => {
                        if self.selected > 0 {
                            self.selected -= 1;
                            self.detail_scroll = 0;
                        }
                    }
                    FocusPane::Detail => {
                        self.detail_scroll = self.detail_scroll.saturating_sub(1);
                    }
                },
                ActiveTab::Activity => {
                    self.follow_activity = false;
                    self.activity_scroll = self.activity_scroll.saturating_sub(1);
                }
            },
            KeyCode::Home | KeyCode::Char('g') => match self.tab {
                ActiveTab::Findings => self.detail_scroll = 0,
                ActiveTab::Activity => {
                    self.follow_activity = false;
                    self.activity_scroll = 0;
                }
            },
            KeyCode::End | KeyCode::Char('G') if self.tab == ActiveTab::Activity => {
                self.follow_activity = true;
            }
            _ => {}
        }
        false
    }
}

/// Raw mode turns Ctrl-C into a plain key, so it has to quit like `q` does.
fn is_ctrl_c(key: &KeyEvent) -> bool {
    key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
}

fn compute_cache_hit_pct(usage: TokenUsage) -> f64 {
    let denom = usage
        .input_tokens
        .saturating_add(usage.cache_read_tokens)
        .saturating_add(usage.cache_write_tokens);
    if denom == 0 {
        0.0
    } else {
        (usage.cache_read_tokens as f64 / denom as f64) * 100.0
    }
}

fn proof_badge_parts(proof_level: &str) -> (&'static str, Style) {
    if proof_level.eq_ignore_ascii_case("executed") {
        (
            "EXECUTED",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else if proof_level.eq_ignore_ascii_case("signal_only") {
        (
            "SIGNAL_ONLY",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        (
            "SOURCE_TRACE",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Gray)
                .add_modifier(Modifier::BOLD),
        )
    }
}

/// Runs the interactive ratatui viewer while `live` is updated by the review task.
pub fn run_tui(target_name: &str, model_id: &str, live: LiveHandle) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("cannot enable raw mode: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| format!("cannot enter alternate screen: {e}"))?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal: Terminal<CrosstermBackend<Stdout>> =
        Terminal::new(backend).map_err(|e| format!("cannot init terminal: {e}"))?;

    let mut view = TuiViewState::default();
    loop {
        let snap = live
            .lock()
            .map(|g| g.clone())
            .map_err(|_| "live state lock poisoned".to_owned())?;
        view.clamp_for(&snap);

        terminal
            .draw(|frame| draw(frame, target_name, model_id, &snap, view))
            .map_err(|e| format!("tui draw failed: {e}"))?;

        if event::poll(Duration::from_millis(120)).map_err(|e| format!("tui poll failed: {e}"))?
            && let Event::Key(key) = event::read().map_err(|e| format!("tui read failed: {e}"))?
            && (is_ctrl_c(&key) || view.handle_key(key.code, &snap))
        {
            break;
        }
    }
    Ok(())
}

fn draw(frame: &mut Frame, target: &str, model: &str, state: &LiveState, view: TuiViewState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let est_cost = match &state.spend {
        Some(spend) => spend.cost_usd,
        None => estimate_usage_cost_usd(model, state.usage),
    }
    .map_or("unpriced".to_owned(), |cost| format!("${cost:.2}"));
    let cache_pct = compute_cache_hit_pct(state.usage);
    let status_color = if state.error.is_some() || state.status == "failed" {
        Color::Red
    } else if state.done && state.warning.is_none() {
        Color::Green
    } else {
        Color::Yellow
    };

    let header_line = Line::from(vec![
        Span::styled(
            " SEKIWAKE ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" target:{target} | model:{model} | status:")),
        Span::styled(
            state.status.as_str(),
            Style::default()
                .fg(status_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " | calls:{} | files read:{}/{} | surfaces:{}/{} | ",
            state.tool_calls,
            state.coverage.modules_audited,
            state.coverage.modules_total,
            state.coverage.entry_points_audited,
            state.coverage.entry_points_total,
        )),
        Span::styled(
            est_cost,
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | cache:"),
        Span::styled(
            format!("{cache_pct:.1}%"),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " | tok:{}in/{}out ",
            state.usage.input_tokens, state.usage.output_tokens,
        )),
    ]);
    let header = Paragraph::new(header_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title("Run Telemetry"),
    );
    frame.render_widget(header, chunks[0]);

    let exec_count = state
        .findings
        .iter()
        .filter(|f| f.proof_level == "executed")
        .count();
    let active_tab_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let inactive_tab_style = Style::default().fg(Color::Gray);
    let tab_bar = Paragraph::new(Line::from(vec![
        Span::raw(" "),
        Span::styled(
            format!(" 1:Findings ({}) ", state.findings.len()),
            if view.tab == ActiveTab::Findings {
                active_tab_style
            } else {
                inactive_tab_style
            },
        ),
        Span::raw("  "),
        Span::styled(
            format!(" 2:Activity ({}) ", state.recent_activity.len()),
            if view.tab == ActiveTab::Activity {
                active_tab_style
            } else {
                inactive_tab_style
            },
        ),
        Span::raw("   "),
        Span::styled(
            format!(" EXECUTED: {exec_count} "),
            if exec_count > 0 {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ),
        Span::styled(
            format!("  {}", state.warning.as_deref().unwrap_or_default()),
            Style::default().fg(Color::Yellow),
        ),
    ]));
    frame.render_widget(tab_bar, chunks[1]);

    match view.tab {
        ActiveTab::Findings => draw_findings_tab(frame, chunks[2], state, view),
        ActiveTab::Activity => draw_activity_tab(frame, chunks[2], state, view),
    }

    let footer_text = match view.tab {
        ActiveTab::Findings => {
            " 1:Findings  2:Activity  Tab:switch  h/l:pane  j/k:select/scroll  PgUp/PgDn:scroll detail  q/Esc/Ctrl-C:quit "
        }
        ActiveTab::Activity => {
            " 1:Findings  2:Activity  Tab:switch  j/k/PgUp/PgDn:scroll  g:top  G:follow latest  q/Esc/Ctrl-C:quit "
        }
    };
    let footer = Paragraph::new(footer_text).style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, chunks[3]);
}

fn draw_findings_tab(
    frame: &mut Frame,
    area: ratatui::layout::Rect,
    state: &LiveState,
    view: TuiViewState,
) {
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    let items: Vec<ListItem> = if state.findings.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            if state.done {
                "No findings recorded."
            } else {
                "Hunting for findings... (press 2 for live Activity)"
            },
            Style::default().fg(Color::DarkGray),
        )))]
    } else {
        state
            .findings
            .iter()
            .map(|f| {
                let sev_color = match f.severity.as_str() {
                    "critical" => Color::Red,
                    "high" => Color::LightRed,
                    "medium" => Color::Yellow,
                    _ => Color::Gray,
                };
                let (p_label, p_style) = proof_badge_parts(&f.proof_level);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", f.severity.to_uppercase()),
                        Style::default().fg(sev_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!(" {p_label} "), p_style),
                    Span::raw(format!(" {} ({}:{})", f.name, f.file_path, f.line_start)),
                ]))
            })
            .collect()
    };

    let list_border = if view.focus == FocusPane::List {
        Color::Cyan
    } else {
        Color::DarkGray
    };
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(list_border))
                .title(format!("Findings ({})", state.findings.len())),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut list_state = ListState::default();
    if !state.findings.is_empty() {
        list_state.select(Some(view.selected));
    }
    frame.render_stateful_widget(list, body[0], &mut list_state);

    let detail_border = if view.focus == FocusPane::Detail {
        Color::Cyan
    } else {
        Color::DarkGray
    };
    let (right_title, detail_lines) = if let Some(err) = &state.error {
        (
            "Error".to_owned(),
            vec![Line::from(Span::styled(
                format!("Error: {err}"),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ))],
        )
    } else if let Some(f) = state.findings.get(view.selected) {
        let (p_label, p_style) = proof_badge_parts(&f.proof_level);
        let sev_color = match f.severity.as_str() {
            "critical" => Color::Red,
            "high" => Color::LightRed,
            "medium" => Color::Yellow,
            _ => Color::Gray,
        };
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    format!(" {} ", f.severity.to_uppercase()),
                    Style::default()
                        .fg(Color::Black)
                        .bg(sev_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(format!(" {p_label} "), p_style),
                Span::raw(" "),
                Span::styled(
                    f.name.as_str(),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Class: ", Style::default().fg(Color::DarkGray)),
                Span::raw(f.vuln_class.as_str()),
                Span::styled("  |  Location: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{}:{}-{}", f.file_path, f.line_start, f.line_end),
                    Style::default().fg(Color::Cyan),
                ),
            ]),
            Line::raw(""),
            Line::from(Span::styled(
                "Summary",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
        ];
        for l in f.summary.lines() {
            lines.push(Line::raw(l.to_owned()));
        }
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Counterevidence / Guard Check",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        for l in f.counterevidence.lines() {
            lines.push(Line::raw(l.to_owned()));
        }
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Proof & Analysis Trace",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )));
        for l in f.report_md.lines() {
            lines.push(Line::raw(l.to_owned()));
        }
        let title = if view.detail_scroll > 0 {
            format!("Finding Proof (scroll +{})", view.detail_scroll)
        } else {
            "Finding Proof".to_owned()
        };
        (title, lines)
    } else {
        let mut lines = Vec::new();
        if state.recent_activity.is_empty() {
            lines.push(Line::from(Span::styled(
                "Waiting for first tool call...",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            for ev in state.recent_activity.iter().rev().take(24).rev() {
                lines.push(Line::raw(ev.clone()));
            }
        }
        ("Live Activity Preview".to_owned(), lines)
    };

    let detail = Paragraph::new(detail_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(detail_border))
                .title(right_title),
        )
        .wrap(Wrap { trim: false })
        .scroll((view.detail_scroll, 0));
    frame.render_widget(detail, body[1]);
}

fn draw_activity_tab(
    frame: &mut Frame,
    area: ratatui::layout::Rect,
    state: &LiveState,
    view: TuiViewState,
) {
    let inner_height = area.height.saturating_sub(2) as usize;
    let total = state.recent_activity.len();
    let max_scroll = total.saturating_sub(inner_height) as u16;
    let scroll_y = if view.follow_activity {
        max_scroll
    } else {
        view.activity_scroll.min(max_scroll)
    };

    let lines: Vec<Line> = if state.recent_activity.is_empty() {
        vec![Line::from(Span::styled(
            "Waiting for first tool call...",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .recent_activity
            .iter()
            .enumerate()
            .map(|(i, ev)| {
                let style = if ev.contains("error") || ev.contains("ERROR") || ev.contains("failed")
                {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default().fg(Color::White)
                };
                Line::from(vec![
                    Span::styled(
                        format!("{:>4} ", i + 1),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(ev.as_str(), style),
                ])
            })
            .collect()
    };

    let mode_tag = if view.follow_activity {
        "FOLLOW"
    } else {
        "SCROLL"
    };
    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(format!(
                    "Live Activity ({total} events) [{mode_tag} +{scroll_y}]"
                )),
        )
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));
    frame.render_widget(panel, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::FindingRecord;
    use ratatui::backend::TestBackend;

    fn sample_state() -> LiveState {
        LiveState {
            status: "verifying".to_owned(),
            tool_calls: 14,
            recent_activity: vec![
                "[planner] add_intent routes/login.ts".to_owned(),
                "[w1] read_file routes/login.ts".to_owned(),
                "[twin] ASan stack-buffer-overflow reproduced".to_owned(),
            ],
            findings: vec![
                FindingRecord {
                    id: 1,
                    vuln_class: "sql_injection".to_owned(),
                    name: "Unsanitized SQL query".to_owned(),
                    severity: "critical".to_owned(),
                    summary: "Direct concatenation into SQL query.".to_owned(),
                    counterevidence: "No parameterized query found.".to_owned(),
                    proof_level: "executed".to_owned(),
                    file_path: "routes/login.ts".to_owned(),
                    line_start: 10,
                    line_end: 14,
                    report_md: "Line 1\nLine 2\nLine 3\nLine 4\nLine 5\nLine 6\nLine 7\nLine 8\nLine 9\nLine 10".to_owned(),
                },
                FindingRecord {
                    id: 2,
                    vuln_class: "auth_bypass".to_owned(),
                    name: "Missing role check".to_owned(),
                    severity: "high".to_owned(),
                    summary: "Admin route lacks middleware.".to_owned(),
                    counterevidence: "Inspected router mount.".to_owned(),
                    proof_level: "source_trace".to_owned(),
                    file_path: "routes/admin.ts".to_owned(),
                    line_start: 22,
                    line_end: 26,
                    report_md: "Trace details.".to_owned(),
                },
            ],
            usage: TokenUsage {
                input_tokens: 100_000,
                output_tokens: 10_000,
                cache_read_tokens: 300_000,
                cache_write_tokens: 0,
            },
            ..LiveState::default()
        }
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tui_renders_spend_cache_hit_tabs_proof_badges_and_scrolls() {
        let snap = sample_state();
        assert!((compute_cache_hit_pct(snap.usage) - 75.0).abs() < 0.01);

        let backend = TestBackend::new(140, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut view = TuiViewState::default();

        terminal
            .draw(|f| draw(f, "demo-repo", "claude-sonnet-4-5", &snap, view))
            .unwrap();
        let screen1 = buffer_text(&terminal);
        assert!(
            screen1.contains("$0.54"),
            "expected live USD spend in header: {screen1}"
        );
        assert!(
            screen1.contains("cache:75.0%"),
            "expected cache hit % in header: {screen1}"
        );
        assert!(screen1.contains("1:Findings (2)"));
        assert!(screen1.contains("2:Activity (3)"));
        assert!(screen1.contains("EXECUTED"));
        assert!(screen1.contains("SOURCE_TRACE"));

        // Focus detail pane and scroll with j/k/PgDn/PgUp.
        assert!(!view.handle_key(KeyCode::Char('l'), &snap));
        assert_eq!(view.focus, FocusPane::Detail);
        assert!(!view.handle_key(KeyCode::Char('j'), &snap));
        assert_eq!(view.detail_scroll, 1);
        assert!(!view.handle_key(KeyCode::PageDown, &snap));
        assert_eq!(view.detail_scroll, 9);
        assert!(!view.handle_key(KeyCode::PageUp, &snap));
        assert_eq!(view.detail_scroll, 1);

        // Toggle to Activity tab with '2' even though findings exist!
        assert!(!view.handle_key(KeyCode::Char('2'), &snap));
        assert_eq!(view.tab, ActiveTab::Activity);
        terminal
            .draw(|f| draw(f, "demo-repo", "claude-sonnet-4-5", &snap, view))
            .unwrap();
        let screen2 = buffer_text(&terminal);
        assert!(screen2.contains("Live Activity (3 events)"));
        assert!(screen2.contains("ASan stack-buffer-overflow reproduced"));

        // Quit on 'q' and on Ctrl-C, but not on a plain 'c'.
        assert!(view.handle_key(KeyCode::Char('q'), &snap));
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(is_ctrl_c(&ctrl_c));
        assert!(!is_ctrl_c(&KeyEvent::from(KeyCode::Char('c'))));
    }
}
