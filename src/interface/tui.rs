use std::io::{self, Stdout};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode};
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

use crate::investigation::{LiveHandle, LiveState};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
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

    let mut selected: usize = 0;
    loop {
        let snap = live
            .lock()
            .map(|g| g.clone())
            .map_err(|_| "live state lock poisoned".to_owned())?;
        if !snap.findings.is_empty() && selected >= snap.findings.len() {
            selected = snap.findings.len() - 1;
        }

        terminal
            .draw(|frame| draw(frame, target_name, model_id, &snap, selected))
            .map_err(|e| format!("tui draw failed: {e}"))?;

        if event::poll(Duration::from_millis(120)).map_err(|e| format!("tui poll failed: {e}"))?
            && let Event::Key(key) = event::read().map_err(|e| format!("tui read failed: {e}"))?
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Down | KeyCode::Char('j') => {
                    if !snap.findings.is_empty() && selected + 1 < snap.findings.len() {
                        selected += 1;
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    selected = selected.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn draw(frame: &mut Frame, target: &str, model: &str, state: &LiveState, selected: usize) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(frame.area());

    let header_text = format!(
        " sekiwake | target: {target} | model: {model} | status: {} | calls: {} | surfaces: {}/{} | tokens: {} in / {} out ({}r/{}w) ",
        state.status,
        state.tool_calls,
        state.coverage.entry_points_audited,
        state.coverage.entry_points_total,
        state.usage.input_tokens,
        state.usage.output_tokens,
        state.usage.cache_read_tokens,
        state.usage.cache_write_tokens,
    );
    let header = Paragraph::new(header_text)
        .block(Block::default().borders(Borders::ALL).title("Run"))
        .style(Style::default().fg(Color::Cyan));
    frame.render_widget(header, chunks[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(chunks[1]);

    let items: Vec<ListItem> = if state.findings.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            if state.done {
                "No findings recorded."
            } else {
                "Hunting for findings..."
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
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", f.severity.to_uppercase()),
                        Style::default().fg(sev_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!("{} ({}:{})", f.name, f.file_path, f.line_start)),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!("Findings ({})", state.findings.len())),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut list_state = ListState::default();
    if !state.findings.is_empty() {
        list_state.select(Some(selected));
    }
    frame.render_stateful_widget(list, body[0], &mut list_state);

    let right_text = if let Some(err) = &state.error {
        format!("Error: {err}")
    } else if let Some(f) = state.findings.get(selected) {
        format!(
            "Title: {}\nSeverity: {} | Class: {} | Proof: {}\nLocation: {}:{}-{}\n\nSummary:\n{}\n\nGuard check:\n{}\n\nTrace:\n{}",
            f.name,
            f.severity,
            f.vuln_class,
            f.proof_level,
            f.file_path,
            f.line_start,
            f.line_end,
            f.summary,
            f.counterevidence,
            f.report_md
        )
    } else {
        let tail: Vec<&str> = state
            .recent_activity
            .iter()
            .rev()
            .take(20)
            .map(String::as_str)
            .collect();
        if tail.is_empty() {
            "Waiting for first tool call...".to_owned()
        } else {
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        }
    };
    let right_title = if state.findings.is_empty() {
        "Activity"
    } else {
        "Finding Proof"
    };
    let detail = Paragraph::new(right_text)
        .block(Block::default().borders(Borders::ALL).title(right_title))
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, body[1]);

    let footer = Paragraph::new(" j/k or Up/Down: select finding | q or Esc: quit ")
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, chunks[2]);
}
