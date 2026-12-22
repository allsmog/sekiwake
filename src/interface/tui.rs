//! The terminal UI: watch a review while it runs, then read, replay, and triage what it found.
//! It draws a run and passes every action to the core, so it holds no rules of its own.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Stdout, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::{Frame, Terminal};
use serde_json::Value;

use crate::finding::{
    DetailedFinding, FindingRecord, HttpExchange, ProofDetail, TwinLog, list_findings_detailed,
    load_proof_detail, to_markdown_finding, update_finding_status,
};
use crate::governance::{confine_path, pipe_to_operator_program, run_operator_program};
use crate::investigation::{
    ActivityRow, LiveHandle, LiveState, ProofLane, ReplayOutcome, RunRow, TokenUsage,
    cancel_live_worker, classify_finding_lane, estimate_usage_cost_usd, list_runs, load_run,
    pause_live, push_live_steering, recent_activity, replay_finding, resume_live,
};
use crate::platform::Store;
use crate::surface::{CoverageCounts, coverage_counts};

/// Below this width the list and the open finding take turns instead of sharing the screen.
const WIDE: u16 = 100;
/// Prose wider than this is hard to read.
const MEASURE: usize = 100;
const MAX_RUNS_LISTED: i64 = 200;
const MAX_ACTIVITY_LISTED: i64 = 500;

const PLAIN: Style = Style::new();
const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);
const DIM: Style = Style::new().add_modifier(Modifier::DIM);
/// The one value that decided a proof. Reversed video works without color.
const DECIDING: Style = Style::new()
    .add_modifier(Modifier::BOLD)
    .add_modifier(Modifier::REVERSED);

/// What the command that opens the terminal UI already has.
#[derive(Clone)]
pub struct BrowseContext {
    pub store: Store,
    /// Address of the running app, needed to replay web proofs. The user can also type it.
    pub url: Option<String>,
}

/// Opens a saved run, with the other saved runs one key away.
pub async fn browse(ctx: BrowseContext, run_id: i64) -> Result<(), String> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(format!(
            "opening run #{run_id} needs a terminal; for text, run: sekiwake report {run_id}"
        ));
    }
    let app = App::open(ctx, run_id, tokio::runtime::Handle::current())?;
    tokio::task::spawn_blocking(move || run_app(app))
        .await
        .map_err(|e| format!("the terminal UI crashed: {e}"))?
}

/// Shows the review behind `live` while it runs, and stays open on the finished run. Call it
/// from a blocking thread of the runtime.
pub fn run_tui(
    ctx: BrowseContext,
    target_name: &str,
    model_id: &str,
    live: LiveHandle,
) -> Result<(), String> {
    let mut app = App::new(ctx, tokio::runtime::Handle::current());
    app.live = Some(Live {
        handle: live,
        state: LiveState::default(),
        target: target_name.to_owned(),
        model: model_id.to_owned(),
        started: Instant::now(),
    });
    run_app(app)
}

// ---------------------------------------------------------------------------------------------
// Terminal
// ---------------------------------------------------------------------------------------------

fn enter_terminal() -> io::Result<()> {
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)
}

fn leave_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
}

type PanicHook = Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static>;

/// Owns the screen. However the UI ends, the terminal goes back to how it was, and the
/// message of a panic is printed after that, where it can be read.
struct TerminalGuard {
    previous: Arc<PanicHook>,
    /// Panics of background work, which must not draw over the screen.
    held_back: Arc<Mutex<Vec<String>>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        let previous: Arc<PanicHook> = Arc::new(std::panic::take_hook());
        let held_back = Arc::new(Mutex::new(Vec::new()));
        let guard = Self {
            previous: previous.clone(),
            held_back: held_back.clone(),
        };
        let ui = std::thread::current().id();
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().id() == ui {
                leave_terminal();
                previous(info);
            } else if let Ok(mut held) = held_back.lock() {
                held.push(clean(&info.to_string()));
            }
        }));
        enter_terminal().map_err(|e| format!("cannot open the terminal UI: {e}; use --plain"))?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        leave_terminal();
        // The hook cannot be changed while this thread panics.
        if !std::thread::panicking() {
            let previous = self.previous.clone();
            std::panic::set_hook(Box::new(move |info| previous(info)));
        }
        for text in self.held_back.lock().iter().flat_map(|held| held.iter()) {
            eprintln!("warning: background work crashed: {text}");
        }
    }
}

/// What the outside world asked of the UI.
#[derive(Default)]
struct Signals {
    /// Leave the UI.
    stop: AtomicBool,
    /// The terminal is gone, or the process has to end.
    gone: AtomicBool,
    /// The screen is closed. From here a signal ends the process at once.
    closed: AtomicBool,
}

fn watch_signals(rt: &tokio::runtime::Handle, signals: Arc<Signals>) {
    rt.spawn(async move {
        #[cfg(unix)]
        let (mut term, mut hangup) = {
            use tokio::signal::unix::{SignalKind, signal};
            match (
                signal(SignalKind::terminate()),
                signal(SignalKind::hangup()),
            ) {
                (Ok(t), Ok(h)) => (t, h),
                _ => return,
            }
        };
        loop {
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => signals.gone.store(true, Ordering::SeqCst),
                _ = hangup.recv() => signals.gone.store(true, Ordering::SeqCst),
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
            if signals.closed.load(Ordering::SeqCst) {
                std::process::exit(130);
            }
            signals.stop.store(true, Ordering::SeqCst);
        }
    });
}

/// Runs the UI on its own thread. When the terminal disappears, reading keys never returns, so
/// the wait for that thread ends and the caller can still record the run as stopped.
fn run_app(mut app: App) -> Result<(), String> {
    let signals = Arc::new(Signals::default());
    watch_signals(&app.rt, signals.clone());
    let seen = signals.clone();
    let ui = std::thread::spawn(move || {
        let res = {
            let _guard = TerminalGuard::enter()?;
            event_loop(&mut app, &seen.stop)
        };
        if let Some(replay) = app.replay.take() {
            replay.task.abort();
            eprintln!(
                "Stopping the replay of finding #{}. An offline proof first ends its container.",
                replay.finding_id
            );
        }
        res
    });
    // A terminal can also go away without a signal. Then standard input stops being one.
    let had_terminal = io::stdin().is_terminal();
    let mut gone_for = 0;
    while !ui.is_finished() && gone_for < 8 {
        std::thread::sleep(Duration::from_millis(50));
        let gone =
            signals.gone.load(Ordering::SeqCst) || (had_terminal && !io::stdin().is_terminal());
        gone_for += i32::from(gone);
    }
    signals.closed.store(true, Ordering::SeqCst);
    if !ui.is_finished() {
        leave_terminal();
        return Err("the terminal went away".to_owned());
    }
    ui.join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn event_loop(app: &mut App, stop: &AtomicBool) -> Result<(), String> {
    let mut terminal: Terminal<CrosstermBackend<Stdout>> =
        Terminal::new(CrosstermBackend::new(io::stdout()))
            .map_err(|e| format!("cannot open the terminal UI: {e}"))?;
    loop {
        app.tick();
        terminal
            .draw(|frame| draw(frame, app))
            .map_err(|e| format!("cannot draw the terminal UI: {e}"))?;
        let mut wait = Duration::from_millis(120);
        // Take every waiting key before drawing again, so a held key does not lag.
        while event::poll(wait).map_err(|e| format!("cannot read keys: {e}"))? {
            wait = Duration::ZERO;
            let Event::Key(key) = event::read().map_err(|e| format!("cannot read keys: {e}"))?
            else {
                break;
            };
            match app.key(key) {
                Effect::None => {}
                Effect::Quit => return Ok(()),
                Effect::Copy(text) => app.say(copy_text(&text)),
                Effect::Edit(command) => {
                    leave_terminal();
                    let said = run_editor(&command);
                    enter_terminal().map_err(|e| format!("cannot reopen the terminal UI: {e}"))?;
                    // Not `clear`: it asks the terminal for the cursor and fails without an answer.
                    terminal
                        .size()
                        .and_then(|size| terminal.resize(size.into()))
                        .map_err(|e| format!("cannot reopen the terminal UI: {e}"))?;
                    // Ctrl-C inside the editor was meant for the editor.
                    stop.store(false, Ordering::SeqCst);
                    app.next_reload = Instant::now();
                    app.say(said);
                }
            }
        }
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Editor and clipboard
// ---------------------------------------------------------------------------------------------

/// The command that opens `path` at `line`, as separate arguments. `path` is absolute, so no
/// file name can be read as an option.
fn editor_command(editor: &str, path: &Path, line: i64) -> Vec<OsString> {
    let whole = Path::new(editor.trim());
    let mut argv: Vec<OsString> = if whole.is_absolute() && whole.is_file() {
        vec![whole.into()]
    } else {
        editor.split_whitespace().map(OsString::from).collect()
    };
    let Some(program) = argv.first().map(PathBuf::from) else {
        return Vec::new();
    };
    let name = program
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let line = line.max(1);
    let with_line = |path: &Path| {
        let mut arg = path.as_os_str().to_owned();
        arg.push(format!(":{line}"));
        arg
    };
    match name.trim_end_matches(".exe") {
        "code" | "code-insiders" | "codium" | "vscodium" | "cursor" | "windsurf" => {
            argv.push("--goto".into());
            argv.push(with_line(path));
        }
        "subl" | "zed" | "hx" | "helix" => argv.push(with_line(path)),
        "vi" | "vim" | "nvim" | "gvim" | "mvim" | "view" | "nano" | "pico" | "emacs"
        | "emacsclient" | "micro" | "kak" | "joe" | "ne" | "mg" => {
            argv.push(format!("+{line}").into());
            argv.push(path.into());
        }
        _ => argv.push(path.into()),
    }
    argv
}

/// Starts the editor directly, without a shell, and waits for it.
fn run_editor(argv: &[OsString]) -> String {
    let Some(program) = argv.first() else {
        return "Set $EDITOR first, for example: export EDITOR=vim".to_owned();
    };
    let name = Path::new(program).file_name().unwrap_or(program);
    let name = clean(&name.to_string_lossy());
    match run_operator_program(argv) {
        Ok(status) if status.success() => format!("Back from {name}."),
        Ok(status) => format!("{name} ended with an error ({status})."),
        Err(e) => format!("Could not start {name}: {e}. Check $VISUAL or $EDITOR."),
    }
}

/// Copies with the first clipboard tool that works, else asks the terminal to do it.
fn copy_text(text: &str) -> String {
    let tools: [(&str, &[&str]); 3] = [
        ("pbcopy", &[]),
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
    ];
    for (tool, args) in tools {
        if pipe_to_operator_program(tool, args, text) {
            return format!("Copied the finding as Markdown with {tool}.");
        }
    }
    let mut out = io::stdout();
    let sent = write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes())).and_then(|()| out.flush());
    match sent {
        Ok(()) => "Copied through the terminal (OSC 52). If pasting gives nothing, your terminal blocks it: install pbcopy, wl-copy, or xclip.".to_owned(),
        Err(e) => format!("Could not copy: {e}"),
    }
}

fn base64(bytes: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .chain([&0, &0])
            .take(3)
            .fold(0u32, |n, b| (n << 8) | u32::from(*b));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(SET[(group >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Text from a run is hostile: nothing in it may move the cursor, hide, or reorder text
// ---------------------------------------------------------------------------------------------

/// Makes every character that a terminal would obey, or a reader could not see, visible.
/// Newlines and tabs stay.
fn clean_block(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' | '\t' => out.push(c),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\0'..='\x1f' => out.push(char::from_u32(0x2400 + c as u32).unwrap_or('?')),
            '\x7f' => out.push('\u{2421}'),
            // Variation selectors only pick a glyph.
            '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}' => {}
            '\u{80}'..='\u{9f}'
            | '\u{ad}'
            | '\u{61c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}' => {
                let _ = write!(out, "<U+{:04X}>", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Like `clean_block`, on one line.
fn clean(raw: &str) -> String {
    clean_block(raw).replace(['\n', '\t'], " ")
}

fn char_width(c: char) -> usize {
    Span::raw(&*c.encode_utf8(&mut [0; 4])).width()
}

fn text_width(s: &str) -> usize {
    s.chars().map(char_width).sum()
}

/// The longest start of `s` that fits, and its width.
fn take_width(s: &str, width: usize) -> (&str, usize) {
    let mut used = 0;
    for (i, c) in s.char_indices() {
        let w = char_width(c);
        if used + w > width {
            return (&s[..i], used);
        }
        used += w;
    }
    (s, used)
}

/// Cuts at the end and pads, so the next column lines up whatever the characters.
fn fit(s: &str, width: usize) -> String {
    let (mut out, mut used) = match take_width(s, width) {
        (all, used) if all.len() == s.len() => (all.to_owned(), used),
        _ => {
            let (head, used) = take_width(s, width.saturating_sub(1));
            (format!("{head}…"), used + 1)
        }
    };
    while used < width {
        out.push(' ');
        used += 1;
    }
    out
}

/// Cuts a path in the middle: both the top folder and the file name tell the reader something.
fn shorten_middle(s: &str, width: usize) -> String {
    if text_width(s) <= width {
        return s.to_owned();
    }
    if width < 5 {
        return take_width(s, width).0.to_owned();
    }
    let file = text_width(s.rsplit('/').next().unwrap_or(s));
    // The whole file name comes first, then as much of the top folder as fits.
    let (head, _) = take_width(s, (width - 1).saturating_sub(file + 1).min((width - 1) / 3));
    let room = width - 1 - text_width(head);
    let mut tail = 0;
    let mut start = s.len();
    for (i, c) in s.char_indices().rev() {
        tail += char_width(c);
        if tail > room {
            break;
        }
        start = i;
    }
    format!("{head}…{}", &s[start..])
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

fn sentence_case(s: &str) -> String {
    let s = s.replace('_', " ");
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => s,
    }
}

fn duration(secs: i64) -> String {
    match secs.max(0) {
        s @ 0..60 => format!("{s}s"),
        s @ 60..3600 => format!("{}m {:02}s", s / 60, s % 60),
        s => format!("{}h {:02}m", s / 3600, s % 3600 / 60),
    }
}

/// The estimate is ours, from list prices, so it says so.
fn cost(usd: Option<f64>) -> String {
    usd.map_or("cost unknown".to_owned(), |c| format!("est. ${c:.2}"))
}

fn severity_style(severity: &str) -> Style {
    match severity {
        "critical" => BOLD.fg(Color::Red),
        "high" => PLAIN.fg(Color::Red),
        "medium" => PLAIN.fg(Color::Yellow),
        "low" => PLAIN.fg(Color::Blue),
        _ => PLAIN,
    }
}

type Spans = Vec<Span<'static>>;

fn span(text: impl Into<String>, style: Style) -> Span<'static> {
    Span::styled(text.into(), style)
}

/// Splits `text` so that every `needle` in it stands out.
fn highlight(text: &str, needle: &str, base: Style) -> Spans {
    if needle.is_empty() {
        return vec![span(text, base)];
    }
    let mut out = Vec::new();
    for (i, part) in text.split(needle).enumerate() {
        if i > 0 {
            out.push(span(needle, DECIDING));
        }
        if !part.is_empty() {
            out.push(span(part, base));
        }
    }
    out
}

/// Wraps styled text between words, or inside a word that would leave the line half empty.
fn wrap(spans: &[Span<'static>], width: usize) -> Vec<Line<'static>> {
    let width = width.max(4);
    let chars: Vec<(char, Style)> = spans
        .iter()
        .flat_map(|s| s.content.chars().map(|c| (c, s.style)))
        .collect();
    let mut lines = Vec::new();
    let (mut start, mut used, mut space) = (0, 0, None);
    let mut i = 0;
    while i < chars.len() {
        let w = char_width(chars[i].0);
        if used + w > width {
            let (end, next) = match space {
                // Text without spaces, such as JSON, fills the line instead of leaving it short.
                Some(s) if s > start && (i - s) * 5 < width * 2 => (s, s + 1),
                _ if chars[i].0 == ' ' => (i, i + 1),
                _ => {
                    // The value that decided a proof stays in one piece when a line can hold it.
                    let run = chars[start..i].iter().rev();
                    let run = run.take_while(|c| c.1 == DECIDING).count();
                    let whole = chars[i].1 == DECIDING && run < i - start;
                    let at = if whole { i - run } else { i.max(start + 1) };
                    (at, at)
                }
            };
            lines.push(join_chars(&chars[start..end]));
            (start, i, used, space) = (next, next, 0, None);
            continue;
        }
        if chars[i].0 == ' ' {
            space = Some(i);
        }
        used += w;
        i += 1;
    }
    if start < chars.len() || lines.is_empty() {
        lines.push(join_chars(&chars[start.min(chars.len())..]));
    }
    lines
}

fn join_chars(chars: &[(char, Style)]) -> Line<'static> {
    let mut spans: Spans = Vec::new();
    for (c, style) in chars {
        match spans.last_mut() {
            Some(last) if last.style == *style => last.content.to_mut().push(*c),
            _ => spans.push(span(c.to_string(), *style)),
        }
    }
    Line::from(spans)
}

/// `**bold**` and `` `code` `` in one line of prose.
fn inline_markdown(text: &str, base: Style) -> Spans {
    let mut out = Vec::new();
    for (i, part) in text.split('`').enumerate() {
        if i % 2 == 1 {
            out.push(span("`", DIM));
            out.push(span(part, base));
            out.push(span("`", DIM));
            continue;
        }
        for (j, piece) in part.split("**").enumerate() {
            if !piece.is_empty() {
                out.push(span(
                    piece,
                    if j % 2 == 1 { base.patch(BOLD) } else { base },
                ));
            }
        }
    }
    out
}

/// Text laid out at one width, top to bottom.
struct Page {
    width: usize,
    lines: Vec<Line<'static>>,
}

impl Page {
    fn new(width: usize) -> Self {
        Self {
            width: width.max(20),
            lines: Vec::new(),
        }
    }

    /// One blank line, never two.
    fn gap(&mut self) {
        if self.lines.last().is_some_and(|l| l.width() > 0) {
            self.lines.push(Line::default());
        }
    }

    fn heading(&mut self, text: &str, note: &str) {
        self.gap();
        let mut spans = vec![span(text, BOLD)];
        if !note.is_empty() {
            spans.push(span(format!("  {note}"), DIM));
        }
        self.lines.extend(wrap(&spans, self.width));
    }

    /// `first` starts the first line, and the rest line up under the text after it.
    fn hang(&mut self, first: Spans, body: &[Span<'static>], measure: usize) {
        let indent = first.iter().map(Span::width).sum::<usize>();
        let width = self.width.min(measure).saturating_sub(indent);
        for (i, line) in wrap(body, width).into_iter().enumerate() {
            let mut spans = if i == 0 {
                first.clone()
            } else {
                vec![span(" ".repeat(indent), PLAIN)]
            };
            spans.extend(line.spans);
            self.lines.push(Line::from(spans));
        }
    }

    fn para(&mut self, body: &[Span<'static>]) {
        self.hang(vec![span("  ", PLAIN)], body, MEASURE);
    }

    fn say(&mut self, text: &str, style: Style) {
        self.para(&[span(text, style)]);
    }

    /// A label in its own column.
    fn row(&mut self, label: &str, body: &[Span<'static>]) {
        self.hang(
            vec![span(format!("  {}", fit(label, 16)), DIM)],
            body,
            MEASURE + 20,
        );
    }

    /// Model text: paragraphs, lists, headings, and code blocks.
    fn markdown(&mut self, raw: &str) {
        let mut in_code = false;
        for line in clean_block(raw.trim()).replace('\t', "    ").lines() {
            let text = line.trim();
            if text.starts_with("```") {
                in_code = !in_code;
            } else if in_code {
                self.hang(vec![span("    ", PLAIN)], &[span(line, PLAIN)], usize::MAX);
            } else if text.is_empty() {
                self.gap();
            } else if text.starts_with('#') {
                self.gap();
                self.say(text.trim_start_matches('#').trim(), BOLD);
            } else if let Some(item) = text.strip_prefix("- ").or(text.strip_prefix("* ")) {
                let deep = line.len() - line.trim_start().len();
                let bullet = format!("  {}- ", " ".repeat(deep.min(8)));
                self.hang(
                    vec![span(bullet, DIM)],
                    &inline_markdown(item, PLAIN),
                    MEASURE,
                );
            } else {
                self.para(&inline_markdown(text, PLAIN));
            }
        }
    }

    /// Source code with line numbers. Long lines wrap, so nothing is hidden.
    fn code<'a>(&mut self, first: i64, lines: impl Iterator<Item = (&'a str, bool)>, flag: Style) {
        for (n, (line, flagged)) in (first..).zip(lines) {
            let text = clean(&line.replace('\t', "    "));
            let mark = if flagged { "▌" } else { " " };
            let gutter = vec![
                span(format!("  {mark}"), flag),
                span(format!("{n:>4}  "), DIM),
            ];
            let style = if flagged { PLAIN } else { DIM };
            self.hang(gutter, &[span(text, style)], usize::MAX);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Proof
// ---------------------------------------------------------------------------------------------

/// The saved recipe and the core's own words for the proof that counts: the newest one that
/// reproduced.
struct Shown<'a> {
    reason: &'a str,
    when: &'a str,
    spec: Value,
}

fn shown_proof<'a>(f: &'a DetailedFinding, proof: &ProofDetail) -> Option<Shown<'a>> {
    let v = f
        .verifications
        .iter()
        .find(|v| v.verdict == "reproduced" && v.mode != "static_falsifier")?;
    let saved = proof
        .saved
        .iter()
        .find(|s| s.mode == v.mode && s.verdict == v.verdict);
    Some(Shown {
        reason: &v.notes,
        when: &v.created_at,
        spec: saved
            .and_then(|s| serde_json::from_str(&s.spec).ok())
            .unwrap_or(Value::Null),
    })
}

/// The request that carried the proof and the normal request it was compared with.
fn exchange_pair(proof: &ProofDetail) -> Option<(&HttpExchange, Option<&HttpExchange>)> {
    let all = &proof.http_exchanges;
    let is_control = |e: &&HttpExchange| e.note == "negative control";
    let probe = all
        .iter()
        .rfind(|e| e.role == "reproducer")
        .or(all.iter().rfind(|e| !is_control(e)))?;
    // The two are saved one after the other. A normal request seen before keeps its old place.
    let control = all
        .iter()
        .filter(is_control)
        .find(|e| e.position == probe.position + 1)
        .or(all
            .iter()
            .filter(is_control)
            .rfind(|e| e.position < probe.position));
    Some((probe, control))
}

/// `%27%20OR` is hard to read, so views also show the plain text behind it.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| b.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn path_of(url: &str) -> &str {
    url.split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or(url)
}

/// Puts JSON on several lines, one value each, without changing any of its text.
fn spread_json(body: &str) -> String {
    let body = body.trim();
    if !body.starts_with(['{', '[']) || body.contains('\n') {
        return body.to_owned();
    }
    let mut out = String::with_capacity(body.len() * 2);
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            in_string = escaped || c != '"';
            escaped = !escaped && c == '\\';
            continue;
        }
        let line = |out: &mut String, depth: usize| {
            out.push('\n');
            out.push_str(&"  ".repeat(depth.min(20)));
        };
        match c {
            '{' | '[' => {
                out.push(c);
                depth += 1;
                if !matches!(chars.peek(), Some('}' | ']')) {
                    line(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if !out.ends_with(['{', '[']) {
                    line(&mut out, depth);
                }
                out.push(c);
            }
            ',' => {
                out.push(c);
                line(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => {
                in_string = c == '"';
                out.push(c);
            }
        }
    }
    out
}

/// What decided a web proof: the value to mark, if there is one, and a sentence about it. It
/// only says what the two saved answers show. The verdict is the core's.
fn deciding_difference(
    spec: &Value,
    probe: &HttpExchange,
    control: Option<&HttpExchange>,
) -> (String, String) {
    let answer = format!("{}\n{}", probe.resp_head, probe.resp_body_preview);
    let sent = percent_decode(&format!("{}\n{}", probe.url, probe.req_body_preview));
    let normal = control.map_or(String::new(), |c| {
        format!("{}\n{}", c.resp_head, c.resp_body_preview)
    });
    let only_here =
        |needle: &str| !needle.is_empty() && answer.contains(needle) && !normal.contains(needle);
    let oracle = &spec["spec"]["oracle"];
    let found = match oracle["kind"].as_str().unwrap_or_default() {
        "computed" => {
            let numbers: Vec<u64> = sent
                .split(|c: char| !c.is_ascii_digit())
                .filter(|n| n.len() == 4)
                .filter_map(|n| n.parse().ok())
                .collect();
            numbers
                .iter()
                .enumerate()
                .flat_map(|(i, a)| numbers[i + 1..].iter().map(move |b| (*a, *b, a * b)))
                .find(|(_, _, product)| only_here(&product.to_string()))
                .map(|(a, b, product)| {
                    (
                        product.to_string(),
                        format!("{product} is {a} times {b}. The request held only the two numbers, so the app multiplied them itself. The normal answer does not have it."),
                    )
                })
        }
        "planted" | "cross_user_write" => answer
            .split(|c: char| !c.is_ascii_hexdigit())
            .find(|w| w.len() == 16 && only_here(w) && !sent.contains(w))
            .map(|nonce| {
                (
                    nonce.to_owned(),
                    format!("{nonce} is a random value Sekiwake had just planted. The proof request does not hold it, its answer does, and the normal answer does not."),
                )
            }),
        "redirect_target" => answer
            .split_whitespace()
            .find(|w| w.contains("sekiwake-") && w.contains(".invalid") && only_here(w))
            .map(|to| {
                (
                    to.to_owned(),
                    "The app sent the browser to an address Sekiwake had just made up.".to_owned(),
                )
            }),
        "repo_file" => oracle["file_path"].as_str().map(|file| {
            (
                String::new(),
                format!("The answer holds text from {file}, a file in the repository."),
            )
        }),
        "auth_bypass" => oracle["expected_field"]
            .as_str()
            .map(str::trim)
            .filter(|field| only_here(field))
            .map(|field| {
                (
                    field.to_owned(),
                    format!("{field} is in the answer to the proof request and not in the normal answer."),
                )
            }),
        _ => None,
    };
    found.unwrap_or_else(|| {
        let said = match control {
            Some(c) if c.http_status != probe.http_status => format!(
                "The proof request got HTTP {}, the normal request HTTP {}.",
                probe.http_status, c.http_status
            ),
            Some(_) => "The marked lines are only in the answer to the proof request.".to_owned(),
            None => "No normal request was saved to compare with.".to_owned(),
        };
        (String::new(), said)
    })
}

/// A short piece of `body` around `needle`, or its start.
fn excerpt(body: &str, needle: &str, width: usize) -> String {
    let flat = clean(body).split_whitespace().collect::<Vec<_>>().join(" ");
    let at = flat
        .find(needle)
        .filter(|_| !needle.is_empty())
        .map_or(0, |i| flat[..i].chars().count());
    let total = flat.chars().count();
    let from = if total <= width {
        0
    } else {
        at.saturating_sub(width / 2)
    };
    let mut out: String = flat.chars().skip(from).take(width).collect();
    if from > 0 {
        out.insert(0, '…');
    }
    if from + width < total {
        out.push('…');
    }
    if out.is_empty() {
        "(empty)".to_owned()
    } else {
        out
    }
}

/// One side of a web proof in full. Lines the other side does not have carry a mark, and
/// long stretches both sides share are folded.
fn exchange_side(
    title: &str,
    ex: &HttpExchange,
    other: Option<&HttpExchange>,
    needle: &str,
    width: usize,
) -> [Vec<Line<'static>>; 2] {
    let sent = |e: &HttpExchange| {
        let head = if e.req_head.trim().is_empty() {
            format!("{} {}", e.method, path_of(&e.url))
        } else {
            e.req_head.trim().to_owned()
        };
        clean_block(&format!("{head}\n\n{}", spread_json(&e.req_body_preview)))
    };
    let back = |e: &HttpExchange| {
        let head = if e.resp_head.trim().is_empty() {
            format!("HTTP {}", e.http_status)
        } else {
            e.resp_head.trim().to_owned()
        };
        clean_block(&format!("{head}\n\n{}", spread_json(&e.resp_body_preview)))
    };
    let side = |heading: &str, note: &str, mine: String, theirs: Option<String>| {
        let mut page = Page::new(width);
        page.heading(heading, note);
        let theirs: HashSet<&str> = theirs.iter().flat_map(|t| t.lines()).collect();
        let lines: Vec<(&str, bool)> = mine
            .trim_end()
            .lines()
            .map(|l| {
                (
                    l,
                    !theirs.is_empty() && !l.trim().is_empty() && !theirs.contains(l),
                )
            })
            .collect();
        let near = |i: usize| lines[i.saturating_sub(2)..].iter().take(5).any(|l| l.1);
        let keep = |i: usize| lines.len() < 20 || i < 6 || near(i);
        let mut folded = 0;
        for (i, (text, differs)) in lines.iter().enumerate() {
            if !keep(i) {
                folded += 1;
                continue;
            }
            if folded > 0 {
                page.say(&format!("… {} on both sides", plural(folded, "line")), DIM);
                folded = 0;
            }
            let (mark, style) = if *differs {
                ("▌ ", PLAIN)
            } else {
                ("  ", DIM)
            };
            page.hang(
                vec![span(mark, PLAIN)],
                &highlight(&text.replace('\t', "    "), needle, style),
                usize::MAX,
            );
        }
        if folded > 0 {
            page.say(&format!("… {} on both sides", plural(folded, "line")), DIM);
        }
        page.lines
    };
    let decoded = percent_decode(path_of(&ex.url));
    let mut request = side(title, "what was sent", sent(ex), other.map(sent));
    if decoded != path_of(&ex.url) {
        let mut page = Page::new(width);
        page.gap();
        page.hang(
            vec![span("  reads as  ", DIM)],
            &[span(clean(&decoded), PLAIN)],
            usize::MAX,
        );
        request.push(Line::default());
        request.append(&mut page.lines);
    }
    [
        request,
        side(
            "Came back",
            &format!("HTTP {}", ex.http_status),
            back(ex),
            other.map(back),
        ),
    ]
}

/// Sets two columns side by side.
fn beside(left: Vec<Line<'static>>, right: Vec<Line<'static>>, width: usize) -> Vec<Line<'static>> {
    let rows = left.len().max(right.len());
    let (mut left, mut right) = (left.into_iter(), right.into_iter());
    (0..rows)
        .map(|_| {
            let mut line = left.next().unwrap_or_default();
            let pad = (width + 3).saturating_sub(line.width());
            line.spans.push(span(" ".repeat(pad), PLAIN));
            line.spans.extend(right.next().unwrap_or_default().spans);
            line
        })
        .collect()
}

/// A saved offline proof, cut into the parts a reader wants.
struct OfflineProof<'a> {
    probe: &'a TwinLog,
    control: Option<&'a TwinLog>,
}

/// Lines of a proof log without its header.
fn log_lines(log: &TwinLog) -> Vec<String> {
    let text = clean_block(&log.log_preview);
    text.lines()
        .skip_while(|l| !l.starts_with("--- "))
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.replace('\t', "    "))
        .collect()
}

/// Whether a log line is what the check of this recipe reads.
fn decides(recipe: &str, line: &str, control: &HashSet<String>) -> bool {
    match recipe {
        "c_harness" | "c_project" => {
            line.contains("Sanitizer:")
                || line.contains("runtime error:")
                || line.starts_with("READ of size")
                || line.starts_with("WRITE of size")
                || line.trim_start().starts_with("#0 ")
        }
        "foundry" => {
            (line.contains("[PASS") || line.contains("[FAIL"))
                && (line.contains("test_probe") || line.contains("test_benign"))
        }
        _ => !line.starts_with("--- ") && !control.contains(line),
    }
}

fn offline_proof(proof: &ProofDetail) -> Option<OfflineProof<'_>> {
    let logs = &proof.twin_logs;
    // A later replay on fixed code saves its log too, so prefer one that shows the bug.
    let shows = |l: &&TwinLog| match l.recipe.as_str() {
        "c_harness" | "c_project" => l.exit_code != Some(0),
        "foundry" => l.log_preview.contains("[PASS] test_probe"),
        _ => true,
    };
    let mut probes = logs.iter().filter(|l| l.role == "reproducer");
    let probe = probes.clone().rfind(shows).or(probes.next_back())?;
    let controls = || logs.iter().filter(|l| l.role != "reproducer");
    let control = controls()
        .find(|l| l.position == probe.position + 1)
        .or(controls().rfind(|l| l.position < probe.position));
    Some(OfflineProof { probe, control })
}

fn ending(log: &TwinLog) -> String {
    match (log.timed_out, log.exit_code) {
        (true, _) => "ran out of time".to_owned(),
        (_, Some(0)) => "ended normally".to_owned(),
        (_, Some(code)) => format!("ended with exit code {code}"),
        _ => "ending unknown".to_owned(),
    }
}

/// The test source or command saved with an offline proof, and what to call it.
fn saved_test(spec: &Value) -> Option<(String, String)> {
    let text = |key: &str| spec[key].as_str().filter(|s| !s.trim().is_empty());
    if let Some(src) = text("harness_c") {
        return Some(("C program that calls the code".to_owned(), src.to_owned()));
    }
    if let Some(src) = text("test_sol_source") {
        let name = text("test_sol_name").unwrap_or("Foundry test");
        return Some((clean(name), src.to_owned()));
    }
    if let Some(src) = text("harness_mjs") {
        return Some((
            "Node program that calls the code".to_owned(),
            src.to_owned(),
        ));
    }
    let binary = text("binary_path")?;
    let args = text("args_before_input").unwrap_or_default();
    let preset = text("build_preset").unwrap_or("the project build");
    Some((
        format!("the project's own program, built with {}", clean(preset)),
        format!("{binary} {args} <input file>"),
    ))
}

fn repeated(text: &str) -> String {
    let n = text.chars().count();
    match text.chars().next() {
        Some(c) if n > 8 && text.chars().all(|x| x == c) => format!("{c} repeated {n} times"),
        _ => excerpt(text, "", 160),
    }
}

/// The two inputs of an offline proof and how the test ended on each.
fn offline_rows(page: &mut Page, spec: &Value, run: &OfflineProof<'_>) {
    let input = |keys: [&str; 2]| {
        keys.iter()
            .find_map(|k| spec[*k].as_str())
            .map(|s| clean(&repeated(s)))
    };
    let foundry = run.probe.recipe == "foundry";
    for (label, keys, name, log) in [
        (
            "Proof input",
            ["probe_input", "probe_expr"],
            "test_probe",
            Some(run.probe),
        ),
        (
            "Normal input",
            ["control_input", "control_expr"],
            "test_benign",
            run.control,
        ),
    ] {
        let Some(log) = log else { continue };
        let what = if foundry {
            Some(name.to_owned())
        } else {
            input(keys)
        };
        page.row(
            label,
            &[
                span(what.unwrap_or_else(|| "not saved".to_owned()), PLAIN),
                span(format!("  {}", ending(log)), DIM),
            ],
        );
    }
}

/// What the check showed, in the core's words, and what that does and does not mean.
fn verdict_section(page: &mut Page, shown: &Shown<'_>) {
    page.heading("What the check showed", &when(shown.when));
    page.say(&clean(shown.reason), PLAIN);
    page.say(
        "A proof that ran shows this behavior. Whether it matters here is your call.",
        DIM,
    );
}

fn when(stamp: &str) -> String {
    let stamp = clean(stamp);
    match (stamp.get(..10), stamp.get(11..16)) {
        (Some(day), Some(time)) => format!("{day} {time} UTC"),
        _ => stamp,
    }
}

/// The proof on its own page.
fn proof_page(f: &DetailedFinding, proof: &ProofDetail, run_id: i64, width: usize) -> Page {
    let mut page = Page::new(width);
    page.lines.extend(wrap(
        &[
            span(format!("Proof of #{}  ", f.id), DIM),
            span(clean(&f.name), BOLD),
        ],
        page.width,
    ));
    let shown = shown_proof(f, proof);
    let Some(shown) = shown.filter(|_| f.proof_level == "executed") else {
        no_proof(&mut page, f, run_id);
        if let Some((probe, control)) = exchange_pair(proof) {
            page.heading("The last try", "it did not count as a proof");
            web_sides(&mut page, probe, control, "");
        }
        return page;
    };
    if let Some(idea) = shown.spec["spec"]["rationale"]
        .as_str()
        .or(shown.spec["rationale"].as_str())
        .filter(|s| !s.trim().is_empty())
    {
        page.heading("The idea", "");
        page.say(&clean(idea), PLAIN);
    }
    if let Some((probe, control)) = exchange_pair(proof) {
        let (needle, said) = deciding_difference(&shown.spec, probe, control);
        page.heading("The deciding difference", "");
        page.para(&highlight(&clean(&said), &clean(&needle), PLAIN));
        web_sides(&mut page, probe, control, &clean(&needle));
        verdict_section(&mut page, &shown);
        let trials = shown.spec["audit_log"].as_array();
        for line in trials.into_iter().flatten().filter_map(Value::as_str) {
            page.say(&clean(line), DIM);
        }
    } else if let Some(run) = offline_proof(proof) {
        page.heading("What ran", "in a container without network");
        offline_rows(&mut page, &shown.spec, &run);
        let control: HashSet<String> = run
            .control
            .map(log_lines)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let lines = log_lines(run.probe);
        let decided = |l: &String| decides(&run.probe.recipe, l, &control);
        page.heading("The lines that decided it", "");
        for line in lines.iter().filter(|l| decided(l)).take(12) {
            page.hang(
                vec![span("▌ ", PLAIN)],
                &[span(line.clone(), BOLD)],
                usize::MAX,
            );
        }
        verdict_section(&mut page, &shown);
        if let Some((name, source)) = saved_test(&shown.spec) {
            page.heading("The test", &name);
            page.code(1, source.lines().map(|l| (l, false)), PLAIN);
        }
        page.heading("Full output on the proof input", "");
        for line in &lines {
            let (mark, style) = if decided(line) {
                ("▌ ", PLAIN)
            } else {
                ("  ", DIM)
            };
            page.hang(
                vec![span(mark, PLAIN)],
                &[span(line.clone(), style)],
                usize::MAX,
            );
        }
    } else {
        verdict_section(&mut page, &shown);
        page.say(
            "The saved requests or output of this proof are missing.",
            DIM,
        );
    }
    page
}

fn web_sides(page: &mut Page, probe: &HttpExchange, control: Option<&HttpExchange>, needle: &str) {
    page.gap();
    let wide = page.width >= 90 && control.is_some();
    let width = if wide {
        (page.width - 3) / 2
    } else {
        page.width
    };
    let [sent, back] = exchange_side("Proof request", probe, control, needle, width);
    let Some(control) = control else {
        page.lines.extend(sent);
        page.gap();
        page.lines.extend(back);
        return;
    };
    let [normal_sent, normal_back] =
        exchange_side("Normal request", control, Some(probe), needle, width);
    if wide {
        page.lines.extend(beside(sent, normal_sent, width));
        page.lines.push(Line::default());
        page.lines.extend(beside(back, normal_back, width));
    } else {
        for part in [sent, back, normal_sent, normal_back] {
            page.gap();
            page.lines.extend(part);
        }
    }
}

/// Says plainly that nothing ran, what was tried, and what would settle it.
fn no_proof(page: &mut Page, f: &DetailedFinding, run_id: i64) {
    page.heading("No proof", "");
    page.say(
        match f.proof_level.as_str() {
            "signal_only" => {
                "Nothing ran for this finding. It is a pattern in the code that nobody traced yet."
            }
            _ => "Nothing ran for this finding. It rests on reading the code from input to effect.",
        },
        PLAIN,
    );
    for v in f.verifications.iter().take(4) {
        page.row(
            &format!("{} {}", check_name(&v.mode), verdict_word(&v.verdict)),
            &[span(clean(&v.notes), PLAIN)],
        );
    }
    let lane = classify_finding_lane(&FindingRecord {
        id: f.id,
        vuln_class: f.vuln_class.clone(),
        name: f.name.clone(),
        severity: f.severity.clone(),
        summary: String::new(),
        counterevidence: String::new(),
        proof_level: f.proof_level.clone(),
        file_path: f.file_path.clone(),
        line_start: f.line_start,
        line_end: f.line_end,
        report_md: String::new(),
    });
    let (what, command) = match lane {
        ProofLane::LiveHttp | ProofLane::LiveHttpOnly => (
            "A request to the running app that gets something a normal request does not. Start the app, then run (this calls the model):",
            format!("sekiwake verify {run_id} --url http://127.0.0.1:3000"),
        ),
        ProofLane::TwinSolidity | ProofLane::TwinNative => (
            "A test that fails in this code, run offline in a container. It needs Docker, and this calls the model:",
            format!("sekiwake verify {run_id} --twin"),
        ),
        ProofLane::StaticOnly => (
            "Sekiwake cannot run a proof for this kind of finding. Read the flagged lines and what reaches them.",
            String::new(),
        ),
    };
    page.heading("What would prove it", "");
    page.say(what, PLAIN);
    if !command.is_empty() {
        page.say(&command, BOLD);
    }
}

fn check_name(mode: &str) -> &'static str {
    match mode {
        "live_url" => "Web",
        "digital_twin" => "Offline",
        _ => "Reread",
    }
}

fn verdict_word(verdict: &str) -> &'static str {
    match verdict {
        "reproduced" => "agreed",
        "disproved" => "disagreed",
        "blocked" => "blocked",
        _ => "unclear",
    }
}

// ---------------------------------------------------------------------------------------------
// The finding page
// ---------------------------------------------------------------------------------------------

/// Whether a proof ran, in two words. `executed` means a proof ran, not that the bug is certain.
fn proof_label(f: &DetailedFinding) -> &'static str {
    match f.quality.verification_state.as_str() {
        _ if f.proof_level == "executed" => "proof ran",
        "disproved" => "disagreed",
        _ => "no proof",
    }
}

fn status_label(status: &str) -> String {
    clean(&status.replace('_', " "))
}

/// A finding as a page: what it is, whether to believe it, the code, the proof, the fix.
fn finding_page(
    f: &DetailedFinding,
    proof: &ProofDetail,
    replay: Option<&(&'static str, String)>,
    run_id: i64,
    width: usize,
) -> Page {
    let mut page = Page::new(width);
    page.lines.push(Line::from(vec![
        span(
            sentence_case(&clean(&f.severity)),
            severity_style(&f.severity),
        ),
        span(
            format!("  {}  #{}", clean(&f.vuln_class).replace('_', " "), f.id),
            DIM,
        ),
    ]));
    page.lines
        .extend(wrap(&[span(clean(&f.name), BOLD)], page.width));
    let place = if f.file_path.is_empty() {
        "no file recorded".to_owned()
    } else {
        {
            let mut place = format!("{}:{}", clean(&f.file_path), f.line_start);
            if f.line_end > f.line_start {
                let _ = write!(place, "-{}", f.line_end);
            }
            place
        }
    };
    page.lines.extend(wrap(&[span(place, DIM)], page.width));

    let shown = shown_proof(f, proof).filter(|_| f.proof_level == "executed");
    let web = !proof.http_exchanges.is_empty();
    let believe = match (&shown, f.quality.verification_state.as_str()) {
        (Some(_), _) if web => "A web proof ran and passed.",
        (Some(_), _) => "An offline proof ran and passed.",
        (None, _) if f.proof_level == "executed" => "A proof ran and passed.",
        (_, "disproved") => "No proof, and a second reading of the code disagreed.",
        (_, "verified") => "No proof. A second reading of the code agreed.",
        _ => "No proof. This rests on reading the code.",
    };
    page.gap();
    page.lines.extend(wrap(
        &[
            span(believe, BOLD),
            span(format!("  Status: {}", status_label(&f.status)), PLAIN),
        ],
        page.width,
    ));
    for note in [
        f.quality.stale_on_disk.then(|| {
            format!(
                "The code changed since this run: {}.",
                clean(&f.quality.staleness_reason)
            )
        }),
        (!f.quality.disagreement.is_empty())
            .then(|| format!("Checks disagree: {}.", clean(&f.quality.disagreement))),
        f.possible_duplicate_of
            .map(|id| format!("This may be the same bug as #{id}.")),
    ]
    .into_iter()
    .flatten()
    {
        page.lines.extend(wrap(&[span(note, PLAIN)], page.width));
    }
    page.gap();
    page.markdown(&f.summary);

    if !f.code_slice.trim().is_empty() {
        page.heading("Code", "");
        let flagged: Vec<&str> = f.code_slice.lines().collect();
        let before = proof.context_before.iter().map(|l| (l.as_str(), false));
        let after = proof.context_after.iter().map(|l| (l.as_str(), false));
        let first = if proof.context_before.is_empty() {
            f.line_start
        } else {
            proof.context_start_line
        };
        let rest = flagged.len().saturating_sub(60);
        let shown = flagged.iter().take(60).map(|l| (*l, true));
        let mark = severity_style(&f.severity);
        if rest == 0 {
            page.code(first, before.chain(shown).chain(after), mark);
        } else {
            page.code(first, before.chain(shown), mark);
            page.say(
                &format!("… {} more. Press e to open the file.", plural(rest, "line")),
                DIM,
            );
        }
    }

    match &shown {
        Some(shown) => {
            page.heading("Proof", "p shows all of it");
            proof_summary(&mut page, proof, shown);
        }
        None if f.proof_level == "executed" => {
            page.heading("Proof", "");
            page.say("A proof ran, but its record is missing.", PLAIN);
        }
        None => no_proof(&mut page, f, run_id),
    }
    if let Some((verdict, reason)) = replay {
        page.heading("Replay just now", replay_word(verdict));
        page.say(&clean(reason), PLAIN);
    }

    let (analysis, fix) = split_fix(&f.report_md);
    if !analysis.is_empty() {
        page.heading("Analysis", "");
        page.markdown(&analysis);
    }
    if !f.counterevidence.trim().is_empty() {
        page.heading("What could have stopped it", "");
        page.markdown(&f.counterevidence);
    }
    if !fix.is_empty() {
        page.heading("Fix", "");
        page.markdown(&fix);
    }

    page.heading("Status", "");
    page.para(&[
        span(sentence_case(&status_label(&f.status)), PLAIN),
        span(
            match f.status.as_str() {
                "open" => "  Your call: c confirm, x false positive, f fixed",
                _ => "  o sets it back to open",
            },
            DIM,
        ),
    ]);
    if shown.is_some() {
        for v in f.verifications.iter().skip(1).take(6) {
            let label = format!("{} {}", check_name(&v.mode), verdict_word(&v.verdict));
            page.row(&label, &[span(clean(&v.notes), DIM)]);
        }
    }
    page
}

fn replay_word(verdict: &str) -> &'static str {
    match verdict {
        "reproduced" => "the proof worked again",
        "verified_fixed" => "the proof no longer works",
        "error" => "it could not run",
        _ => "it did not settle the question",
    }
}

/// The report text of a finding, and its fix when the text names one.
fn split_fix(report: &str) -> (String, String) {
    let labels = [
        "fix",
        "suggested fix",
        "recommended fix",
        "remediation",
        "recommendation",
    ];
    let mut offset = 0;
    for line in report.split_inclusive('\n') {
        let plain = line.trim().trim_start_matches(['#', '*', ' ']);
        let (label, rest) = plain.split_once(':').unwrap_or((plain, ""));
        let label = label.trim_end_matches(['*', ' ']).to_ascii_lowercase();
        if labels.contains(&label.as_str()) {
            let rest = rest.trim_start_matches('*').trim();
            let fix = format!("{rest}\n{}", &report[offset + line.len()..]);
            return (report[..offset].trim().to_owned(), fix.trim().to_owned());
        }
        offset += line.len();
    }
    (report.trim().to_owned(), String::new())
}

/// The proof in a few lines: sent, came back, how the normal case differed, and the verdict.
fn proof_summary(page: &mut Page, proof: &ProofDetail, shown: &Shown<'_>) {
    let room = page.width.min(MEASURE).saturating_sub(18) * 2;
    if let Some((probe, control)) = exchange_pair(proof) {
        let (needle, said) = deciding_difference(&shown.spec, probe, control);
        let needle = clean(&needle);
        for (label, ex) in [("Proof request", Some(probe)), ("Normal request", control)] {
            let Some(ex) = ex else { continue };
            let path = percent_decode(path_of(&ex.url));
            page.row(
                label,
                &[span(clean(&format!("{} {path}", ex.method)), PLAIN)],
            );
            let mut back = vec![span(format!("{}  ", ex.http_status), PLAIN)];
            let body = if clean(&ex.resp_head).contains(&needle) && !needle.is_empty() {
                &ex.resp_head
            } else {
                &ex.resp_body_preview
            };
            back.extend(highlight(&excerpt(body, &needle, room), &needle, PLAIN));
            page.row("  came back", &back);
        }
        page.gap();
        page.para(&highlight(&clean(&said), &needle, PLAIN));
    } else if let Some(run) = offline_proof(proof) {
        offline_rows(page, &shown.spec, &run);
        let control: HashSet<String> = run
            .control
            .map(log_lines)
            .unwrap_or_default()
            .into_iter()
            .collect();
        for line in log_lines(run.probe)
            .iter()
            .filter(|l| decides(&run.probe.recipe, l, &control))
            .take(3)
        {
            page.hang(
                vec![span("  ▌ ", PLAIN)],
                &[span(line.clone(), PLAIN)],
                usize::MAX,
            );
        }
        page.gap();
    }
    page.row("The check said", &[span(clean(shown.reason), PLAIN)]);
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Findings,
    Activity,
    Runs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    List,
    Detail,
}

/// What the loop has to do outside the screen after a key.
#[derive(Debug, PartialEq, Eq)]
enum Effect {
    None,
    Quit,
    Copy(String),
    Edit(Vec<OsString>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    Filter,
    Url,
    Steer,
}

/// A review running in this process.
struct Live {
    handle: LiveHandle,
    state: LiveState,
    target: String,
    model: String,
    started: Instant,
}

struct Replay {
    finding_id: i64,
    started: Instant,
    task: tokio::task::JoinHandle<()>,
    result: mpsc::Receiver<Result<ReplayOutcome, String>>,
}

/// A run as loaded from the store.
#[derive(Default)]
struct Loaded {
    run: Option<RunRow>,
    findings: Vec<DetailedFinding>,
    activity: Vec<ActivityRow>,
    coverage: CoverageCounts,
}

/// Which page is laid out: finding, proof view or not, width, and data version.
type PageKey = (i64, bool, usize, u64);

struct App {
    ctx: BrowseContext,
    rt: tokio::runtime::Handle,
    live: Option<Live>,
    /// The run on screen. `None` until a live review has recorded its run.
    run_id: Option<i64>,
    data: Loaded,
    version: u64,
    next_reload: Instant,
    proofs: BTreeMap<i64, ProofDetail>,
    page: Option<(PageKey, Vec<Line<'static>>)>,

    tab: Tab,
    focus: Focus,
    proof_open: bool,
    help: bool,
    selected: Option<i64>,
    list_top: usize,
    scroll: usize,
    /// Rows the open page can scroll by, from the last draw.
    page_rows: (usize, usize),
    activity_scroll: usize,
    follow_activity: bool,
    runs: Vec<RunRow>,
    run_cursor: usize,

    filter: String,
    ask: Option<(Ask, String)>,
    message: String,
    quit_armed: bool,
    replay: Option<Replay>,
    replayed: BTreeMap<i64, (&'static str, String)>,
    color: bool,
}

impl App {
    fn new(ctx: BrowseContext, rt: tokio::runtime::Handle) -> Self {
        Self {
            ctx,
            rt,
            live: None,
            run_id: None,
            data: Loaded::default(),
            version: 0,
            next_reload: Instant::now(),
            proofs: BTreeMap::new(),
            page: None,
            tab: Tab::Findings,
            focus: Focus::List,
            proof_open: false,
            help: false,
            selected: None,
            list_top: 0,
            scroll: 0,
            page_rows: (0, 0),
            activity_scroll: 0,
            follow_activity: true,
            runs: Vec::new(),
            run_cursor: 0,
            filter: String::new(),
            ask: None,
            message: String::new(),
            quit_armed: false,
            replay: None,
            replayed: BTreeMap::new(),
            color: std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
        }
    }

    fn open(ctx: BrowseContext, run_id: i64, rt: tokio::runtime::Handle) -> Result<Self, String> {
        load_run(&ctx.store, run_id)?;
        let mut app = Self::new(ctx, rt);
        app.run_id = Some(run_id);
        app.reload();
        Ok(app)
    }

    fn say(&mut self, text: impl Into<String>) {
        self.message = text.into();
    }

    /// The live review, when it is the run on screen.
    fn live_here(&self) -> Option<&Live> {
        self.live
            .as_ref()
            .filter(|l| self.run_id.is_none() || l.state.run_id == self.run_id)
    }

    fn review_running(&self) -> bool {
        self.live.as_ref().is_some_and(|l| !l.state.done)
    }

    fn reload(&mut self) {
        let started = Instant::now();
        if let Some(run_id) = self.run_id {
            match self.load(run_id) {
                Ok(data) => self.data = data,
                Err(e) => self.say(format!("Could not read the run: {}", clean(&e))),
            }
        }
        self.proofs.clear();
        self.version += 1;
        if self.selected_finding().is_none() {
            self.selected = self.visible().first().map(|f| f.id);
            self.scroll = 0;
        }
        if self.tab == Tab::Runs {
            self.load_runs();
        }
        // A slow disk must not leave the screen busy with loading only.
        self.next_reload = Instant::now() + Duration::from_secs(1).max(started.elapsed() * 10);
    }

    fn load(&self, run_id: i64) -> Result<Loaded, String> {
        let store = &self.ctx.store;
        let run = load_run(store, run_id)?;
        let coverage = match self.live_here() {
            Some(live) => live.state.coverage.clone(),
            None => coverage_counts(store, run.target_id, run_id)?,
        };
        Ok(Loaded {
            findings: list_findings_detailed(store, run_id)?,
            activity: recent_activity(store, run_id, MAX_ACTIVITY_LISTED)?,
            coverage,
            run: Some(run),
        })
    }

    fn load_runs(&mut self) {
        match list_runs(&self.ctx.store, MAX_RUNS_LISTED) {
            Ok(runs) => {
                let at = self.runs.get(self.run_cursor).map(|r| r.id).or(self.run_id);
                self.run_cursor = runs.iter().position(|r| Some(r.id) == at).unwrap_or(0);
                self.runs = runs;
            }
            Err(e) => self.say(format!("Could not list the runs: {}", clean(&e))),
        }
    }

    /// Takes in what happened since the last frame.
    fn tick(&mut self) {
        let mut ended = false;
        if let Some(live) = &mut self.live {
            let was_done = live.state.done;
            if let Ok(state) = live.handle.lock() {
                live.state = state.clone();
            }
            ended = live.state.done && !was_done;
            if self.run_id.is_none() {
                self.run_id = live.state.run_id;
            }
        }
        if ended {
            self.quit_armed = false;
            if self.live.as_ref().is_some_and(|l| l.state.error.is_none()) {
                self.say("The review ended and stays open here. Press ? for what you can do.");
            }
        }
        if let Some(replay) = &self.replay {
            let outcome = match replay.result.try_recv() {
                Ok(outcome) => Some(outcome),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => Some(Err("the replay crashed".to_owned())),
            };
            if let Some(outcome) = outcome {
                let id = replay.finding_id;
                self.replay = None;
                self.replay_ended(id, outcome);
                ended = true;
            }
        }
        let running = self.data.run.as_ref().is_none_or(|r| r.status == "running");
        if ended
            || (Instant::now() >= self.next_reload
                && (running || self.live_here().is_some_and(|l| !l.state.done)))
        {
            self.reload();
        }
    }

    fn matches(&self, f: &DetailedFinding) -> bool {
        let text = format!(
            "{} {} {} {} {} {} #{}",
            f.name,
            f.file_path,
            f.vuln_class,
            f.severity,
            status_label(&f.status),
            proof_label(f),
            f.id
        )
        .to_lowercase();
        self.filter
            .to_lowercase()
            .split_whitespace()
            .all(|word| text.contains(word))
    }

    fn visible(&self) -> Vec<&DetailedFinding> {
        self.data
            .findings
            .iter()
            .filter(|f| self.matches(f))
            .collect()
    }

    fn selected_finding(&self) -> Option<&DetailedFinding> {
        let id = self.selected?;
        self.data
            .findings
            .iter()
            .find(|f| f.id == id && self.matches(f))
    }

    fn step_finding(&mut self, by: isize) {
        let list = self.visible();
        let at = list.iter().position(|f| Some(f.id) == self.selected);
        let next = at
            .map_or(0, |i| i.saturating_add_signed(by))
            .min(list.len().saturating_sub(1));
        let id = list.get(next).map(|f| f.id);
        if id != self.selected {
            self.selected = id;
            self.scroll = 0;
        }
    }

    fn open_run(&mut self, run_id: i64) {
        self.run_id = Some(run_id);
        self.selected = None;
        self.filter.clear();
        self.proof_open = false;
        self.focus = Focus::List;
        self.tab = Tab::Findings;
        self.list_top = 0;
        self.reload();
    }

    fn key(&mut self, key: KeyEvent) -> Effect {
        if key.kind == KeyEventKind::Release {
            return Effect::None;
        }
        // Raw mode turns Ctrl-C into a plain key. It always quits at once.
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match (key.code, &mut self.ask) {
                (KeyCode::Char('c'), _) => return Effect::Quit,
                (KeyCode::Char('u'), Some((_, text))) => text.clear(),
                _ => {}
            }
            return Effect::None;
        }
        if let Some(ask) = self.ask.take() {
            self.answer(ask, key.code);
            return Effect::None;
        }
        self.message.clear();
        let armed = std::mem::take(&mut self.quit_armed);
        if self.help {
            self.help = false;
            if key.code != KeyCode::Char('q') {
                return Effect::None;
            }
        }
        match key.code {
            KeyCode::Char('q') => return self.quit(armed),
            KeyCode::Esc => {
                if self.proof_open {
                    self.proof_open = false;
                    self.scroll = 0;
                } else if self.focus == Focus::Detail && self.tab == Tab::Findings {
                    self.focus = Focus::List;
                } else if self.tab != Tab::Findings {
                    self.tab = Tab::Findings;
                } else if !self.filter.is_empty() {
                    self.set_filter(String::new());
                } else {
                    return self.quit(armed);
                }
            }
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('1') => self.tab = Tab::Findings,
            KeyCode::Char('2') => self.tab = Tab::Activity,
            KeyCode::Char('3') => self.show_runs(),
            KeyCode::Char(c @ ('p' | 's' | 'x')) if self.review_running() => self.live_key(c),
            KeyCode::Tab => match self.tab {
                Tab::Findings => self.tab = Tab::Activity,
                Tab::Activity => self.show_runs(),
                Tab::Runs => self.tab = Tab::Findings,
            },
            code => match self.tab {
                Tab::Findings => return self.findings_key(code),
                Tab::Activity => self.activity_key(code),
                Tab::Runs => self.runs_key(code),
            },
        }
        Effect::None
    }

    /// Leaving ends work that is still going, so that takes a second press.
    fn quit(&mut self, armed: bool) -> Effect {
        let running = if self.review_running() {
            "The review is still running and quitting stops it. Findings so far are kept."
        } else if self.replay.is_some() {
            "A replay is still running and quitting stops it."
        } else {
            return Effect::Quit;
        };
        if armed {
            return Effect::Quit;
        }
        self.quit_armed = true;
        self.say(format!("{running} Press q again to quit."));
        Effect::None
    }

    fn live_key(&mut self, code: char) {
        let Some(live) = &mut self.live else { return };
        let msg = match code {
            'p' => {
                live.state.paused = !live.state.paused;
                let p = usize::from(live.state.paused);
                [resume_live, pause_live][p](&live.handle);
                let labels = [
                    "Resumed the review.",
                    "Paused the review. Press p to resume.",
                ];
                labels[p].to_owned()
            }
            's' => {
                self.ask = Some((Ask::Steer, String::new()));
                "Send guidance to the planner and active workers".to_owned()
            }
            'x' => match live.state.active_workers.first_mut() {
                Some(w) => {
                    w.state = "cancelling".to_owned();
                    cancel_live_worker(&live.handle, &w.name);
                    format!("Cancelling worker {}.", clean(&w.name))
                }
                None => "No active worker to cancel.".to_owned(),
            },
            _ => return,
        };
        self.say(msg);
    }

    fn answer(&mut self, (ask, mut text): (Ask, String), code: KeyCode) {
        match code {
            KeyCode::Esc => {
                if ask == Ask::Filter {
                    self.set_filter(String::new());
                }
                return;
            }
            KeyCode::Enter => {
                let t = text.trim();
                if !t.is_empty() && ask == Ask::Url {
                    self.ctx.url = Some(t.to_owned());
                    self.start_replay();
                } else if !t.is_empty() && ask == Ask::Steer {
                    if let Some(live) = &mut self.live {
                        push_live_steering(&live.handle, t);
                        live.state.steering_notes.push(t.to_owned());
                    }
                    self.say(format!("Steering note sent: {}", clean(t)));
                }
                return;
            }
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char(c) if text.len() < 500 => text.push(c),
            KeyCode::Down if ask == Ask::Filter => self.step_finding(1),
            KeyCode::Up if ask == Ask::Filter => self.step_finding(-1),
            _ => {}
        }
        if ask == Ask::Filter {
            self.set_filter(text.clone());
        }
        self.ask = Some((ask, text));
    }

    fn set_filter(&mut self, filter: String) {
        self.filter = filter;
        if self.selected_finding().is_none() {
            self.selected = self.visible().first().map(|f| f.id);
            self.scroll = 0;
        }
    }

    fn show_runs(&mut self) {
        self.tab = Tab::Runs;
        self.runs.clear();
        self.load_runs();
    }

    fn scroll_page(&mut self, by: isize) {
        let (rows, height) = self.page_rows;
        self.scroll = self
            .scroll
            .saturating_add_signed(by)
            .min(rows.saturating_sub(height));
    }

    fn findings_key(&mut self, code: KeyCode) -> Effect {
        let reading = self.proof_open || self.focus == Focus::Detail;
        match code {
            KeyCode::Left | KeyCode::Char('h') => {
                if self.proof_open {
                    self.proof_open = false;
                    self.scroll = 0;
                } else {
                    self.focus = Focus::List;
                }
            }
            KeyCode::Right | KeyCode::Char('l') => self.focus = Focus::Detail,
            KeyCode::Enter if self.focus == Focus::List => self.focus = Focus::Detail,
            KeyCode::Enter | KeyCode::Char('p') if self.selected_finding().is_some() => {
                self.proof_open = !self.proof_open;
                self.scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') if reading => self.scroll_page(1),
            KeyCode::Up | KeyCode::Char('k') if reading => self.scroll_page(-1),
            KeyCode::Down | KeyCode::Char('j' | 'n') => self.step_finding(1),
            KeyCode::Up | KeyCode::Char('k' | 'N') => self.step_finding(-1),
            KeyCode::PageDown | KeyCode::Char(' ') => self.scroll_page(self.page_step()),
            KeyCode::PageUp => self.scroll_page(-self.page_step()),
            KeyCode::Char('J') => self.scroll_page(3),
            KeyCode::Char('K') => self.scroll_page(-3),
            KeyCode::Home | KeyCode::Char('g') if reading => self.scroll = 0,
            KeyCode::End | KeyCode::Char('G') if reading => self.scroll_page(isize::MAX),
            KeyCode::Home | KeyCode::Char('g') => self.step_finding(isize::MIN),
            KeyCode::End | KeyCode::Char('G') => self.step_finding(isize::MAX),
            KeyCode::Char('/') => {
                self.focus = Focus::List;
                self.proof_open = false;
                self.ask = Some((Ask::Filter, self.filter.clone()));
            }
            KeyCode::Char('c') => self.mark("confirmed"),
            KeyCode::Char('x') => self.mark("false_positive"),
            KeyCode::Char('f') => self.mark("fixed"),
            KeyCode::Char('o') => self.mark("open"),
            KeyCode::Char('r') => self.start_replay(),
            KeyCode::Char('u') => {
                self.say("Address of the running app, for example http://127.0.0.1:3000");
                self.ask = Some((Ask::Url, self.ctx.url.clone().unwrap_or_default()));
            }
            KeyCode::Char('y') => {
                if let Some(f) = self.selected_finding() {
                    return Effect::Copy(clean_block(&to_markdown_finding(&self.ctx.store, f)));
                }
                self.say("There is no finding to copy.");
            }
            KeyCode::Char('e') => match self.editor() {
                Ok(argv) => return Effect::Edit(argv),
                Err(e) => self.say(clean(&e)),
            },
            _ => {}
        }
        Effect::None
    }

    fn page_step(&self) -> isize {
        (self.page_rows.1.saturating_sub(2)).clamp(1, 200) as isize
    }

    fn activity_key(&mut self, code: KeyCode) {
        let step = self.page_step() as usize;
        let (rows, height) = self.page_rows;
        let end = rows.saturating_sub(height);
        let at = self.activity_scroll.min(end);
        self.activity_scroll = match code {
            KeyCode::Down | KeyCode::Char('j') => at + 1,
            KeyCode::Up | KeyCode::Char('k') => at.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => at + step,
            KeyCode::PageUp => at.saturating_sub(step),
            KeyCode::Home | KeyCode::Char('g') => 0,
            KeyCode::End | KeyCode::Char('G') => end,
            _ => return,
        }
        .min(end);
        self.follow_activity = matches!(code, KeyCode::End | KeyCode::Char('G'));
    }

    fn runs_key(&mut self, code: KeyCode) {
        let last = self.runs.len().saturating_sub(1);
        self.run_cursor = match code {
            KeyCode::Down | KeyCode::Char('j') => self.run_cursor + 1,
            KeyCode::Up | KeyCode::Char('k') => self.run_cursor.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => self.run_cursor + 10,
            KeyCode::PageUp => self.run_cursor.saturating_sub(10),
            KeyCode::Home | KeyCode::Char('g') => 0,
            KeyCode::End | KeyCode::Char('G') => last,
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(id) = self.runs.get(self.run_cursor).map(|r| r.id) {
                    self.open_run(id);
                }
                return;
            }
            _ => return,
        }
        .min(last);
    }

    fn mark(&mut self, status: &str) {
        let Some((id, was)) = self.selected_finding().map(|f| (f.id, f.status.clone())) else {
            return self.say("There is no finding to mark.");
        };
        let now = status_label(status);
        if was == status {
            return self.say(format!("#{id} is already marked {now}."));
        }
        if let Err(e) = update_finding_status(&self.ctx.store, id, status) {
            return self.say(format!("Could not mark #{id}: {}", clean(&e)));
        }
        let back = match was.as_str() {
            "confirmed" => 'c',
            "false_positive" => 'x',
            "fixed" => 'f',
            _ => 'o',
        };
        self.say(format!(
            "Marked #{id} {now}. It was {}: press {back} to set it back.",
            status_label(&was)
        ));
        self.reload();
    }

    fn editor(&self) -> Result<Vec<OsString>, String> {
        let f = self
            .selected_finding()
            .ok_or("There is no finding to open.")?;
        let run = self.data.run.as_ref().ok_or("The run is not loaded yet.")?;
        if f.file_path.trim().is_empty() {
            return Err("This finding names no file.".to_owned());
        }
        let path = confine_path(Path::new(&run.repo_path), &f.file_path)
            .map_err(|e| format!("Did not open it: {e}"))?;
        if !path.is_file() {
            return Err(format!("Did not open it: {} is not a file", f.file_path));
        }
        let editor = ["VISUAL", "EDITOR"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|v| !v.trim().is_empty())
            .ok_or("Set $EDITOR first, for example: export EDITOR=vim")?;
        Ok(editor_command(&editor, &path, f.line_start))
    }

    fn start_replay(&mut self) {
        let Some(id) = self.selected_finding().map(|f| f.id) else {
            return self.say("There is no finding to replay.");
        };
        if let Some(replay) = &self.replay {
            let busy = replay.finding_id;
            return self.say(format!("The replay of #{busy} is still running."));
        }
        let (send, result) = mpsc::channel();
        let (store, url) = (self.ctx.store.clone(), self.ctx.url.clone());
        let task = self.rt.spawn(async move {
            let _ = send.send(replay_finding(&store, id, url.as_deref()).await);
        });
        self.replayed.remove(&id);
        self.replay = Some(Replay {
            finding_id: id,
            started: Instant::now(),
            task,
            result,
        });
    }

    fn replay_ended(&mut self, id: i64, outcome: Result<ReplayOutcome, String>) {
        let (verdict, reason) = match outcome {
            Ok(res) => (res.verdict(), res.reason),
            Err(e) => {
                if e.contains("no target URL") {
                    self.say("This proof needs the running app. Type its address, for example http://127.0.0.1:3000");
                    self.ask = Some((Ask::Url, String::new()));
                    return;
                }
                // A wrong address must not stick.
                self.ctx.url = self.ctx.url.take().filter(|_| !e.contains("URL"));
                ("error", e)
            }
        };
        let next = match verdict {
            "verified_fixed" => " Press f to mark it fixed.",
            _ => "",
        };
        self.say(format!("Replayed #{id}: {}.{next}", replay_word(verdict)));
        if verdict == "error" {
            self.say(format!("Could not replay #{id}: {}", clean(&reason)));
        }
        self.replayed.insert(id, (verdict, reason));
    }
}

// ---------------------------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------------------------

fn put(frame: &mut Frame, area: Rect, lines: Vec<Line<'static>>) {
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw(frame: &mut Frame, app: &mut App) {
    let full = frame.area();
    if full.width < 20 || full.height < 8 {
        put(frame, full, vec![Line::raw("Make the window larger.")]);
        return;
    }
    let inner = Rect::new(1, 0, full.width - 2, full.height);
    let width = inner.width as usize;
    let row = |y: u16, height: u16| Rect::new(inner.x, y, inner.width, height);

    put(frame, row(0, 1), vec![status_line(app, width)]);
    let notice: Vec<Line> = notice(app)
        .map(|text| wrap(&[span(text, PLAIN)], width))
        .unwrap_or_default()
        .into_iter()
        .take(3)
        .collect();
    let top = 2 + notice.len() as u16 + u16::from(!notice.is_empty());
    put(frame, row(2, notice.len() as u16), notice);

    let mut foot = footer(app, width);
    foot.truncate(4);
    let foot_at = full.height - foot.len() as u16;
    put(frame, row(foot_at, foot.len() as u16), foot);
    let body = row(top, foot_at.saturating_sub(top + 1));

    if app.help {
        put(frame, body, help_page(width, body.height as usize));
    } else {
        match app.tab {
            Tab::Findings => draw_findings(frame, body, app),
            Tab::Activity => draw_activity(frame, body, app),
            Tab::Runs => draw_runs(frame, body, app),
        }
    }
    if !app.color {
        for cell in &mut frame.buffer_mut().content {
            cell.fg = Color::Reset;
            cell.bg = Color::Reset;
        }
    }
}

/// Run, state, files read, cost, time.
fn status_line(app: &App, width: usize) -> Line<'static> {
    let run = app.data.run.as_ref();
    let live = app.live_here();
    let target = match (run, live) {
        (Some(r), _) => clean(&r.target_name),
        (None, Some(l)) => clean(&l.target),
        _ => String::new(),
    };
    let state = match live {
        Some(l) if !l.state.done => {
            let pfx = ["", "[PAUSED] "][usize::from(l.state.paused)];
            let step = clean(&l.state.status);
            if step.is_empty() || step.starts_with("running") {
                format!("{pfx}running")
            } else {
                format!("{pfx}running, {step}")
            }
        }
        Some(l) if l.state.error.is_some() => "failed".to_owned(),
        _ => run.map_or(String::new(), |r| clean(&r.status)),
    };
    let coverage = live.map_or(&app.data.coverage, |l| &l.state.coverage);
    let usd = match live {
        Some(l) => match &l.state.spend {
            Some(spend) => spend.cost_usd,
            None => estimate_usage_cost_usd(&l.model, l.state.usage),
        },
        None => run.and_then(|r| r.est_cost_usd),
    };
    let secs = match live {
        Some(l) if !l.state.done => l.started.elapsed().as_secs() as i64,
        _ => run.map_or(0, |r| r.elapsed_secs),
    };
    let mut right = format!(
        "{} of {} files read   {}   {}",
        coverage.modules_audited,
        coverage.modules_total,
        cost(usd),
        duration(secs)
    );
    if width < 90 {
        right = right.replace(" files read", " files").replace("   ", "  ");
    }
    let id = app
        .run_id
        .map_or(String::new(), |id| format!("  run #{id}"));
    let room = width.saturating_sub(text_width(&right) + text_width(&id) + 4);
    let target = shorten_middle(&target, room / 2);
    let state = fit(&state, room.saturating_sub(text_width(&target)));
    let pad = width.saturating_sub(
        text_width(&target) + text_width(&id) + 2 + text_width(&state) + text_width(&right),
    );
    Line::from(vec![
        span(target, BOLD),
        span(id, PLAIN),
        span(format!("  {state}{}", " ".repeat(pad)), PLAIN),
        span(right, DIM),
    ])
}

fn live_banner(s: &LiveState) -> Option<String> {
    let mut parts = Vec::new();
    if s.paused {
        parts.push("[PAUSED]".to_owned());
    }
    if !s.active_workers.is_empty() {
        let mut ws = Vec::new();
        for w in &s.active_workers {
            ws.push(format!("{} ({})", clean(&w.name), clean(&w.state)));
        }
        let n = plural(ws.len(), "active worker");
        parts.push(format!("{n}: {}", ws.join(", ")));
    }
    if let Some(n) = s.steering_notes.last() {
        parts.push(format!("Steering: {}", clean(n)));
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

/// Why the run on screen is not complete, in the core's words.
fn notice(app: &App) -> Option<String> {
    if let Some(live) = app.live_here() {
        let state = &live.state;
        return match (&state.error, &state.warning) {
            (Some(e), _) => Some(format!("The run failed: {}", clean(e))),
            (_, Some(w)) => Some(sentence_case(&clean(w))),
            _ if !state.done => live_banner(state),
            _ => None,
        };
    }
    let run = app.data.run.as_ref()?;
    let why = clean(&run.stop_reason);
    let why = why
        .strip_prefix("budget_exhausted: ")
        .or(why.strip_prefix("completed; "))
        .unwrap_or(&why);
    let head = match run.status.as_str() {
        "partial" => "This run is incomplete",
        "failed" => "The run failed",
        "stopped" => "This run was stopped before it finished",
        _ => return None,
    };
    Some(if why.is_empty() {
        format!("{head}.")
    } else {
        format!("{head}: {why}")
    })
}

/// The message or question of the moment, then the keys that matter here.
fn footer(app: &App, width: usize) -> Vec<Line<'static>> {
    let mut lines = match (&app.ask, &app.replay) {
        (Some((Ask::Filter, text)), _) => vec![Line::from(vec![
            span("Filter: ", BOLD),
            span(clean(text), PLAIN),
            span(" ", DECIDING),
        ])],
        (Some((ask @ (Ask::Url | Ask::Steer), text)), _) => {
            let label = ["Steer: ", "Address: "][usize::from(*ask == Ask::Url)];
            let mut lines = wrap(&[span(app.message.clone(), PLAIN)], width);
            lines.push(Line::from(vec![
                span(label, BOLD),
                span(clean(text), PLAIN),
                span(" ", DECIDING),
            ]));
            lines
        }
        (None, Some(replay)) if app.message.is_empty() => vec![Line::from(vec![
            span(
                format!("Replaying the proof of #{}", replay.finding_id),
                BOLD,
            ),
            span(
                format!(
                    "  {}  free, and you can keep reading",
                    duration(replay.started.elapsed().as_secs() as i64)
                ),
                DIM,
            ),
        ])],
        _ => wrap(&[span(app.message.clone(), BOLD)], width),
    };
    lines.push(hints(app, width));
    lines
}

fn hints(app: &App, width: usize) -> Line<'static> {
    let f = app.selected_finding();
    let marked = f.is_some_and(|f| f.status != "open");
    let mut keys: Vec<(&str, &str)> = match (&app.ask, app.help, app.tab) {
        (Some((Ask::Filter, _)), ..) => {
            vec![
                ("type", "to filter"),
                ("enter", "keep it"),
                ("esc", "show all"),
            ]
        }
        (Some((Ask::Url, _)), ..) => vec![("enter", "replay"), ("esc", "cancel")],
        (Some((Ask::Steer, _)), ..) => vec![("enter", "send note"), ("esc", "cancel")],
        (_, true, _) => vec![("any key", "close")],
        (_, _, Tab::Runs) => vec![("j k", "move"), ("enter", "open run"), ("1", "findings")],
        (_, _, Tab::Activity) => vec![
            ("j k", "scroll"),
            ("g", "top"),
            ("G", "follow"),
            ("1", "findings"),
            ("3", "runs"),
        ],
        _ if f.is_none() => vec![("/", "filter"), ("2", "activity"), ("3", "runs")],
        _ => {
            let mut keys = if app.proof_open {
                vec![("j k", "scroll"), ("esc", "back")]
            } else if app.focus == Focus::Detail {
                vec![
                    ("j k", "scroll"),
                    ("n", "next"),
                    ("p", "proof"),
                    ("esc", "list"),
                ]
            } else {
                vec![("j k", "move"), ("enter", "read"), ("p", "proof")]
            };
            if f.is_some_and(|f| f.proof_level == "executed") {
                keys.push(("r", "replay"));
            }
            keys.push(if marked {
                ("o", "reopen")
            } else {
                ("c", "confirm")
            });
            keys.extend([
                ("x", "false positive"),
                ("f", "fixed"),
                ("y", "copy"),
                ("e", "edit"),
                ("/", "filter"),
                ("3", "runs"),
            ]);
            keys
        }
    };
    if app.ask.is_none() && !app.help && app.review_running() {
        let p = ["pause", "resume"][usize::from(app.live.as_ref().is_some_and(|l| l.state.paused))];
        keys.extend([("p", p), ("s", "steer"), ("x", "stop worker")]);
    }
    let ends: &[(&str, &str)] = if app.ask.is_some() || app.help {
        &[]
    } else {
        &[("?", "all keys"), ("q", "quit")]
    };
    let size = |keys: &[(&str, &str)]| {
        keys.iter()
            .map(|(k, what)| k.len() + what.len() + 4)
            .sum::<usize>()
    };
    while size(&keys) + size(ends) > width + 3 && !keys.is_empty() {
        keys.pop();
    }
    keys.extend(ends);
    let mut spans = Vec::new();
    for (key, what) in keys {
        spans.push(span(key, BOLD));
        spans.push(span(format!(" {what}   "), DIM));
    }
    Line::from(spans)
}

fn help_page(width: usize, height: usize) -> Vec<Line<'static>> {
    let groups: [(&str, &[(&str, &str)]); 4] = [
        (
            "Move",
            &[
                ("j k, arrows", "move in the list, or scroll what you read"),
                ("enter, l", "read the finding; again for its proof"),
                ("h, esc", "go back"),
                ("n N", "next or previous finding"),
                ("J K, PgUp PgDn, space", "scroll the open finding"),
                ("g G", "first and last"),
                ("/", "filter by any word: title, file, severity, status"),
            ],
        ),
        (
            "Check a finding",
            &[
                ("p", "the proof: what was sent, what came back"),
                ("r", "replay the saved proof, free"),
                ("u", "set the address of the running app for web proofs"),
                ("e", "open the file at the line, in $VISUAL or $EDITOR"),
                ("y", "copy the finding as Markdown"),
            ],
        ),
        (
            "Decide",
            &[
                ("c", "confirmed"),
                ("x", "false positive"),
                ("f", "fixed"),
                ("o", "open again; every mark can be set back"),
            ],
        ),
        (
            "Views",
            &[
                ("1 2 3, tab", "findings, activity, saved runs"),
                ("p s x (live)", "pause/resume, steer, cancel worker"),
                ("q", "quit"),
                ("ctrl-c", "quit at once"),
            ],
        ),
    ];
    let columns = if width >= 110 { 2 } else { 1 };
    let each = (width - 3 * (columns - 1)) / columns;
    let mut pages: Vec<Page> = (0..columns).map(|_| Page::new(each)).collect();
    // One column has to fit 24 rows, so it goes without the blank lines.
    let tight = columns == 1 && height < 28;
    for (i, (title, keys)) in groups.iter().enumerate() {
        let page = &mut pages[i / 2 * (columns - 1)];
        if tight {
            page.lines.push(Line::from(span(*title, BOLD)));
        } else {
            page.heading(title, "");
        }
        for (key, what) in *keys {
            let label = vec![span(format!("  {}", fit(key, 23)), PLAIN)];
            if tight {
                let mut line = label;
                line.push(span(fit(what, each.saturating_sub(25)), DIM));
                page.lines.push(Line::from(line));
            } else {
                page.hang(label, &[span(*what, DIM)], usize::MAX);
            }
        }
    }
    let right = if columns == 2 { pages.pop() } else { None };
    let left = pages.remove(0).lines;
    match right {
        Some(right) => beside(left, right.lines, each),
        None => left,
    }
}

fn draw_findings(frame: &mut Frame, area: Rect, app: &mut App) {
    if app.data.findings.is_empty() {
        return draw_empty(frame, area, app);
    }
    if app.proof_open && app.selected_finding().is_some() {
        return draw_page(frame, area, app);
    }
    if area.width + 2 < WIDE {
        match app.focus {
            Focus::Detail if app.selected_finding().is_some() => draw_page(frame, area, app),
            _ => draw_list(frame, area, app),
        }
        return;
    }
    let list = (area.width * 38 / 100).clamp(38, 66);
    draw_list(
        frame,
        Rect {
            width: list,
            ..area
        },
        app,
    );
    let rule = vec![Line::from(span("│", DIM)); area.height as usize];
    put(
        frame,
        Rect {
            x: area.x + list + 1,
            width: 1,
            ..area
        },
        rule,
    );
    let page = Rect {
        x: area.x + list + 4,
        width: area.width - list - 4,
        ..area
    };
    draw_page(frame, page, app);
}

/// The list: findings under their severity, worst first.
fn draw_list(frame: &mut Frame, area: Rect, app: &mut App) {
    let width = area.width as usize;
    let list = app.visible();
    let ran = list.iter().filter(|f| f.proof_level == "executed").count();
    let mut head = vec![
        span(plural(list.len(), "finding"), BOLD),
        span(format!("  {} ran", plural(ran, "proof")), DIM),
    ];
    if !app.filter.is_empty() {
        head = vec![
            span(
                format!("{} of {} ", list.len(), app.data.findings.len()),
                BOLD,
            ),
            span(format!("match \"{}\"", clean(&app.filter)), DIM),
        ];
    }
    let at = list.iter().position(|f| Some(f.id) == app.selected);
    let group = |severity: &str| {
        let n = list.iter().filter(|f| f.severity == severity).count();
        Line::from(vec![
            span(sentence_case(&clean(severity)), severity_style(severity)),
            span(format!("  {n}"), DIM),
        ])
    };

    // Every row knows its finding. Rows of headings and gaps have none.
    let mut rows: Vec<(Option<usize>, Line<'static>)> = Vec::new();
    for (i, f) in list.iter().enumerate() {
        if i > 0 && list[i - 1].severity != f.severity {
            rows.push((None, Line::default()));
            rows.push((None, group(&f.severity)));
        }
        let selected = Some(i) == at;
        let settled = matches!(f.status.as_str(), "false_positive" | "fixed");
        let active = app.focus == Focus::List;
        let mark = match (selected, active) {
            (true, true) => span("▌ ", severity_style(&f.severity).patch(BOLD)),
            (true, false) => span("▌ ", DIM),
            _ => span("  ", PLAIN),
        };
        let title = match (selected, settled) {
            (true, _) => BOLD,
            (_, true) => DIM,
            _ => PLAIN,
        };
        let replaying = app.replay.as_ref().is_some_and(|r| r.finding_id == f.id);
        let mut label = if replaying {
            "replaying"
        } else {
            proof_label(f)
        }
        .to_owned();
        if settled && !replaying {
            label = status_label(&f.status);
        } else if f.status != "open" {
            label = format!("{}, {label}", status_label(&f.status));
        }
        let place = format!("{}:{}", clean(&f.file_path), f.line_start);
        let room = width.saturating_sub(4 + label.len());
        rows.push((
            Some(i),
            Line::from(vec![
                mark.clone(),
                span(fit(&clean(&f.name), width - 2), title),
            ]),
        ));
        rows.push((
            Some(i),
            Line::from(vec![
                mark,
                span(fit(&shorten_middle(&place, room), room), DIM),
                span("  ", PLAIN),
                span(
                    label,
                    if f.proof_level == "executed" {
                        BOLD
                    } else {
                        DIM
                    },
                ),
            ]),
        ));
    }

    let room = (area.height as usize).saturating_sub(3).max(1);
    let first = rows
        .iter()
        .position(|r| r.0 == at && at.is_some())
        .unwrap_or(0);
    let mut top = app.list_top.min(rows.len().saturating_sub(room)).min(first);
    if first + 2 > top + room {
        top = first + 2 - room;
    }
    let list_top = top;
    let mut lines = vec![Line::from(head)];
    if list.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(span(
            "Nothing matches. Press esc to show all.",
            PLAIN,
        )));
    } else {
        // The severity of the first row stays on screen however far the list is scrolled.
        while rows.get(top).is_some_and(|r| r.0.is_none()) {
            top += 1;
        }
        let leading = rows[top].0.map_or("", |i| list[i].severity.as_str());
        lines.push(Line::default());
        lines.push(group(leading));
        lines.extend(rows.into_iter().skip(top).take(room).map(|r| r.1));
    }
    if let Some(at) = at.filter(|_| list.len() * 2 > room) {
        let count = format!("{} of {}", at + 1, list.len());
        let pad = width.saturating_sub(lines[2].width() + count.len());
        lines[2]
            .spans
            .push(span(format!("{}{count}", " ".repeat(pad)), DIM));
    }
    app.list_top = list_top;
    put(frame, area, lines);
}

/// The open finding or its proof, laid out once and then only scrolled.
fn draw_page(frame: &mut Frame, area: Rect, app: &mut App) {
    let Some(f) = app.selected_finding() else {
        return;
    };
    let id = f.id;
    let width = area.width as usize;
    let key = (id, app.proof_open, width, app.version);
    if app.page.as_ref().is_none_or(|(k, _)| *k != key) {
        let run = app.data.run.as_ref();
        let run_id = run.map_or(0, |r| r.id);
        let proof = match app.proofs.get(&id) {
            Some(proof) => proof.clone(),
            None => load_proof_detail(&app.ctx.store, f, run.map_or("", |r| &r.repo_path))
                .unwrap_or_default(),
        };
        let page = if app.proof_open {
            proof_page(f, &proof, run_id, width)
        } else {
            finding_page(f, &proof, app.replayed.get(&id), run_id, width)
        };
        app.page = Some((key, page.lines));
        app.proofs.insert(id, proof);
    }
    let lines = app.page.as_ref().map_or(&[][..], |(_, lines)| lines);
    let height = area.height as usize;
    let end = lines.len().saturating_sub(height);
    app.scroll = app.scroll.min(end);
    app.page_rows = (lines.len(), height);
    let mut shown: Vec<Line> = lines
        .iter()
        .skip(app.scroll)
        .take(height)
        .cloned()
        .collect();
    if app.scroll < end
        && let Some(last) = shown.last_mut()
    {
        let left = lines.len() - app.scroll - height + 1;
        *last = Line::from(span(format!("↓ {} more", plural(left, "line")), DIM));
    }
    put(frame, area, shown);
}

/// No findings: say what that means here and where to look.
fn draw_empty(frame: &mut Frame, area: Rect, app: &App) {
    let mut page = Page::new(area.width as usize);
    let running = match app.live_here() {
        Some(live) => !live.state.done,
        None => app.data.run.as_ref().is_some_and(|r| r.status == "running"),
    };
    let failed = app.live_here().is_some_and(|l| l.state.error.is_some())
        || app.data.run.as_ref().is_some_and(|r| r.status == "failed");
    let coverage = app
        .live_here()
        .map_or(&app.data.coverage, |l| &l.state.coverage);
    if running {
        page.heading("Nothing found yet", "");
        page.say("Findings appear here as soon as they are recorded.", PLAIN);
        page.heading("Right now", "2 shows everything");
        let rows = activity_rows(app);
        let room = (area.height as usize).saturating_sub(6).min(14);
        for row in rows.iter().skip(rows.len().saturating_sub(room)) {
            let text = row.iter().map(|s| s.content.as_ref()).collect::<String>();
            page.lines.push(Line::from(span(
                format!("  {}", fit(&text, page.width - 2)),
                DIM,
            )));
        }
        if rows.is_empty() {
            page.say("Waiting for the first step.", DIM);
        }
    } else if failed {
        page.heading("No findings, because the run failed", "");
        page.say(
            "Fix the cause above, then run the same command again.",
            PLAIN,
        );
        page.say(
            "Press 2 to see what it did, or 3 to open another run.",
            PLAIN,
        );
    } else {
        page.heading("No findings", "");
        page.say(
            &format!(
                "This run read {} of {} files in full and {} in part, and reported nothing. That is not proof that the code is safe.",
                coverage.modules_audited, coverage.modules_total, coverage.modules_in_part
            ),
            PLAIN,
        );
        page.say(
            "Press 2 to see what it did, or 3 to open another run.",
            PLAIN,
        );
    }
    put(frame, area, page.lines);
}

/// What the run did, one entry each. Before a live run is recorded, its own notes stand in.
fn activity_rows(app: &App) -> Vec<Spans> {
    if app.data.activity.is_empty()
        && let Some(live) = app.live_here()
    {
        let notes = live.state.recent_activity.iter();
        return notes.map(|n| vec![span(clean(n), PLAIN)]).collect();
    }
    app.data
        .activity
        .iter()
        .map(|a| {
            let time = clean(a.created_at.get(11..19).unwrap_or(""));
            let what = clean(if a.tool.is_empty() { &a.kind } else { &a.tool }).replace('_', " ");
            let mut row = vec![
                span(format!("{time}  "), DIM),
                span(format!("{}  ", fit(&clean(&a.worker), 14)), DIM),
                span(format!("{}  ", fit(&what, 18)), PLAIN),
            ];
            if a.is_error {
                row.push(span("error  ", BOLD));
            }
            row.push(span(clean(&call_text(&a.summary)), DIM));
            row
        })
        .collect()
}

/// The values of a tool call without the JSON around them. The log cuts long calls short.
fn call_text(summary: &str) -> String {
    let Some(Value::Object(call)) = ["", "}", "\"}"]
        .iter()
        .find_map(|end| serde_json::from_str(&format!("{summary}{end}")).ok())
    else {
        return summary.to_owned();
    };
    let values = call.values().filter_map(|v| match v {
        Value::Null => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        v => Some(v.to_string()),
    });
    values.collect::<Vec<_>>().join("  ")
}

/// 2550000 as 2.5M.
fn short_count(n: u64) -> String {
    match n {
        0..=9_999 => n.to_string(),
        10_000..=999_999 => format!("{}k", n / 1000),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

fn cache_percent(usage: TokenUsage) -> f64 {
    let input = usage.input_tokens + usage.cache_read_tokens + usage.cache_write_tokens;
    if input == 0 {
        0.0
    } else {
        usage.cache_read_tokens as f64 / input as f64 * 100.0
    }
}

fn draw_activity(frame: &mut Frame, area: Rect, app: &mut App) {
    let rows = activity_rows(app);
    let usage = match (app.live_here(), &app.data.run) {
        (Some(live), _) => live.state.usage,
        (None, Some(run)) => TokenUsage {
            input_tokens: run.input_tokens.max(0) as u64,
            output_tokens: run.output_tokens.max(0) as u64,
            cache_read_tokens: run.cache_read_tokens.unwrap_or(0).max(0) as u64,
            cache_write_tokens: run.cache_write_tokens.unwrap_or(0).max(0) as u64,
        },
        _ => TokenUsage::default(),
    };
    let mut head = vec![
        span("Activity", BOLD),
        span(format!("  {}", plural(rows.len(), "step")), DIM),
    ];
    if usage.total() > 0 {
        head.push(span(
            format!(
                ", {} tokens in, {} out, {:.1}% of input from cache",
                short_count(
                    usage.input_tokens + usage.cache_read_tokens + usage.cache_write_tokens
                ),
                short_count(usage.output_tokens),
                cache_percent(usage)
            ),
            DIM,
        ));
    }
    if rows.len() as i64 == MAX_ACTIVITY_LISTED {
        head.push(span("  the newest ones", DIM));
    }
    put(frame, Rect { height: 1, ..area }, vec![Line::from(head)]);

    let body = Rect {
        y: area.y + 2,
        height: area.height.saturating_sub(2),
        ..area
    };
    let mut page = Page::new(area.width as usize);
    let narrow = area.width + 2 < WIDE;
    for mut row in rows {
        let text = row.pop().into_iter().collect::<Vec<_>>();
        if narrow && row.len() > 2 {
            row.remove(0);
        }
        page.hang(row, &text, usize::MAX);
    }
    let height = body.height as usize;
    let end = page.lines.len().saturating_sub(height);
    let top = if app.follow_activity {
        end
    } else {
        app.activity_scroll.min(end)
    };
    app.activity_scroll = top;
    app.page_rows = (page.lines.len(), height);
    if page.lines.is_empty() {
        page.lines
            .push(Line::from(span("Waiting for the first step.", DIM)));
    }
    put(
        frame,
        body,
        page.lines.into_iter().skip(top).take(height).collect(),
    );
}

fn draw_runs(frame: &mut Frame, area: Rect, app: &mut App) {
    let width = area.width as usize;
    let wide = width >= 98;
    let name = width
        .saturating_sub(if wide { 79 } else { 55 })
        .clamp(8, 40);
    let cells = |id: &str,
                 target: &str,
                 status: &str,
                 found: &str,
                 ran: &str,
                 cost: &str,
                 time: &str,
                 date: &str| {
        let mut text = format!(
            "{}  {}  {}  {}",
            fit(id, 6),
            fit(target, name),
            fit(status, 9),
            fit(found, 8)
        );
        if wide {
            text.push_str(&format!("  {}", fit(ran, 6)));
        }
        text.push_str(&format!("  {}", fit(cost, 9)));
        if wide {
            text.push_str(&format!("  {}", fit(time, 8)));
        }
        text.push_str(&format!("  {}", fit(date, if wide { 16 } else { 10 })));
        text
    };
    let mut lines = vec![
        Line::from(vec![
            span(plural(app.runs.len(), "saved run"), BOLD),
            span("  newest first", DIM),
        ]),
        Line::default(),
        Line::from(span(
            format!(
                "  {}",
                cells(
                    "Run",
                    "Target",
                    "State",
                    "Findings",
                    "Proofs",
                    "Est. cost",
                    "Time",
                    if wide { "Started (UTC)" } else { "Started" }
                )
            ),
            DIM,
        )),
    ];
    let room = (area.height as usize).saturating_sub(3);
    let top = (app.run_cursor + 1).saturating_sub(room);
    for (i, r) in app.runs.iter().enumerate().skip(top).take(room) {
        let selected = i == app.run_cursor;
        let id = format!(
            "#{}{}",
            r.id,
            if Some(r.id) == app.run_id { " *" } else { "" }
        );
        let text = cells(
            &id,
            &clean(&r.target_name),
            &clean(&r.status),
            &r.findings_total.to_string(),
            &r.findings_executed.to_string(),
            &r.est_cost_usd
                .map_or("unknown".to_owned(), |c| format!("${c:.2}")),
            &duration(r.elapsed_secs),
            &clean(&r.created_at)
                .chars()
                .take(if wide { 16 } else { 10 })
                .collect::<String>()
                .replace('T', " "),
        );
        lines.push(Line::from(vec![
            span(if selected { "▌ " } else { "  " }, BOLD),
            span(text, if selected { BOLD } else { PLAIN }),
        ]));
    }
    put(frame, area, lines);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::SpendSummary;
    use ratatui::backend::TestBackend;
    use rusqlite::params;

    /// A demo run: a web proof (critical), an offline C proof (high), and a medium one without.
    fn demo(tag: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("sekiwake-tui-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::interface::seed_demo_run(&dir).unwrap();
        let store = Store::open(&dir).unwrap();
        (dir, store)
    }

    fn sql(store: &Store, statement: &str) {
        let run = |c: &rusqlite::Connection| c.execute(statement, []).map_err(|e| e.to_string());
        store.with_conn(run).unwrap();
    }

    fn app(store: &Store, run_id: i64) -> App {
        let ctx = BrowseContext {
            store: store.clone(),
            url: None,
        };
        let mut app = App::open(ctx, run_id, tokio::runtime::Handle::current()).unwrap();
        app.color = true;
        app
    }

    fn live_app(store: &Store, state: LiveState) -> App {
        let ctx = BrowseContext {
            store: store.clone(),
            url: None,
        };
        let mut app = App::new(ctx, tokio::runtime::Handle::current());
        app.live = Some(Live {
            handle: Arc::new(Mutex::new(state)),
            state: LiveState::default(),
            target: "demo-repo".to_owned(),
            model: "claude-sonnet-4-5".to_owned(),
            started: Instant::now(),
        });
        app.tick();
        app
    }

    fn press(app: &mut App, keys: &str) -> Effect {
        let mut last = Effect::None;
        for c in keys.chars() {
            let code = match c {
                '\n' => KeyCode::Enter,
                '\x1b' => KeyCode::Esc,
                c => KeyCode::Char(c),
            };
            last = app.key(KeyEvent::from(code));
        }
        last
    }

    fn draw_at(app: &mut App, w: u16, h: u16) -> ratatui::buffer::Buffer {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        terminal.backend().buffer().clone()
    }

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let buf = draw_at(app, w, h);
        let mut out = String::new();
        for y in 0..h {
            let mut x = 0;
            while x < w {
                let symbol = buf[(x, y)].symbol();
                out.push_str(symbol);
                x += text_width(symbol).max(1) as u16;
            }
            out.push('\n');
        }
        out
    }

    #[track_caller]
    fn has(text: &str, wanted: &[&str]) {
        for w in wanted {
            assert!(text.contains(w), "missing {w:?} in:\n{text}");
        }
    }

    #[tokio::test]
    async fn a_running_review_shows_spend_steps_and_cache_and_quits_on_the_second_q() {
        let (dir, store) = demo("live");
        let state = LiveState {
            status: "verifying".to_owned(),
            recent_activity: vec![
                "[w1] read_file routes/login.ts".to_owned(),
                "[twin] ASan stack-buffer-overflow reproduced".to_owned(),
            ],
            usage: TokenUsage {
                input_tokens: 100_000,
                output_tokens: 10_000,
                cache_read_tokens: 300_000,
                cache_write_tokens: 0,
            },
            ..LiveState::default()
        };
        let mut app = live_app(&store, state);
        // Before the run is recorded there is nothing to load, and the screen says so.
        has(
            &screen(&mut app, 140, 30),
            &[
                "running, verifying",
                "est. $0.54",
                "Nothing found yet",
                "ASan",
            ],
        );
        press(&mut app, "2");
        has(
            &screen(&mut app, 140, 30),
            &["400k tokens in, 10k out, 75.0% of input from cache"],
        );
        has(
            &screen(&mut app, 140, 30),
            &["ASan stack-buffer-overflow reproduced"],
        );

        // A plain c is not Ctrl-C, and q asks once while work is going on.
        assert_eq!(press(&mut app, "c"), Effect::None);
        assert_eq!(press(&mut app, "q"), Effect::None);
        has(&screen(&mut app, 140, 30), &["Press q again to quit"]);
        assert_eq!(press(&mut app, "j"), Effect::None);
        assert_eq!(
            press(&mut app, "q"),
            Effect::None,
            "another key disarms quitting"
        );
        assert_eq!(press(&mut app, "q"), Effect::Quit);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(app.key(ctrl_c), Effect::Quit);

        // The view stays open on the finished run, with everything a saved run offers.
        {
            let mut state = app.live.as_ref().unwrap().handle.lock().unwrap();
            state.run_id = Some(1);
            state.done = true;
            state.spend = Some(SpendSummary {
                cost_usd: Some(0.31),
                ..SpendSummary::default()
            });
        }
        app.tick();
        press(&mut app, "1");
        assert!(app.message.is_empty());
        has(
            &screen(&mut app, 140, 30),
            &[
                "run #1  completed",
                "est. $0.31",
                "3 findings  2 proofs ran",
            ],
        );
        press(&mut app, "c");
        has(&screen(&mut app, 140, 30), &["Marked #1 confirmed"]);
        assert_eq!(press(&mut app, "q"), Effect::Quit);
        let mut st = LiveState {
            status: "round 1/2".into(),
            ..LiveState::default()
        };
        st.active_workers.push(crate::investigation::ActiveWorker {
            name: "w1".into(),
            intent_id: 7,
            summary: "Audit".into(),
            state: "running".into(),
        });
        let mut ctl = live_app(&store, st);
        let s0 = screen(&mut ctl, 140, 30);
        has(&s0, &["1 active worker: w1 (running)"]);
        press(&mut ctl, "p");
        let s1 = screen(&mut ctl, 140, 30);
        has(&s1, &["[PAUSED]", "Paused the review"]);
        press(&mut ctl, "pscheck auth.js\nx");
        let s2 = screen(&mut ctl, 140, 30);
        has(&s2, &["Steering: check auth.js", "Cancelling worker w1"]);
        let h = ctl.live.as_ref().unwrap().handle.lock().unwrap();
        assert!(
            !h.paused && h.pending_steering == ["check auth.js"] && h.cancelled_workers == ["w1"]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn every_size_shows_the_finding_its_code_its_proof_and_what_to_do() {
        let (dir, store) = demo("sizes");
        let mut app = app(&store, 1);
        for (w, h) in [(120, 40), (200, 60)] {
            let text = screen(&mut app, w, h);
            has(
                &text,
                &[
                    "3 findings  2 proofs ran",
                    "Critical  1",
                    "routes/search.js:2",
                    "proof ran",
                    "no proof",
                    "A web proof ran and passed.",
                    "Status: open",
                    "Code",
                    "1022117",
                    "The check said",
                    "? all keys",
                ],
            );
        }
        // A narrow terminal shows the list or the finding, each at full width.
        let list = screen(&mut app, 80, 24);
        has(
            &list,
            &[
                "Unsanitized SQL interpolation in catalog search",
                "? all keys",
            ],
        );
        assert!(!list.contains("Status: open"), "{list}");
        press(&mut app, "\n");
        let page = screen(&mut app, 80, 24);
        has(&page, &["Status: open", "lines more"]);
        assert!(!page.contains("3 findings"), "{page}");
        press(&mut app, "\x1b");
        has(&screen(&mut app, 80, 24), &["3 findings"]);
        // Too small to use is said, and nothing panics on the way down.
        for (w, h) in [(60, 12), (30, 9), (20, 8), (10, 3), (1, 1)] {
            for keys in ["", "2", "3", "1p", "?", " "] {
                press(&mut app, keys);
                draw_at(&mut app, w, h);
            }
            app.help = false;
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_proof_view_shows_both_sides_and_marks_what_decided() {
        let (dir, store) = demo("proof");
        let mut app = app(&store, 1);
        press(&mut app, "p");
        has(
            &screen(&mut app, 120, 60),
            &[
                "The deciding difference",
                "Proof request",
                "Normal request",
                "Came back",
                "What the check showed",
                "Whether it matters here is your call.",
            ],
        );
        // The value is marked by reversed video, so it stands out without color too.
        for color in [true, false] {
            app.color = color;
            let buf = draw_at(&mut app, 120, 60);
            let marked: String = buf
                .content
                .iter()
                .filter(|c| c.modifier.contains(Modifier::REVERSED))
                .map(|c| c.symbol())
                .collect();
            assert!(marked.contains("1022117"), "marked: {marked:?}");
        }

        press(&mut app, "\x1bjp");
        has(
            &screen(&mut app, 120, 60),
            &[
                "What ran",
                "A repeated 32 times",
                "The lines that decided it",
                "▌ ERROR: AddressSanitizer: stack-buffer-overflow",
                "The test",
                "parse_header_tag(buf)",
            ],
        );
        press(&mut app, "\x1bjp");
        has(
            &screen(&mut app, 120, 60),
            &[
                "No proof",
                "Nothing ran for this finding.",
                "What would prove it",
            ],
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_mark_is_saved_by_the_core_and_can_be_set_back() {
        let (dir, store) = demo("mark");
        let mut app = app(&store, 1);
        let status = || crate::investigation::finding_status(&store, 1).unwrap();
        for (key, saved) in [
            ("c", "confirmed"),
            ("x", "false_positive"),
            ("f", "fixed"),
            ("o", "open"),
        ] {
            press(&mut app, key);
            assert_eq!(status(), saved);
            has(&screen(&mut app, 120, 40), &["Marked #1", "to set it back"]);
        }
        press(&mut app, "o");
        has(&screen(&mut app, 120, 40), &["#1 is already marked open."]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_replay_runs_in_the_background_and_asks_for_a_missing_address() {
        let (dir, store) = demo("replay");
        let mut app = app(&store, 1);
        press(&mut app, "r");
        assert!(app.replay.is_some());
        // Keys keep working while it runs.
        has(&screen(&mut app, 120, 40), &["Replaying the proof of #1"]);
        press(&mut app, "j");
        assert_eq!(app.selected, Some(2));
        press(&mut app, "k");
        let settle = async |app: &mut App| {
            for _ in 0..500 {
                app.tick();
                if app.replay.is_none() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("the replay never ended");
        };
        settle(&mut app).await;
        has(
            &screen(&mut app, 120, 40),
            &["Type its address", "Address:"],
        );

        // An address that nothing listens on is an error, and the status stays as it was.
        press(&mut app, "http://127.0.0.1:9\n");
        assert!(app.replay.is_some());
        settle(&mut app).await;
        has(
            &screen(&mut app, 120, 60),
            &["Replay just now", "Status: open"],
        );
        assert!(app.replayed.contains_key(&1));
        assert_eq!(
            crate::investigation::finding_status(&store, 1).unwrap(),
            "open"
        );
        // An address outside the allowed ones is refused by the core, in its own words.
        press(&mut app, "u");
        app.ask = Some((Ask::Url, "http://example.test".to_owned()));
        press(&mut app, "\n");
        settle(&mut app).await;
        has(&screen(&mut app, 120, 40), &["Could not replay #1"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn no_window_is_too_small_to_draw() {
        let (dir, store) = demo("small");
        for left in [3, 1] {
            sql(&store, &format!("DELETE FROM findings WHERE id > {left}"));
            for keys in ["", "G", "\n", "p", "2", "3", "?", "/strcpy"] {
                let mut app = app(&store, 1);
                press(&mut app, keys);
                for (w, h) in [1, 40, 80, 120]
                    .into_iter()
                    .flat_map(|w| (1..=30).map(move |h| (w, h)))
                {
                    draw_at(&mut app, w, h);
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sixty_findings_keep_the_selection_in_view_and_filter_by_any_word() {
        let (dir, store) = demo("sixty");
        for i in 0..57 {
            sql(
                &store,
                &format!(
                    "INSERT INTO findings(run_id, vuln_class, name, severity, summary, counterevidence)
                     VALUES (1, 'weak_hash', 'Weak hash 検索 number {i:02}', 'low', 's', 'none')"
                ),
            );
        }
        let mut app = app(&store, 1);
        for (w, h) in [(80, 24), (120, 40), (200, 60)] {
            for keys in ["G", "g", "jjjjjjjjjjjjjjjjjjjjjj", "kkkkkkkk", "G"] {
                press(&mut app, keys);
                let name = app.selected_finding().unwrap().name.clone();
                let text = screen(&mut app, w, h);
                let start: String = name.chars().take(20).collect();
                let chosen = text.lines().any(|l| l.contains('▌') && l.contains(&start));
                assert!(chosen, "{name} is not in view at {w}x{h}:\n{text}");
            }
        }
        // Wide characters do not push the divider out of its column.
        let text = screen(&mut app, 120, 40);
        let columns: HashSet<usize> = text
            .lines()
            .filter_map(|l| l.split_once('│').map(|(left, _)| text_width(left)))
            .collect();
        assert_eq!(columns.len(), 1, "{text}");

        press(&mut app, "/strcpy");
        has(
            &screen(&mut app, 120, 40),
            &["Filter: strcpy", "1 of 60", "Unbounded strcpy"],
        );
        press(&mut app, "zzz\n");
        has(
            &screen(&mut app, 120, 40),
            &["Nothing matches. Press esc to show all."],
        );
        press(&mut app, "\x1b");
        has(&screen(&mut app, 120, 40), &["60 findings"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn incomplete_failed_and_empty_runs_say_what_happened_and_open_from_the_list() {
        let (dir, store) = demo("states");
        for (status, reason) in [
            (
                "partial",
                "budget_exhausted: turn limit reached (24 of 24 used)",
            ),
            ("failed", "planning failed: HTTP 401"),
            ("completed", "completed"),
        ] {
            let insert = |c: &rusqlite::Connection| {
                c.execute(
                    "INSERT INTO runs(target_id, goal, model, provider, status, stop_reason)
                     VALUES (1, 'g', 'm', 'p', ?1, ?2)",
                    params![status, reason],
                )
                .map_err(|e| e.to_string())
            };
            store.with_conn(insert).unwrap();
        }
        let mut app = app(&store, 1);
        press(&mut app, "3");
        has(
            &screen(&mut app, 120, 40),
            &["4 saved runs", "partial", "failed", "#1 *", "Est. cost"],
        );
        for (id, wanted) in [
            (4, "No findings\n"),
            (3, "The run failed: planning failed: HTTP 401"),
            (
                2,
                "This run is incomplete: turn limit reached (24 of 24 used)",
            ),
        ] {
            app.open_run(id);
            let text = screen(&mut app, 120, 40);
            let text: String = text
                .lines()
                .map(|l| format!("{}\n", l.trim_end()))
                .collect();
            has(&text, &[wanted, &format!("run #{id}")]);
        }
        // Enter opens the run under the cursor.
        press(&mut app, "3G\n");
        assert_eq!((app.run_id, app.tab), (Some(1), Tab::Findings));
        let ctx = app.ctx.clone();
        let missing = App::open(ctx, 99, tokio::runtime::Handle::current());
        assert_eq!(missing.err().unwrap(), "run #99 not found");
        let _ = std::fs::remove_dir_all(dir);
    }

    const HOSTILE: &str = "a\x1b]52;c;ZXZpbA==\x07b\x1b]8;;http://evil.test\x07link\x1b]8;;\x07\x1b[2J\r\u{202e}gnp.exe\u{2066}\u{9b}31m\u{200b}z";

    fn assert_harmless(text: &str) {
        for c in text.chars() {
            let hidden = matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            let control = c.is_control() && c != '\n' && c != '\t';
            assert!(!hidden && !control, "{c:?} got through in:\n{text}");
        }
    }

    #[tokio::test]
    async fn hostile_text_is_shown_and_never_obeyed() {
        let (dir, store) = demo("hostile");
        let fill = |c: &rusqlite::Connection| {
            c.execute(
                "UPDATE findings SET name = ?1, summary = ?1, report_md = ?1, counterevidence = ?1,
                     vuln_class = ?1",
                [HOSTILE],
            )
            .and_then(|_| c.execute("UPDATE evidence_snapshots SET file_path = ?1 WHERE kind = 'code_slice'", [HOSTILE]))
            .and_then(|_| c.execute("UPDATE evidence_snapshots SET req_head = ?1, resp_head = ?1, url = ?1 WHERE kind = 'http_exchange'", [HOSTILE]))
            .and_then(|_| c.execute("UPDATE activity SET worker = ?1, tool = ?1, summary = ?1", [HOSTILE]))
            .and_then(|_| c.execute("UPDATE targets SET name = ?1", [HOSTILE]))
            .and_then(|_| c.execute("UPDATE runs SET status = 'partial', stop_reason = ?1", [HOSTILE]))
            .map_err(|e| e.to_string())
        };
        store.with_conn(fill).unwrap();
        // Bodies and tool output live in blobs, so write over every one of them.
        let mut folders = vec![dir.join("blobs")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                match entry.path() {
                    p if p.is_dir() => folders.push(p),
                    p => std::fs::write(p, HOSTILE).unwrap(),
                }
            }
        }
        let mut app = app(&store, 1);
        let mut seen = String::new();
        for keys in ["", "p", "\x1bj", "p", "\x1bj", "p", "\x1b2", "3", "1"] {
            press(&mut app, keys);
            for (w, h) in [(80, 24), (120, 40), (200, 120)] {
                let text = screen(&mut app, w, h);
                assert_harmless(&text);
                seen.push_str(&text);
            }
        }
        has(&seen, &["␛]52;c;", "<U+202E>gnp.exe"]);
        for _ in 0..3 {
            let Effect::Copy(text) = press(&mut app, "y") else {
                panic!("nothing was copied");
            };
            assert_harmless(&text);
            press(&mut app, "k");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn no_color_draws_every_state_without_one() {
        let (dir, store) = demo("nocolor");
        let mut app = app(&store, 1);
        for color in [true, false] {
            app.color = color;
            let mut colored = false;
            for keys in ["", "p", "\x1b2", "3", "?", "\x1b1"] {
                press(&mut app, keys);
                let buf = draw_at(&mut app, 120, 40);
                colored |= buf
                    .content
                    .iter()
                    .any(|c| c.fg != Color::Reset || c.bg != Color::Reset);
            }
            assert_eq!(colored, color);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_editor_gets_one_absolute_path_and_no_options_from_a_file_name() {
        let args = |editor: &str, path: &str| {
            let argv = editor_command(editor, Path::new(path), 12);
            let argv: Vec<_> = argv
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            argv.join("|")
        };
        assert_eq!(args("vim", "/r/a b;$(x).js"), "vim|+12|/r/a b;$(x).js");
        assert_eq!(
            args("code --wait", "/r/-rf.js"),
            "code|--wait|--goto|/r/-rf.js:12"
        );
        assert_eq!(
            args("/usr/bin/other", "/r/-rf.js"),
            "/usr/bin/other|/r/-rf.js"
        );
        assert_eq!(args("  ", "/r/x"), "");
        assert!(run_editor(&["/no/such/editor".into()]).starts_with("Could not start"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_editor_opens_nothing_outside_the_repository() {
        let (dir, store) = demo("editor");
        let repo = dir.join("demo-repo");
        std::fs::write(dir.join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), repo.join("link.js")).unwrap();
        std::fs::write(repo.join("-rf.js"), "x\n").unwrap();
        let mut app = app(&store, 1);
        for outside in ["link.js", "../secret", "/etc/hosts", "routes", "gone.js"] {
            sql(
                &store,
                &format!(
                    "UPDATE evidence_snapshots SET file_path = '{outside}' WHERE kind = 'code_slice'"
                ),
            );
            app.reload();
            let said = app.editor().unwrap_err();
            assert!(said.starts_with("Did not open it"), "{outside}: {said}");
        }
        sql(
            &store,
            "UPDATE evidence_snapshots SET file_path = '-rf.js' WHERE kind = 'code_slice'",
        );
        app.reload();
        // Without an editor set the message says how to set one. Either way the path is allowed.
        match app.editor() {
            Ok(argv) => assert!(
                argv.iter()
                    .skip(1)
                    .any(|a| a.to_string_lossy().contains("/-rf.js"))
            ),
            Err(e) => assert!(e.starts_with("Set $EDITOR first"), "{e}"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn text_fits_by_width_and_paths_lose_their_middle() {
        assert_eq!(fit("検索フォーム", 6), "検索… ");
        assert_eq!(text_width(&fit("ab検", 9)), 9);
        let short = shorten_middle("src/services/invoicing/pdf/render_invoice.js:44", 28);
        assert!(short.starts_with("src/") && short.ends_with("render_invoice.js:44"));
        assert!(text_width(&short) <= 28);
        assert_eq!(base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw==");
        assert_eq!(call_text(r#"{"file_path":"a.js","start":3}"#), "a.js  3");
        assert_eq!(call_text(r#"{"summary":"cut off he"#), "cut off he");
        assert_eq!(call_text("plain"), "plain");
        // The deciding value moves to the next line in one piece.
        let lines = wrap(
            &[span("\"note\":\"", PLAIN), span("7c1e9a40", DECIDING)],
            12,
        );
        assert_eq!(lines[1].to_string(), "7c1e9a40");
    }

    /// The test starts itself again inside a pseudo-terminal, where the child panics.
    #[cfg(unix)]
    #[test]
    fn a_panic_gives_the_terminal_back_before_its_message() {
        const CHILD: &str = "SEKIWAKE_TEST_TUI_PANIC";
        if std::env::var_os(CHILD).is_some() {
            let _guard = TerminalGuard::enter().unwrap();
            panic!("the drawing broke");
        }
        let exe = std::env::current_exe().unwrap();
        let name = "interface::tui::tests::a_panic_gives_the_terminal_back_before_its_message";
        let seen = std::env::temp_dir().join(format!("sekiwake-tui-panic-{}", std::process::id()));
        // `script` makes the pseudo-terminal and writes down what appears on it.
        let inner = "\"$EXE\" --exact \"$NAME\" --nocapture; stty -a";
        let outer = if cfg!(target_os = "linux") {
            format!("exec script -qec '{inner}' \"$SEEN\" </dev/null >/dev/null")
        } else {
            format!("exec script -q \"$SEEN\" sh -c '{inner}' </dev/null >/dev/null")
        };
        let mut argv: Vec<OsString> = vec!["env".into(), format!("{CHILD}=1").into()];
        for (key, value) in [
            ("EXE=", exe.as_os_str()),
            ("NAME=", name.as_ref()),
            ("SEEN=", seen.as_os_str()),
        ] {
            let mut pair = OsString::from(key);
            pair.push(value);
            argv.push(pair);
        }
        argv.extend(["sh".into(), "-c".into(), outer.into()]);
        run_operator_program(&argv).expect("the script tool makes the pseudo-terminal");
        let text = String::from_utf8_lossy(&std::fs::read(&seen).unwrap()).into_owned();
        let _ = std::fs::remove_file(&seen);
        let opened = text.find("\x1b[?1049h").expect("the screen was opened");
        let closed = text.find("\x1b[?1049l").expect("the screen was closed");
        let message = text
            .find("the drawing broke")
            .expect("the message is readable");
        assert!(opened < closed && closed < message, "{text}");
        let modes = &text[message..];
        assert!(
            modes.contains("echo") && !modes.contains("-echo "),
            "{modes}"
        );
        assert!(
            modes.contains("icanon") && !modes.contains("-icanon"),
            "{modes}"
        );
    }
}
