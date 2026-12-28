use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use serde::Serialize;
use strands::hooks::{
    AfterModelCallEvent, BeforeModelCallEvent, BeforeToolCallEvent, HookCallbackOptions, HookOrder,
    ModelStreamUpdateEvent,
};
use strands::models::Model;
use strands::{Agent, Error, ModelStreamEvent, Usage};

use crate::investigation::repo::save_run_spend;
use crate::investigation::{LiveHandle, TokenUsage, update_live};
use crate::platform::Store;
use crate::runtime::{CustomPrice, lookup_failover};

/// Default `--limit`. Before the limit was a real counter, saved benchmark runs at the old
/// default of 60 took 56 to 205 model turns, and up to 261 with live or twin verification.
pub const DEFAULT_LIMIT_TURNS: u64 = 300;

const WRAPUP_RESERVE_PERCENT: f64 = 0.05;
const WRAPUP_RESERVE_MIN_TOKENS: u64 = 20_000;
const WRAPUP_RESERVE_MIN_USD: f64 = 0.05;
const WRAPUP_RESERVE_MIN_TURNS: u64 = 4;

/// Tools that gather more context. Inside the reserve they are refused, so the remaining
/// turns go to saving results. The prefix keeps the fail-loop guard from counting refusals.
const READ_TOOLS: [&str; 9] = [
    "list_files",
    "read_file",
    "search_code",
    "ast_search",
    "find_definition",
    "find_callers",
    "read_spill",
    "load_playbook",
    "list_untested_assets",
];
const LIMIT_WRAPUP_PROMPT: &str = "Read/search budget reached: the run is close to its limit. Do not read or search again. \
Save every confirmed result now with your recording or submit tools, then stop.";

/// Optional caps for a review run (unset = unlimited).
#[derive(Debug, Clone, Copy, Default)]
pub struct RunBudget {
    pub max_turns: Option<u64>,
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
}

impl RunBudget {
    /// Refuses caps that cannot be enforced, before any work starts.
    pub fn validate(&self, models: &[&str]) -> Result<(), String> {
        self.validate_with_prices(models, &BTreeMap::new())
    }

    /// Refuses caps that cannot be enforced, allowing operator-configured custom model prices.
    pub fn validate_with_prices(
        &self,
        models: &[&str],
        custom_prices: &BTreeMap<String, CustomPrice>,
    ) -> Result<(), String> {
        for (flag, cap) in [
            ("--limit", self.max_turns),
            ("--max-tokens", self.max_tokens),
        ] {
            if cap == Some(0) {
                return Err(format!(
                    "{flag} must be above 0: pass a positive number or leave it out"
                ));
            }
        }
        let Some(cap) = self.max_cost_usd else {
            return Ok(());
        };
        if !(cap.is_finite() && cap > 0.0) {
            return Err(
                "--max-cost must be above 0: pass a USD amount such as 1.50 or leave it out"
                    .to_owned(),
            );
        }
        match models
            .iter()
            .find(|m| custom_price_for(custom_prices, m).is_none() && price_for(m).is_none())
        {
            Some(model) => Err(format!(
                "--max-cost cannot be enforced for '{model}' because Sekiwake has no verified price for it: use --max-tokens instead, or pick a priced model such as claude-haiku-5-5"
            )),
            None => Ok(()),
        }
    }
}

/// USD per million tokens as (model, input, output, cache read). A five-minute cache write
/// costs 1.25 times input on Anthropic models; OpenAI reports zero cache write tokens.
/// Anthropic list prices checked 2026-12-21 against
/// https://platform.claude.com/docs/en/about-claude/pricing; OpenAI list prices checked
/// against OpenAI API pricing.
const PRICES: [(&str, f64, f64, f64); 31] = [
    ("claude-fable-5-2", 8.0, 40.0, 0.20),
    ("claude-mythos-5-2", 8.0, 40.0, 0.20),
    ("claude-fable-5-1", 10.0, 50.0, 0.25),
    ("claude-mythos-5-1", 10.0, 50.0, 0.25),
    ("claude-fable-5", 10.0, 50.0, 1.0),
    ("claude-mythos-5", 10.0, 50.0, 1.0),
    ("claude-opus-5-6", 4.0, 20.0, 0.20),
    ("claude-opus-5-5", 4.0, 20.0, 0.20),
    ("claude-opus-5", 5.0, 25.0, 0.50),
    ("claude-opus-4-8", 5.0, 25.0, 0.50),
    ("claude-opus-4-7", 5.0, 25.0, 0.50),
    ("claude-opus-4-6", 5.0, 25.0, 0.50),
    ("claude-opus-4-5", 5.0, 25.0, 0.50),
    ("claude-opus-4-1", 15.0, 75.0, 1.50),
    ("claude-opus-4", 15.0, 75.0, 1.50),
    ("claude-sonnet-5-6", 2.0, 10.0, 0.10),
    ("claude-sonnet-5-5", 2.0, 10.0, 0.10),
    ("claude-sonnet-5", 2.0, 10.0, 0.20),
    ("claude-sonnet-4-6", 3.0, 15.0, 0.30),
    ("claude-sonnet-4-5", 3.0, 15.0, 0.30),
    ("claude-sonnet-4", 3.0, 15.0, 0.30),
    (LONG_PROMPT_MODEL, 0.10, 0.50, 0.01),
    ("claude-haiku-4-5", 1.0, 5.0, 0.10),
    ("gpt-5", 1.25, 10.0, 0.125),
    ("gpt-5-mini", 0.25, 2.0, 0.025),
    ("gpt-5.4", 2.50, 15.0, 0.25),
    ("gpt-5.5", 5.0, 30.0, 0.50),
    ("gpt-4.1", 2.0, 8.0, 0.50),
    ("gpt-4o", 2.50, 10.0, 1.25),
    ("o3", 2.0, 8.0, 0.50),
    ("o4-mini", 1.10, 4.40, 0.275),
];

/// The one model priced by prompt length: every price is five times higher for a request
/// whose prompt, cache reads and writes included, is over 100,000 tokens.
const LONG_PROMPT_MODEL: &str = "claude-haiku-5-5";
const LONG_PROMPT_TOKENS: u64 = 100_000;
const LONG_PROMPT_MULTIPLIER: f64 = 5.0;

fn strip_snapshot_date(id: &str) -> &str {
    if let Some((name, date)) = id.rsplit_once('-')
        && date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
    {
        return name;
    }
    let b = id.as_bytes();
    let dated = b.len() > 11
        && b[b.len() - 11] == b'-'
        && b[b.len() - 6] == b'-'
        && b[b.len() - 3] == b'-'
        && b[b.len() - 10..]
            .iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 4 | 7) || c.is_ascii_digit());
    if dated { &id[..b.len() - 11] } else { id }
}

/// Finds a price by exact model name, allowing a trailing `-YYYYMMDD` or `-YYYY-MM-DD` date.
fn price_for(model: &str) -> Option<&'static (&'static str, f64, f64, f64)> {
    let id = model.trim().to_ascii_lowercase();
    let name = strip_snapshot_date(&id);
    PRICES.iter().find(|price| price.0 == name)
}

fn custom_price_for(
    custom_prices: &BTreeMap<String, CustomPrice>,
    model: &str,
) -> Option<CustomPrice> {
    let id = model.trim().to_ascii_lowercase();
    custom_prices
        .get(&id)
        .copied()
        .or_else(|| custom_prices.get(strip_snapshot_date(&id)).copied())
}

fn compute_cost_usd(input: f64, output: f64, cache_read: f64, usage: TokenUsage) -> f64 {
    (usage.input_tokens as f64 * input
        + usage.output_tokens as f64 * output
        + usage.cache_read_tokens as f64 * cache_read
        + usage.cache_write_tokens as f64 * input * 1.25)
        / 1_000_000.0
}

/// Prices summed usage at list prices, or `None` when the model has no verified price.
/// Totals hide the size of each prompt, so for Haiku 5.5 this is the short-prompt price and
/// can be low. A run's own cost is priced per request instead, see `BudgetTracker`.
pub fn estimate_usage_cost_usd(model: &str, usage: TokenUsage) -> Option<f64> {
    let (_, input, output, cache_read) = price_for(model)?;
    Some(compute_cost_usd(*input, *output, *cache_read, usage))
}

/// Prices one request, applying the long-prompt price where the model has one.
fn request_cost_usd(model: &str, usage: TokenUsage) -> Option<f64> {
    let long = price_for(model)?.0 == LONG_PROMPT_MODEL
        && usage.total() - usage.output_tokens > LONG_PROMPT_TOKENS;
    let multiplier = if long { LONG_PROMPT_MULTIPLIER } else { 1.0 };
    estimate_usage_cost_usd(model, usage).map(|cost| cost * multiplier)
}

/// Splits provider usage into four buckets that do not overlap. OpenAI counts cached tokens
/// inside the prompt (input plus output is the total); Anthropic reports them separately.
pub(crate) fn split_usage(usage: &Usage) -> TokenUsage {
    let cache_read_tokens = usage.cache_read_input_tokens.unwrap_or(0);
    let cache_write_tokens = usage.cache_write_input_tokens.unwrap_or(0);
    let cache_inside_input =
        usage.total_tokens <= usage.input_tokens.saturating_add(usage.output_tokens);
    let inside = if cache_inside_input {
        cache_read_tokens.saturating_add(cache_write_tokens)
    } else {
        0
    };
    TokenUsage {
        input_tokens: usage.input_tokens.saturating_sub(inside),
        output_tokens: usage.output_tokens,
        cache_read_tokens,
        cache_write_tokens,
    }
}

#[derive(Debug, Default)]
struct Ledger {
    usage: TokenUsage,
    cost_usd: f64,
    /// Spent before this command went on with the run. The totals count it, the caps do not.
    before: TokenUsage,
    before_usd: f64,
    turns: u64,
    unpriced_models: BTreeSet<String>,
    unreported_calls: u64,
    stopped: Option<String>,
}

/// What a run has spent, for display.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SpendSummary {
    pub turns: u64,
    pub max_turns: Option<u64>,
    /// Estimate at list prices. `None` when a model used in the run has no verified price.
    pub cost_usd: Option<f64>,
    pub unpriced_models: Vec<String>,
    /// Calls that failed or ended without usage. Above zero, tokens and cost are lower bounds.
    pub unreported_calls: u64,
    /// Why the run stopped early, when a cap stopped it.
    pub stopped: Option<String>,
}

impl fmt::Display for SpendSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "turns: {}", self.turns)?;
        if let Some(cap) = self.max_turns {
            write!(f, "/{cap}")?;
        }
        let bound = if self.unreported_calls > 0 {
            "at least "
        } else {
            ""
        };
        match self.cost_usd {
            Some(cost) => write!(f, " | est. cost: {bound}${cost:.4}")?,
            None => write!(
                f,
                " | est. cost: unpriced (no verified price for {})",
                self.unpriced_models.join(", ")
            )?,
        }
        if self.unreported_calls > 0 {
            write!(f, " ({} calls reported no usage)", self.unreported_calls)?;
        }
        Ok(())
    }
}

/// The one shared counter of turns, tokens, and estimated cost for a run. Clones share it.
/// A 5% reserve is held back so agents near a cap can save results instead of being cut off.
#[derive(Debug, Clone)]
pub struct BudgetTracker {
    model_id: String,
    budget: RunBudget,
    live: Option<LiveHandle>,
    ledger: Arc<Mutex<Ledger>>,
    custom_prices: Arc<Mutex<BTreeMap<String, CustomPrice>>>,
    saved_run: Arc<OnceLock<(Store, i64)>>,
}

impl BudgetTracker {
    pub fn new(model_id: impl Into<String>, budget: RunBudget) -> Self {
        Self {
            model_id: model_id.into(),
            budget,
            live: None,
            ledger: Arc::default(),
            custom_prices: Arc::default(),
            saved_run: Arc::default(),
        }
    }

    /// Registers a custom USD-per-1M-token price override (e.g. `0.0, 0.0, 0.0` for local models).
    pub fn with_custom_price(
        self,
        model_id: impl Into<String>,
        input: f64,
        output: f64,
        cache_read: f64,
    ) -> Self {
        self.register_custom_price(model_id, input, output, cache_read);
        self
    }

    /// Registers a map of custom prices (e.g. from `ResolvedModel::custom_prices`).
    pub fn with_custom_prices(
        self,
        prices: impl IntoIterator<Item = (String, CustomPrice)>,
    ) -> Self {
        for (model_id, p) in prices {
            self.register_custom_price(
                model_id,
                p.input_per_mtok,
                p.output_per_mtok,
                p.cache_read_per_mtok,
            );
        }
        self
    }

    /// Adds or replaces a custom USD-per-1M-token price override shared across clones.
    pub fn register_custom_price(
        &self,
        model_id: impl Into<String>,
        input: f64,
        output: f64,
        cache_read: f64,
    ) {
        if ![input, output, cache_read]
            .iter()
            .all(|v| v.is_finite() && *v >= 0.0)
        {
            return;
        }
        let key = model_id.into().trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.custom_prices
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    key,
                    CustomPrice {
                        input_per_mtok: input,
                        output_per_mtok: output,
                        cache_read_per_mtok: cache_read,
                    },
                );
        }
    }

    /// Validates budget caps against both built-in list prices and registered custom prices.
    pub fn validate(&self, models: &[&str]) -> Result<(), String> {
        let prices = self
            .custom_prices
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.budget.validate_with_prices(models, &prices)
    }

    /// Adds what the run had spent when it stopped to the totals. The caps count from here.
    pub(crate) fn carry_on(&self, usage: TokenUsage, cost_usd: Option<f64>) {
        let mut ledger = self.ledger();
        (ledger.before, ledger.before_usd) = (usage, cost_usd.unwrap_or_default());
        if cost_usd.is_none() && usage.total() > 0 {
            let model = "a model used earlier in this run".to_owned();
            ledger.unpriced_models.insert(model);
        }
        drop(ledger);
        self.show();
    }

    /// Keeps the totals of `run_id` current in the store, so a killed run still shows what it
    /// spent. This is the only writer of a run's usage and cost while the run is going.
    pub(crate) fn save_to(&self, store: &Store, run_id: i64) {
        let _ = self.saved_run.set((store.clone(), run_id));
        self.save();
    }

    fn save(&self) {
        if let Some((store, run_id)) = self.saved_run.get() {
            // The next call retries a failed write, and `finish_run` writes the final usage.
            let _ = save_run_spend(store, *run_id, || (self.usage(), self.spend().cost_usd));
        }
    }

    /// Shows spend in the live view as each model call finishes.
    pub(crate) fn with_live(mut self, live: Option<LiveHandle>) -> Self {
        self.live = live;
        self
    }

    /// A model whose calls are counted here and priced as `model_id`.
    pub(crate) fn meter(&self, model: Arc<dyn Model>, model_id: &str) -> MeteredModel {
        let mut budget = self.clone();
        budget.model_id = model_id.to_owned();
        MeteredModel { model, budget }
    }

    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the usage of one model request for this tracker's model.
    pub fn record(&self, usage: TokenUsage) {
        self.record_for(&self.model_id, usage);
    }

    /// The price of one model request, by the operator's own prices first.
    fn price(&self, model_id: &str, usage: TokenUsage) -> Option<f64> {
        let custom = {
            let prices = self
                .custom_prices
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            custom_price_for(&prices, model_id)
        };
        match custom {
            Some(p) => Some(compute_cost_usd(
                p.input_per_mtok,
                p.output_per_mtok,
                p.cache_read_per_mtok,
                usage,
            )),
            None => request_cost_usd(model_id, usage),
        }
    }

    /// Records the usage of one model request priced for `model_id` (checking custom prices first).
    pub fn record_for(&self, model_id: &str, usage: TokenUsage) {
        let cost = self.price(model_id, usage);
        {
            let mut ledger = self.ledger();
            ledger.usage.add(usage);
            match cost {
                Some(c) => ledger.cost_usd += c,
                None => {
                    ledger.unpriced_models.insert(model_id.to_owned());
                }
            }
        }
        self.save();
        self.show();
    }

    fn show(&self) {
        let (usage, spend) = (self.usage(), self.spend());
        update_live(&self.live, |s| {
            s.usage = usage;
            s.spend = Some(spend);
        });
    }

    pub fn usage(&self) -> TokenUsage {
        let ledger = self.ledger();
        let mut total = ledger.before;
        total.add(ledger.usage);
        total
    }

    pub fn spend(&self) -> SpendSummary {
        let ledger = self.ledger();
        SpendSummary {
            turns: ledger.turns,
            max_turns: self.budget.max_turns,
            cost_usd: (ledger.unpriced_models.is_empty())
                .then_some(ledger.before_usd + ledger.cost_usd),
            unpriced_models: ledger.unpriced_models.iter().cloned().collect(),
            unreported_calls: ledger.unreported_calls,
            stopped: ledger.stopped.clone(),
        }
    }

    pub fn wrapup_reserve_turns(&self) -> u64 {
        self.budget.max_turns.map_or(0, |cap| {
            let pct = ((cap as f64) * WRAPUP_RESERVE_PERCENT).ceil() as u64;
            pct.max(WRAPUP_RESERVE_MIN_TURNS).min(cap / 4)
        })
    }

    pub fn wrapup_reserve_tokens(&self) -> u64 {
        self.budget.max_tokens.map_or(0, |cap| {
            let pct = ((cap as f64) * WRAPUP_RESERVE_PERCENT).ceil() as u64;
            pct.max(WRAPUP_RESERVE_MIN_TOKENS).min(cap / 2)
        })
    }

    pub fn wrapup_reserve_cost_usd(&self) -> f64 {
        self.budget.max_cost_usd.map_or(0.0, |cap| {
            (cap * WRAPUP_RESERVE_PERCENT)
                .max(WRAPUP_RESERVE_MIN_USD)
                .min(cap * 0.5)
        })
    }

    /// The first cap reached when `reserves` times the wrap-up reserve is held back.
    fn reached(&self, ledger: &Ledger, reserves: u64) -> Option<String> {
        if let Some(cap) = self.budget.max_turns
            && ledger.turns + self.wrapup_reserve_turns() * reserves >= cap
        {
            return Some(format!(
                "turn limit reached ({} of {cap} used, {} held to save results)",
                ledger.turns,
                self.wrapup_reserve_turns()
            ));
        }
        if let Some(cap) = self.budget.max_tokens
            && ledger.usage.total() + self.wrapup_reserve_tokens() * reserves >= cap
        {
            return Some(format!(
                "token limit reached ({} of {cap} used, {} held to save results)",
                ledger.usage.total(),
                self.wrapup_reserve_tokens()
            ));
        }
        if let Some(cap) = self.budget.max_cost_usd
            && ledger.cost_usd + self.wrapup_reserve_cost_usd() * reserves as f64 >= cap
        {
            return Some(format!(
                "cost limit reached (${:.3} of ${cap:.2} used, ${:.2} held to save results)",
                ledger.cost_usd,
                self.wrapup_reserve_cost_usd()
            ));
        }
        None
    }

    fn check(&self, ledger: &mut Ledger, reserves: u64) -> Result<(), String> {
        match self.reached(ledger, reserves) {
            Some(reason) => {
                // This also replaces the note that the sweep ended early.
                ledger.stopped = Some(reason.clone());
                Err(reason)
            }
            None => Ok(()),
        }
    }

    /// Returns `Ok(())` while spend is above the wrap-up reserve. Ask before every planner
    /// round, worker, sweep batch, and verifier.
    pub fn can_dispatch_work(&self) -> Result<(), String> {
        self.check(&mut self.ledger(), 1)
    }

    /// How much of what new work may use is used, where 1 means that none is left, and the flag
    /// that sets the cap. The fullest cap counts.
    pub(crate) fn used(&self) -> (f64, &'static str) {
        let ledger = self.ledger();
        let share = |used: f64, cap: Option<f64>, reserve: f64| {
            cap.map_or(0.0, |cap| used / (cap - reserve))
        };
        let caps = &self.budget;
        let (turns, tokens) = (self.wrapup_reserve_turns(), self.wrapup_reserve_tokens());
        let turns = share(
            ledger.turns as f64,
            caps.max_turns.map(|n| n as f64),
            turns as f64,
        );
        let used = ledger.usage.total() as f64;
        let tokens = share(used, caps.max_tokens.map(|n| n as f64), tokens as f64);
        let cost = share(
            ledger.cost_usd,
            caps.max_cost_usd,
            self.wrapup_reserve_cost_usd(),
        );
        let used = [
            (turns, "--limit"),
            (tokens, "--max-tokens"),
            (cost, "--max-cost"),
        ];
        used.into_iter()
            .max_by(|a, b| a.0.total_cmp(&b.0))
            .unwrap_or_default()
    }

    /// Turns until `enough` of the turn limit is used, to plan with. A cost or token limit
    /// can end the work earlier.
    pub(crate) fn turns_until(&self, enough: f64) -> usize {
        let used = self.ledger().turns as f64;
        self.budget.max_turns.map_or(usize::MAX, |cap| {
            let usable = (cap - self.wrapup_reserve_turns()) as f64;
            // Rounding must not add a turn that the share does not hold.
            (usable * enough - used - 1e-9).ceil() as usize
        })
    }

    /// Requests of `tokens` each that fit before `enough` of the token or cost limit is used.
    pub(crate) fn requests_until(&self, enough: f64, tokens: u64) -> usize {
        let usage = TokenUsage {
            input_tokens: tokens,
            ..Default::default()
        };
        let price = self.price(&self.model_id, usage).unwrap_or_default();
        let ledger = self.ledger();
        let left = |cap: Option<f64>, reserve: f64, used: f64, each: f64| {
            cap.map_or(f64::INFINITY, |cap| {
                ((cap - reserve) * enough - used) / each
            })
        };
        let cap = self.budget.max_tokens.map(|n| n as f64);
        let (reserve, used) = (self.wrapup_reserve_tokens(), ledger.usage.total());
        let by_tokens = left(cap, reserve as f64, used as f64, tokens as f64);
        let (cap, reserve) = (self.budget.max_cost_usd, self.wrapup_reserve_cost_usd());
        let by_cost = left(cap, reserve, ledger.cost_usd, price);
        by_tokens.min(by_cost) as usize
    }

    /// Refuses more work of the sweep once `enough` is used, so that the checks get the rest.
    /// The run then ends as incomplete and names the flag that ended it.
    pub(crate) fn can_dispatch_until(&self, enough: f64) -> Result<(), String> {
        let (used, flag) = self.used();
        // Both are rounded fractions, so a share that is just used up can look a hair short.
        if used + 1e-9 >= enough {
            let reason = format!("the sweep ended early to keep part of {flag} for the checks");
            self.ledger().stopped.get_or_insert_with(|| reason.clone());
            return Err(reason);
        }
        self.can_dispatch_work()
    }

    /// Takes one turn for a model call, or refuses it once a cap is used up. Overshoot is
    /// bounded by the calls already in flight, because every call asks first.
    fn start_call(&self) -> Result<(), String> {
        let mut ledger = self.ledger();
        self.check(&mut ledger, 0)?;
        ledger.turns += 1;
        Ok(())
    }

    /// Scales down per-worker turn caps when remaining budget approaches 2x the
    /// wrap-up reserve so active workers settle cleanly instead of overshooting.
    pub fn effective_worker_turns(&self, default_turns: u64) -> u64 {
        if self.reached(&self.ledger(), 2).is_some() {
            default_turns.clamp(4, 6)
        } else {
            default_turns
        }
    }
}

/// A model bound to the run's shared budget. Attach it to every agent built on it.
#[derive(Clone)]
pub(crate) struct MeteredModel {
    model: Arc<dyn Model>,
    budget: BudgetTracker,
}

/// What one agent used, including calls that ended in an error.
#[derive(Clone, Default)]
pub(crate) struct AgentMeter(Arc<Mutex<AgentCalls>>);

#[derive(Default)]
struct AgentCalls {
    usage: TokenUsage,
    /// The call in progress took a turn and has not reported usage yet.
    awaiting_usage: bool,
    cut_off: bool,
}

impl AgentMeter {
    fn calls(&self) -> MutexGuard<'_, AgentCalls> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn usage(&self) -> TokenUsage {
        self.calls().usage
    }

    /// Whether a cap refused one of this agent's model calls.
    pub(crate) fn cut_off(&self) -> bool {
        self.calls().cut_off
    }
}

impl MeteredModel {
    pub(crate) fn model(&self) -> Arc<dyn Model> {
        lookup_failover(&self.model).map_or_else(|| self.model.clone(), |fo| fo.for_agent())
    }

    pub(crate) fn budget(&self) -> &BudgetTracker {
        &self.budget
    }

    /// Counts a call that ran out of time, because the provider can still charge for it.
    pub(crate) fn give_up(&self, meter: &AgentMeter) {
        if std::mem::take(&mut meter.calls().awaiting_usage) {
            self.budget.ledger().unreported_calls += 1;
        }
    }

    /// Checks and records every model call `agent` makes. Usage is read from the response
    /// stream, so a call that fails after reporting usage is still counted.
    pub(crate) fn attach(&self, agent: &mut Agent) -> AgentMeter {
        let meter = AgentMeter::default();
        let failover = lookup_failover(agent.model());
        if let Some(ref fo) = failover {
            fo.attach_to_agent(agent);
        }

        let (budget, calls) = (self.budget.clone(), meter.clone());
        agent.add_hook(move |ev: &mut BeforeModelCallEvent| {
            let started = budget.start_call();
            let mut calls = calls.calls();
            calls.awaiting_usage = started.is_ok();
            if let Err(reason) = started {
                calls.cut_off = true;
                ev.set_cancel(reason);
            }
        });

        let (budget, calls, stream_fo) = (self.budget.clone(), meter.clone(), failover);
        agent.add_hook(move |ev: &mut ModelStreamUpdateEvent| {
            if let ModelStreamEvent::Metadata(metadata) = ev.event()
                && let Some(usage) = &metadata.usage
            {
                let usage = split_usage(usage);
                match &stream_fo {
                    Some(fo) => budget.record_for(fo.stream_model_id(), usage),
                    None => budget.record(usage),
                }
                let mut calls = calls.calls();
                calls.usage.add(usage);
                calls.awaiting_usage = false;
            }
        });

        let (budget, calls) = (self.budget.clone(), meter.clone());
        agent.add_hook_with(
            move |ev: &mut AfterModelCallEvent| {
                let missing = std::mem::take(&mut calls.calls().awaiting_usage);
                // A throttled or failing-over request will be retried, so it has no missed usage.
                if missing && !ev.retry() && !matches!(ev.error(), Some(Error::ModelThrottled(_))) {
                    budget.ledger().unreported_calls += 1;
                }
            },
            HookCallbackOptions {
                order: HookOrder::MODEL_ROUTING + 1,
            },
        );

        let budget = self.budget.clone();
        agent.add_hook(move |ev: &mut BeforeToolCallEvent| {
            if READ_TOOLS.contains(&ev.tool_use().name.as_str())
                && budget.can_dispatch_work().is_err()
            {
                ev.set_cancel(LIMIT_WRAPUP_PROMPT);
            }
        });

        meter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn overlapping_calls_keep_the_rate_of_the_client_that_streamed_each_reply() {
        use crate::runtime::{FailoverModel, fake_model};
        use strands::{error::ModelError, testing::MockTurn};
        use tokio::{
            sync::Notify,
            time::{Duration, timeout},
        };

        let reply = || MockTurn::text("done").with_usage(Usage::new(1_000_000, 0, 1_000_000));
        let primary = fake_model([
            reply(),
            MockTurn::error(|| ModelError::new("HTTP 503").into()),
        ]);
        let backup = fake_model([reply()]);
        let chain = FailoverModel::new(vec![
            ("primary".into(), primary.clone()),
            ("backup".into(), backup.clone()),
        ])
        .unwrap();
        let budget = BudgetTracker::new("primary", RunBudget::default())
            .with_custom_price("primary", 1., 0., 0.)
            .with_custom_price("backup", 7., 0., 0.);
        let model = budget.meter(chain.clone(), "primary");
        let agent = || {
            let mut a = Agent::builder()
                .model(model.model())
                .retry_strategy(Vec::new())
                .printer(false)
                .build()
                .unwrap();
            model.attach(&mut a);
            a
        };
        let (mut a, mut b) = (agent(), agent());
        let (paused, resume) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (started, wait) = (paused.clone(), resume.clone());
        a.add_async_hook::<ModelStreamUpdateEvent<'_>>(move |ev| {
            let (started, wait) = (started.clone(), wait.clone());
            Box::pin(async move {
                if matches!(ev.event(), ModelStreamEvent::MessageStart(_)) {
                    started.notify_one();
                    wait.notified().await;
                }
            })
        });

        // Hold A's usage until B has failed over and finished on the backup.
        timeout(Duration::from_secs(5), async {
            let (first, second) = tokio::join!(a.invoke("a"), async {
                paused.notified().await;
                let result = b.invoke("b").await;
                resume.notify_one();
                result
            });
            first.unwrap();
            second.unwrap();
        })
        .await
        .expect("overlapping requests timed out");
        // Single-turn scripts repeat without advancing the mock's turn counter.
        assert_eq!(primary.requests().len(), 2);
        assert_eq!(backup.requests().len(), 1);
        assert_eq!(chain.active_model_id(), "backup");
        let spend = budget.spend();
        assert_eq!(spend.turns, 3);
        assert_eq!(spend.unreported_calls, 0);
        assert_eq!(spend.cost_usd, Some(8.0));
    }

    #[test]
    fn the_fullest_cap_ends_the_sweep_and_is_named() {
        let caps = [
            (Some(100), None, None, "--limit"),
            (Some(1000), Some(100_000), None, "--max-tokens"),
            (Some(1000), Some(9_000_000), Some(0.1), "--max-cost"),
        ];
        for (max_turns, max_tokens, max_cost_usd, flag) in caps {
            let budget = RunBudget {
                max_turns,
                max_tokens,
                max_cost_usd,
            };
            let tracker = BudgetTracker::new("claude-haiku-5-5", budget);
            tracker.ledger().turns = 80;
            tracker.record(TokenUsage {
                input_tokens: 40_000,
                output_tokens: 10_000,
                ..Default::default()
            });
            let (used, fullest) = tracker.used();
            assert_eq!(fullest, flag);
            assert!((0.1..1.0).contains(&used), "{flag} {used}");
            assert!(tracker.can_dispatch_until(used + 0.01).is_ok());
            let refused = tracker.can_dispatch_until(used).unwrap_err();
            assert!(refused.contains(flag), "{refused}");
        }
    }

    #[test]
    fn planned_requests_fit_the_tighter_of_the_token_and_cost_limits() {
        // 950,000 tokens and $0.03 of $0.06 are usable, and each request costs $0.002.
        for (max_tokens, max_cost_usd, fit) in [
            (Some(1_000_000), None, 23),
            (Some(1_000_000), Some(0.06), 7),
            (Some(1_000_000), Some(1.0), 23),
            (None, None, usize::MAX),
        ] {
            let budget = RunBudget {
                max_tokens,
                max_cost_usd,
                ..RunBudget::default()
            };
            let tracker = BudgetTracker::new("claude-haiku-5-5", budget);
            assert_eq!(tracker.requests_until(0.5, 20_000), fit);
            tracker.record(TokenUsage {
                input_tokens: 1_000_000,
                ..Default::default()
            });
            let none_left = max_tokens.is_some();
            assert_eq!(tracker.requests_until(0.5, 20_000) == 0, none_left);
        }
    }

    #[test]
    fn the_share_of_the_sweep_is_used_up_after_the_planned_turns() {
        for limit in 10..=300 {
            let budget = RunBudget {
                max_turns: Some(limit),
                ..RunBudget::default()
            };
            let tracker = BudgetTracker::new("claude-haiku-5-5", budget);
            for turns in 0..limit - tracker.wrapup_reserve_turns() {
                tracker.ledger().turns = turns;
                let enough = 1.0 - (1.0 - tracker.used().0) / 3.0;
                let planned = tracker.turns_until(enough) as u64;
                assert!(tracker.can_dispatch_until(enough).is_ok());
                tracker.ledger().turns = turns + planned - 1;
                assert!(tracker.can_dispatch_until(enough).is_ok());
                tracker.ledger().turns = turns + planned;
                assert!(
                    tracker.can_dispatch_until(enough).is_err(),
                    "--limit {limit}, {turns} turns used, {planned} planned"
                );
            }
        }
    }
}
