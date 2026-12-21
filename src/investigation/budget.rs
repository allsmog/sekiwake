use crate::investigation::TokenUsage;

const WRAPUP_RESERVE_PERCENT: f64 = 0.05;
const WRAPUP_RESERVE_MIN_TOKENS: u64 = 20_000;
const WRAPUP_RESERVE_MIN_USD: f64 = 0.05;

/// Optional hierarchical budget caps for a review run (unset = unlimited).
#[derive(Debug, Clone, Copy, Default)]
pub struct RunBudget {
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
}

/// Shared single-source pricing estimator (per million tokens) used by both
/// runtime hierarchical budget enforcement and the `--ui` telemetry view.
pub fn estimate_usage_cost_usd(model: &str, usage: TokenUsage) -> f64 {
    estimate_cost_usd_parts(
        model,
        usage.input_tokens as i64,
        usage.output_tokens as i64,
        usage.cache_read_tokens as i64,
        usage.cache_write_tokens as i64,
    )
}

pub fn estimate_cost_usd_parts(
    model: &str,
    in_tok: i64,
    out_tok: i64,
    cr_tok: i64,
    cw_tok: i64,
) -> f64 {
    let m = model.to_ascii_lowercase();
    let (p_in, p_out, p_cr, p_cw) = if m.contains("opus") {
        (15.0, 75.0, 1.5, 18.75)
    } else if m.contains("sonnet") {
        (3.0, 15.0, 0.3, 3.75)
    } else if m.contains("haiku") {
        (1.0, 5.0, 0.1, 1.25)
    } else if m.contains("gpt-5") || m.contains("o3") || m.contains("o4") {
        (2.5, 10.0, 0.25, 2.5)
    } else {
        (1.0, 5.0, 0.1, 1.25)
    };
    (in_tok.max(0) as f64 * p_in
        + out_tok.max(0) as f64 * p_out
        + cr_tok.max(0) as f64 * p_cr
        + cw_tok.max(0) as f64 * p_cw)
        / 1_000_000.0
}

/// Tracks cumulative spend against a `RunBudget` while reserving a 5% wrap-up
/// margin so exhausting budget triggers clean settlement instead of mid-flight abort.
#[derive(Debug, Clone)]
pub struct BudgetTracker {
    model_id: String,
    budget: RunBudget,
    spent: TokenUsage,
}

impl BudgetTracker {
    pub fn new(model_id: impl Into<String>, budget: RunBudget) -> Self {
        Self {
            model_id: model_id.into(),
            budget,
            spent: TokenUsage::default(),
        }
    }

    pub fn record(&mut self, usage: TokenUsage) {
        self.spent.add(usage);
    }

    pub fn total_tokens_spent(&self) -> u64 {
        self.spent
            .input_tokens
            .saturating_add(self.spent.output_tokens)
            .saturating_add(self.spent.cache_read_tokens)
            .saturating_add(self.spent.cache_write_tokens)
    }

    pub fn estimated_cost_usd(&self) -> f64 {
        estimate_usage_cost_usd(&self.model_id, self.spent)
    }

    pub fn wrapup_reserve_tokens(&self) -> u64 {
        match self.budget.max_tokens {
            Some(cap) if cap > 0 => {
                let pct = ((cap as f64) * WRAPUP_RESERVE_PERCENT).ceil() as u64;
                pct.max(WRAPUP_RESERVE_MIN_TOKENS).min(cap / 2)
            }
            _ => 0,
        }
    }

    pub fn wrapup_reserve_cost_usd(&self) -> f64 {
        match self.budget.max_cost_usd {
            Some(cap) if cap > 0.0 => (cap * WRAPUP_RESERVE_PERCENT)
                .max(WRAPUP_RESERVE_MIN_USD)
                .min(cap * 0.5),
            _ => 0.0,
        }
    }

    /// Returns `Ok(())` if the run still has spend above its wrap-up reserve to
    /// dispatch another planner round, worker batch, sweep, or variant pass.
    pub fn can_dispatch_work(&self) -> Result<(), String> {
        if let Some(cap) = self.budget.max_tokens
            && cap > 0
        {
            let spent = self.total_tokens_spent();
            let reserve = self.wrapup_reserve_tokens();
            if spent.saturating_add(reserve) >= cap {
                return Err(format!(
                    "token budget reserve reached ({spent}/{cap} tokens, reserve {reserve})"
                ));
            }
        }
        if let Some(cap) = self.budget.max_cost_usd
            && cap > 0.0
        {
            let spent = self.estimated_cost_usd();
            let reserve = self.wrapup_reserve_cost_usd();
            if spent + reserve >= cap {
                return Err(format!(
                    "cost budget reserve reached (${spent:.3}/${cap:.2}, reserve ${reserve:.2})"
                ));
            }
        }
        Ok(())
    }

    /// Scales down per-worker turn caps when remaining budget approaches 2x the
    /// wrap-up reserve so active workers settle cleanly instead of overshooting.
    pub fn effective_worker_turns(&self, default_turns: u64) -> u64 {
        let mut tight = false;
        if let Some(cap) = self.budget.max_tokens
            && cap > 0
        {
            let rem = cap.saturating_sub(self.total_tokens_spent());
            if rem <= self.wrapup_reserve_tokens().saturating_mul(2) {
                tight = true;
            }
        }
        if let Some(cap) = self.budget.max_cost_usd
            && cap > 0.0
        {
            let rem = (cap - self.estimated_cost_usd()).max(0.0);
            if rem <= self.wrapup_reserve_cost_usd() * 2.0 {
                tight = true;
            }
        }
        if tight {
            default_turns.clamp(4, 6)
        } else {
            default_turns
        }
    }
}
