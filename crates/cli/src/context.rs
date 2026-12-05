use std::{fs, process::ExitCode};

use arma_domain::{
    ContextEstimate, Measurement, PromptBudgetPlan, PromptReserves, Provenance, UtcTimestamp,
};
use serde::Deserialize;

pub const USAGE: &str = "  arma context inspect <report.json>";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextReport {
    schema_version: u32,
    generated_at: UtcTimestamp,
    model: String,
    window_tokens: Measurement<u64>,
    window_provenance: Provenance,
    estimate: ContextEstimate,
    reserves: PromptReserves,
    #[serde(default)]
    current_window_usage: Option<UsageReport>,
    #[serde(default)]
    session_cumulative_usage: Option<UsageReport>,
    #[serde(default)]
    last_report: Option<ContextStatusReport>,
    #[serde(default)]
    fit: Option<ContextStatusReport>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsageReport {
    input_tokens: Measurement<u64>,
    output_tokens: Measurement<u64>,
    occupied_tokens: Measurement<u64>,
    reported_at: UtcTimestamp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextStatusReport {
    signal: String,
    observed_at: UtcTimestamp,
    plan: Option<PromptBudgetPlan>,
}

pub fn run(args: &[std::ffi::OsString]) -> ExitCode {
    let [command, path] = args else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if command != "inspect" {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match fs::read(path)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            serde_json::from_slice::<ContextReport>(&bytes).map_err(|error| error.to_string())
        }) {
        Ok(report) => {
            if let Err(error) = report.validate() {
                eprintln!("context report: {error}");
                return ExitCode::FAILURE;
            }
            print!("{}", render(&report));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("context report: {error}");
            ExitCode::FAILURE
        }
    }
}

impl ContextReport {
    fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != 1 {
            return Err("unsupported schema_version");
        }
        if self.model.trim().is_empty() {
            return Err("model cannot be empty");
        }
        if self.estimate.route.model_id.0 != self.model {
            return Err("model must match estimate.route.model_id");
        }
        if self
            .session_cumulative_usage
            .as_ref()
            .is_some_and(|usage| usage.occupied_tokens != Measurement::Unknown)
        {
            return Err("occupied tokens belong to the current window");
        }
        if let Some(plan) = self.fit.as_ref().and_then(|status| status.plan.as_ref())
            && (plan.route != self.estimate.route
                || plan.occupied != self.estimate.occupied
                || plan.reserves != self.reserves)
        {
            return Err("current fit plan must match the estimate and reserves");
        }
        for report in [&self.last_report, &self.fit].into_iter().flatten() {
            let signal = if let Some(plan) = &report.plan {
                use arma_domain::{PromptBudgetError, PromptFitLevel, authorize_prompt_dispatch};
                match authorize_prompt_dispatch(plan) {
                    Ok(()) | Err(PromptBudgetError::DispatchBlocked { .. }) => {}
                    Err(_) => return Err("budget plan contains inconsistent accounting"),
                }
                match plan.fit {
                    PromptFitLevel::Fits => "fits",
                    PromptFitLevel::Warn => "warn",
                    PromptFitLevel::PrepareRollover => "prepare_rollover",
                    PromptFitLevel::Blocked
                        if plan.projected_tokens - plan.reserved_tokens
                            <= plan.conservative_limit_tokens =>
                    {
                        "rollover"
                    }
                    PromptFitLevel::Blocked => "blocked",
                }
            } else {
                "blocked"
            };
            if report.signal != signal {
                return Err("signal does not match the budget plan");
            }
        }
        Ok(())
    }
}

fn render(report: &ContextReport) -> String {
    let mut output = String::new();
    output.push_str(&format!(
        "Context report at {} ms since Unix epoch\n",
        report.generated_at.unix_millis()
    ));
    output.push_str(&format!("Model: {}\n", report.model));
    output.push_str(&format!(
        "Model window: {}\n",
        measurement(
            &report.window_tokens,
            &format!("{:?}", report.window_provenance.source)
        )
    ));
    output.push_str(&format!(
        "Known payload: {}\n",
        measurement(
            &report.estimate.dimensions.known_exact,
            "tokenizer or unknown"
        )
    ));
    output.push_str(&format!(
        "Estimated overhead: {}\n",
        measurement(
            &report.estimate.dimensions.estimated_overhead,
            "calibrated estimate"
        )
    ));
    output.push_str(&format!(
        "Hidden framing: {}\n",
        measurement(
            &report.estimate.dimensions.hidden_framing,
            "provider state estimate"
        )
    ));
    output.push_str(&format!(
        "Current occupancy: {}\n",
        measurement(
            &report.estimate.occupied,
            &format!("{:?}", report.estimate.provenance.source)
        )
    ));
    output.push_str(&format!(
        "Reserves: reasoning={} tokens, output={} tokens, predicted tool results={} tokens\n",
        report.reserves.reasoning_tokens,
        report.reserves.output_tokens,
        report.reserves.predicted_tool_result_tokens
    ));
    render_usage(
        &mut output,
        "Current window usage",
        report.current_window_usage.as_ref(),
    );
    render_usage(
        &mut output,
        "Session cumulative usage",
        report.session_cumulative_usage.as_ref(),
    );
    render_status(&mut output, "Last report", report.last_report.as_ref());
    render_status(&mut output, "Fit decision", report.fit.as_ref());
    output
}

fn render_usage(output: &mut String, title: &str, usage: Option<&UsageReport>) {
    let Some(usage) = usage else {
        output.push_str(&format!("{title}: unavailable\n"));
        return;
    };
    output.push_str(&format!(
        "{title} at {} ms since Unix epoch: input={}, output={}, occupied={}\n",
        usage.reported_at.unix_millis(),
        measurement(&usage.input_tokens, "provider observation"),
        measurement(&usage.output_tokens, "provider observation"),
        measurement(&usage.occupied_tokens, "provider observation")
    ));
}

fn render_status(output: &mut String, title: &str, status: Option<&ContextStatusReport>) {
    let Some(status) = status else {
        output.push_str(&format!("{title}: unavailable\n"));
        return;
    };
    let plan = status.plan.as_ref().map_or_else(
        || "budget plan unavailable".to_owned(),
        |plan| {
            format!(
                "projected={} tokens, limit={} tokens, fit={:?}",
                plan.projected_tokens, plan.conservative_limit_tokens, plan.fit
            )
        },
    );
    output.push_str(&format!(
        "{title} at {} ms since Unix epoch: signal={}, {plan}\n",
        status.observed_at.unix_millis(),
        status.signal
    ));
}

fn measurement(value: &Measurement<u64>, source: &str) -> String {
    match value {
        Measurement::Unknown => format!("unknown (source: {source})"),
        Measurement::Exact { value } => format!("{value} tokens (exact, source: {source})"),
        Measurement::Estimated { value, confidence } => {
            format!("{value} tokens (estimated, {confidence:?} confidence, source: {source})")
        }
    }
}
