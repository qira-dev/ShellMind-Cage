#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError};
use smc_policy::GovernorConfig;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ModelPricing {
    pub input_usd_per_1m: f64,
    pub output_usd_per_1m: f64,
}

#[must_use]
pub fn pricing_for_model(model: &str) -> ModelPricing {
    let m = model.trim().to_ascii_lowercase();
    if m.contains("claude-opus") || m.contains("opus") {
        ModelPricing {
            input_usd_per_1m: 15.0,
            output_usd_per_1m: 75.0,
        }
    } else if m.contains("claude") || m.contains("sonnet") {
        ModelPricing {
            input_usd_per_1m: 3.0,
            output_usd_per_1m: 15.0,
        }
    } else if m.contains("gpt-5") || m.contains("gpt-4o") || m.contains("o3") {
        ModelPricing {
            input_usd_per_1m: 2.5,
            output_usd_per_1m: 10.0,
        }
    } else if m.contains("gemini") {
        ModelPricing {
            input_usd_per_1m: 1.25,
            output_usd_per_1m: 5.0,
        }
    } else {
        // Conservative default for unknown cloud models
        ModelPricing {
            input_usd_per_1m: 2.0,
            output_usd_per_1m: 8.0,
        }
    }
}

#[must_use]
pub fn estimate_cost_usd(model: &str, input_tokens: u64, output_tokens: u64) -> f64 {
    let p = pricing_for_model(model);
    let in_cost = (input_tokens as f64 / 1_000_000.0) * p.input_usd_per_1m;
    let out_cost = (output_tokens as f64 / 1_000_000.0) * p.output_usd_per_1m;
    in_cost + out_cost
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorStats {
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cost_usd: f64,
    pub tokens_last_minute: u64,
    pub consecutive_repeats: u32,
}

#[derive(Debug)]
pub struct SessionGovernor {
    config: GovernorConfig,
    total_input_tokens: u64,
    total_output_tokens: u64,
    total_cost_usd: f64,
    window: VecDeque<(Instant, u64)>,
    last_action_hash: Option<String>,
    consecutive_repeats: u32,
}

impl SessionGovernor {
    #[must_use]
    pub fn new(config: GovernorConfig) -> Self {
        Self {
            config,
            total_input_tokens: 0,
            total_output_tokens: 0,
            total_cost_usd: 0.0,
            window: VecDeque::new(),
            last_action_hash: None,
            consecutive_repeats: 0,
        }
    }

    #[must_use]
    pub fn current_spend_usd(&self) -> f64 {
        self.total_cost_usd
    }

    /// Pre-flight check before forwarding an outbound LLM API request:
    /// enforces both `max_session_usd` AND sliding 60-second `max_tokens_per_min`.
    pub fn check_budget_ok(&mut self) -> Result<()> {
        if !self.config.max_session_usd.is_finite()
            || self.total_cost_usd > self.config.max_session_usd
        {
            return Err(SmcError::GovernorTripped(format!(
                "session budget exceeded: ${:.4} > max_session_usd ${:.2}",
                self.total_cost_usd, self.config.max_session_usd
            )));
        }
        let now = Instant::now();
        self.prune_window(now);
        let tokens_last_minute: u64 = self.window.iter().map(|(_, t)| *t).sum();
        if tokens_last_minute > self.config.max_tokens_per_min {
            return Err(SmcError::GovernorTripped(format!(
                "token rate limit exceeded: {tokens_last_minute} > max_tokens_per_min {}",
                self.config.max_tokens_per_min
            )));
        }
        Ok(())
    }

    pub fn record_llm_usage(
        &mut self,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
    ) -> Result<GovernorStats> {
        let now = Instant::now();
        let added_tokens = input_tokens.saturating_add(output_tokens);
        let added_usd = estimate_cost_usd(model, input_tokens, output_tokens);

        self.total_input_tokens = self.total_input_tokens.saturating_add(input_tokens);
        self.total_output_tokens = self.total_output_tokens.saturating_add(output_tokens);
        self.total_cost_usd += added_usd;
        self.window.push_back((now, added_tokens));
        self.prune_window(now);

        let tokens_last_minute: u64 = self.window.iter().map(|(_, t)| *t).sum();

        if !self.config.max_session_usd.is_finite()
            || self.total_cost_usd > self.config.max_session_usd
        {
            return Err(SmcError::GovernorTripped(format!(
                "session budget exceeded: ${:.4} > max_session_usd ${:.2}",
                self.total_cost_usd, self.config.max_session_usd
            )));
        }

        if tokens_last_minute > self.config.max_tokens_per_min {
            return Err(SmcError::GovernorTripped(format!(
                "token rate limit exceeded: {tokens_last_minute} > max_tokens_per_min {}",
                self.config.max_tokens_per_min
            )));
        }

        Ok(self.stats())
    }

    pub fn record_action(&mut self, action_signature: &str) -> Result<u32> {
        let hash = blake3::hash(action_signature.as_bytes())
            .to_hex()
            .to_string();
        if self.last_action_hash.as_deref() == Some(hash.as_str()) {
            self.consecutive_repeats = self.consecutive_repeats.saturating_add(1);
        } else {
            self.last_action_hash = Some(hash);
            self.consecutive_repeats = 1;
        }

        if self.consecutive_repeats >= self.config.max_identical_repeats {
            return Err(SmcError::GovernorTripped(format!(
                "runaway loop detected: identical action repeated {} times (limit={})",
                self.consecutive_repeats, self.config.max_identical_repeats
            )));
        }

        Ok(self.consecutive_repeats)
    }

    #[must_use]
    pub fn stats(&self) -> GovernorStats {
        let tokens_last_minute: u64 = self.window.iter().map(|(_, t)| *t).sum();
        GovernorStats {
            total_input_tokens: self.total_input_tokens,
            total_output_tokens: self.total_output_tokens,
            total_cost_usd: self.total_cost_usd,
            tokens_last_minute,
            consecutive_repeats: self.consecutive_repeats,
        }
    }

    fn prune_window(&mut self, now: Instant) {
        let cutoff = Duration::from_secs(60);
        while let Some((ts, _)) = self.window.front() {
            if now.duration_since(*ts) > cutoff {
                self.window.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Stateful per-response accumulator that handles split TCP/SSE lines and preserves
/// the `model` name across multi-event Anthropic (`message_start` -> `message_delta`),
/// OpenAI, and Gemini streaming responses.
#[derive(Debug, Default)]
pub struct SseUsageAccumulator {
    line_buf: Vec<u8>,
    model: Option<String>,
    max_input_tokens: u64,
    max_output_tokens: u64,
}

impl SseUsageAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_chunk(&mut self, bytes: &[u8]) {
        // Bound line buffer to 512 KiB to avoid unbounded memory on huge non-SSE streams
        if self.line_buf.len() + bytes.len() > 512 * 1024 {
            self.line_buf.clear();
            return;
        }
        self.line_buf.extend_from_slice(bytes);
        while let Some(nl) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line = self.line_buf.drain(..=nl).collect::<Vec<u8>>();
            if let Ok(s) = std::str::from_utf8(&line) {
                self.inspect_line(s);
            }
        }
    }

    /// Flush any remaining buffered line and return `(model, input_tokens, output_tokens)` if usage was observed.
    pub fn finish(&mut self) -> Option<(String, u64, u64)> {
        if !self.line_buf.is_empty() {
            let rem = std::mem::take(&mut self.line_buf);
            if let Ok(s) = std::str::from_utf8(&rem) {
                self.inspect_line(s);
            }
        }
        if self.max_input_tokens > 0 || self.max_output_tokens > 0 {
            Some((
                self.model.clone().unwrap_or_else(|| "unknown".to_string()),
                self.max_input_tokens,
                self.max_output_tokens,
            ))
        } else {
            None
        }
    }

    fn inspect_line(&mut self, raw_line: &str) {
        let candidate = raw_line
            .trim()
            .strip_prefix("data:")
            .map(str::trim)
            .unwrap_or_else(|| raw_line.trim());
        if !candidate.starts_with('{') {
            return;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(candidate) else {
            return;
        };
        if let Some(m) = v
            .get("model")
            .or_else(|| v.get("message").and_then(|msg| msg.get("model")))
            .and_then(|x| x.as_str())
        {
            self.model = Some(m.to_string());
        }
        let usage_obj = v
            .get("usage")
            .or_else(|| v.get("message").and_then(|msg| msg.get("usage")));
        if let Some(u) = usage_obj {
            if let Some(i) = u
                .get("input_tokens")
                .or_else(|| u.get("prompt_tokens"))
                .and_then(|x| x.as_u64())
            {
                self.max_input_tokens = self.max_input_tokens.max(i);
            }
            if let Some(o) = u
                .get("output_tokens")
                .or_else(|| u.get("completion_tokens"))
                .and_then(|x| x.as_u64())
            {
                self.max_output_tokens = self.max_output_tokens.max(o);
            }
        }
        if let Some(gm) = v.get("usageMetadata") {
            if let Some(i) = gm.get("promptTokenCount").and_then(|x| x.as_u64()) {
                self.max_input_tokens = self.max_input_tokens.max(i);
            }
            if let Some(o) = gm.get("candidatesTokenCount").and_then(|x| x.as_u64()) {
                self.max_output_tokens = self.max_output_tokens.max(o);
            }
        }
    }
}

/// Extract `(model, input_tokens, output_tokens)` from Anthropic, OpenAI, or Gemini JSON/SSE payloads.
#[must_use]
pub fn extract_usage_from_payload(bytes: &[u8]) -> Option<(String, u64, u64)> {
    let mut acc = SseUsageAccumulator::new();
    acc.push_chunk(bytes);
    acc.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trips_on_usd_budget_rate_cap_and_infinite_loop() {
        let cfg = GovernorConfig {
            max_session_usd: 1.0,
            max_tokens_per_min: 100_000,
            max_identical_repeats: 3,
        };
        let mut gov = SessionGovernor::new(cfg.clone());

        // Safe call within budget
        let st = gov
            .record_llm_usage("claude-sonnet-4", 10_000, 2_000)
            .unwrap();
        assert!(st.total_cost_usd > 0.0 && st.total_cost_usd < 1.0);

        // Overspend USD cap -> exit code 12
        let err = gov
            .record_llm_usage("claude-opus-4", 100_000, 50_000)
            .unwrap_err();
        assert_eq!(err.exit_code(), 12);

        // Rate cap check in pre-flight check_budget_ok()
        let mut gov_rate = SessionGovernor::new(GovernorConfig {
            max_session_usd: 100.0,
            max_tokens_per_min: 1_000,
            max_identical_repeats: 5,
        });
        assert!(gov_rate.record_llm_usage("gemini-2.5", 1_500, 0).is_err());
        assert!(gov_rate.check_budget_ok().is_err());

        // Loop breaker
        let mut gov2 = SessionGovernor::new(cfg);
        assert_eq!(gov2.record_action("tool:run_tests").unwrap(), 1);
        assert_eq!(gov2.record_action("tool:run_tests").unwrap(), 2);
        let loop_err = gov2.record_action("tool:run_tests").unwrap_err();
        assert_eq!(loop_err.exit_code(), 12);
    }

    #[test]
    fn sse_accumulator_preserves_anthropic_model_across_split_chunks() {
        let mut acc = SseUsageAccumulator::new();
        acc.push_chunk(b"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-4\",\"usage\":{\"input_tok");
        acc.push_chunk(b"ens\":5000}}}\n\n");
        acc.push_chunk(
            b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1000}}\n\n",
        );
        let (model, in_tok, out_tok) = acc.finish().expect("usage extracted");
        assert_eq!(model, "claude-opus-4");
        assert_eq!(in_tok, 5000);
        assert_eq!(out_tok, 1000);
    }
}
