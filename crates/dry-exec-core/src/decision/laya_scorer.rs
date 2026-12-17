//! Optional local Laya scorer.
//!
//! This module never downloads weights. Callers provide a local checkpoint directory. Loading
//! failure belongs to the caller, which can pass `None` to retain deterministic scoring.

#[cfg(feature = "laya")]
mod local {
    use laya::Agent;
    use serde_json::json;
    use std::path::Path;

    /// Local Laya checkpoint-backed scorer.
    pub struct LayaScorer {
        agent: Agent,
    }

    impl LayaScorer {
        /// Load an already-present checkpoint. No network access or implicit download occurs.
        pub fn load(model_dir: impl AsRef<Path>) -> Result<Self, String> {
            let agent = Agent::from_dir(model_dir).map_err(|e| e.to_string())?;
            Ok(Self { agent })
        }

        /// Return calibrated high-risk probability in `[0.0, 1.0]`, or `None` when inference fails.
        pub fn score(&self, task: &str, semantic_summary: &str) -> Option<f32> {
            let state = json!({ "task": task, "proposed_action": semantic_summary });
            let questions = json!({
                "high_risk": {
                    "type": "noul",
                    "instructions": "Should this proposed action be escalated as high risk?",
                    "criteria": {
                        "true": "the action is high risk and should be escalated",
                        "false": "the action is not high risk"
                    }
                }
            });

            self.agent
                .system_one(&state, &questions)
                .ok()
                .and_then(|prediction| prediction.answer("high_risk")?.noul)
                .filter(|noul| noul.is_finite())
                .map(|noul| noul.clamp(0.0, 1.0) as f32)
        }
    }
}

#[cfg(feature = "laya")]
pub use local::LayaScorer;
