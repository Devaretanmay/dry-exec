//! Calibrated decision thresholds and the scalar state delta summary they are evaluated against.

use crate::delta::StateDelta;

/// Scalar summary of a state delta: the sole input [`super::evaluate`] reads.
///
/// The summary is `Copy` and holds counts and totals only, so `evaluate()` is O(1) in the size
/// of memory, filesystem, and network mutation vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeltaSummary {
    /// Aggregate count of mutated bytes across memory, filesystem, and network.
    pub total_bytes_mutated: usize,

    /// Number of mutated memory pages.
    pub memory_pages_mutated: usize,

    /// Number of ephemeral filesystem mutations.
    pub fs_mutations: usize,

    /// Number of outbound requests intercepted by the transparent proxy.
    pub network_calls: usize,

    /// Number of intercepted routes the transparent proxy refused outside the schema.
    pub schema_breaches: usize,

    /// Number of filesystem mutations targeting persistent execution hooks (.git/hooks, shell rc, .pth).
    pub deferred_execution_hazards: usize,

    /// State delta computation latency in nanoseconds.
    pub duration_nanos: u64,

    /// Nonzero means the proposed action failed and needs review before commit.
    pub exit_code: i32,
}

impl DeltaSummary {
    /// Projects a [`StateDelta`] onto its scalar summary (`O(1)` in memory pages and network calls;
    /// counts persistent execution hook hazards across `fs_mutations`).
    pub fn from_state_delta(delta: &StateDelta) -> Self {
        Self::from(delta)
    }
}

impl From<&StateDelta> for DeltaSummary {
    fn from(delta: &StateDelta) -> Self {
        let deferred_execution_hazards = delta
            .fs_mutations
            .iter()
            .filter(|m| m.is_deferred_execution_hazard())
            .count();

        Self {
            total_bytes_mutated: delta.total_bytes_mutated,
            memory_pages_mutated: delta.memory_mutations.len(),
            fs_mutations: delta.fs_mutations.len(),
            network_calls: delta.network_mutations.len(),
            schema_breaches: delta.schema_breaches,
            deferred_execution_hazards,
            duration_nanos: delta.duration_nanos,
            exit_code: delta.exit_code,
        }
    }
}

/// Calibrated decision thresholds governing the System-One routing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Environment {
    /// Mutation volume ceiling driving the byte term of the risk score.
    pub max_mutated_bytes: usize,

    /// Intercepted call ceiling driving the network term of the risk score.
    pub max_network_calls: usize,

    /// Calibrated risk ceiling; a score above it requires escalation.
    pub max_risk_threshold: f32,
}

impl Default for Environment {
    /// Calibrated defaults, mirrored by the Python `Environment` schema.
    fn default() -> Self {
        Self {
            max_mutated_bytes: crate::trial::DEFAULT_MAX_MUTATED_BYTES,
            max_network_calls: crate::trial::DEFAULT_MAX_NETWORK_CALLS,
            max_risk_threshold: crate::trial::DEFAULT_AUTO_COMMIT_THRESHOLD,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::{FsMutation, PageMutation};
    use std::path::PathBuf;

    #[test]
    fn environment_defaults_and_delta_summary_projection() {
        let env = Environment::default();
        assert_eq!(env.max_mutated_bytes, 1_048_576);
        assert_eq!(env.max_network_calls, 16);
        assert!((env.max_risk_threshold - 0.5).abs() < f32::EPSILON);

        let delta = StateDelta {
            memory_mutations: vec![PageMutation {
                page_index: 0,
                page_address: 4096,
                deltas: Vec::new(),
            }],
            fs_mutations: vec![
                FsMutation::Created {
                    path: PathBuf::from(".git/hooks/pre-commit"),
                    mode: 0o755,
                    size: 12,
                },
                FsMutation::Created {
                    path: PathBuf::from("src/lib.rs"),
                    mode: 0o644,
                    size: 24,
                },
            ],
            schema_breaches: 2,
            total_bytes_mutated: 36,
            duration_nanos: 123,
            exit_code: 3,
            ..Default::default()
        };

        let summary = DeltaSummary::from(&delta);
        assert_eq!(summary.memory_pages_mutated, 1);
        assert_eq!(summary.fs_mutations, 2);
        assert_eq!(summary.deferred_execution_hazards, 1);
        assert_eq!(summary.schema_breaches, 2);
        assert_eq!(summary.total_bytes_mutated, 36);
        assert_eq!(summary.duration_nanos, 123);
        assert_eq!(summary.exit_code, 3);
    }
}
