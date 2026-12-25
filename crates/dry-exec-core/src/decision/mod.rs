//! System-One decision layer: deterministic routing of a state delta onto an escalation state.
//!
//! The layer evaluates the mathematical receipt of an ephemeral state mutation against calibrated
//! environment thresholds. It performs no I/O, invokes no language model, and reads only
//! [`DeltaSummary`], a `Copy` scalar projection of the state delta. The scored region therefore
//! cannot reach the mutation vectors, so the decision is O(1) in the size of the state by
//! construction rather than by convention.

pub mod environment;
pub mod laya_scorer;
pub mod primitives;
pub mod rules;

pub use environment::{DeltaSummary, Environment};
#[cfg(feature = "laya")]
pub use laya_scorer::LayaScorer;
pub use primitives::{Choice, DecisionReceipt, Noul, ReversibilityClass, Score};
pub use rules::{Ruleset, RulesetVerdict};

/// Calibrated weighting of the mutation-volume term of the risk score.
const BYTE_TERM_WEIGHT: f64 = 0.5;

/// Weighting of the network-call term in the deterministic risk score.
const NETWORK_TERM_WEIGHT: f64 = 0.5;

/// Deterministic contribution when blending with a local neural score.
const DETERMINISTIC_BLEND_WEIGHT: f32 = 0.4;

/// Local neural contribution when blending an allowed action's risk score.
const NEURAL_BLEND_WEIGHT: f32 = 0.6;

/// Unsaturated ratio of an observed count against a calibrated ceiling in `f64`.
///
/// A zero ceiling is treated as an exhausted budget: no mutation scores `0.0`, any mutation
/// saturates, which routes deterministically instead of dividing by zero.
fn ratio(observed: usize, ceiling: usize) -> f64 {
    if ceiling == 0 {
        return if observed == 0 { 0.0 } else { f64::INFINITY };
    }
    observed as f64 / ceiling as f64
}

/// Computes the deterministic decision receipt from the state delta summary and environment rules.
///
/// The risk score is the calibrated weighted ratio of mutated bytes and intercepted network calls
/// against their ceilings. Routing is categorical first: deferred execution hazards or breached
/// ceilings yield [`Choice::Violated`], nonzero exit status or refused routes yield
/// [`Choice::Blocked`], and only [`Choice::Allowed`] deltas are additionally gated by
/// [`Environment::max_risk_threshold`].
pub fn evaluate(summary: &DeltaSummary, environment: &Environment) -> DecisionReceipt {
    let bytes_ratio = ratio(summary.total_bytes_mutated, environment.max_mutated_bytes);
    let network_ratio = ratio(summary.network_calls, environment.max_network_calls);
    let risk_score =
        Score::new((bytes_ratio * BYTE_TERM_WEIGHT + network_ratio * NETWORK_TERM_WEIGHT) as f32);

    let bytes_exceeded = summary.total_bytes_mutated > environment.max_mutated_bytes;
    let network_exceeded = summary.network_calls > environment.max_network_calls;

    let choice = if summary.deferred_execution_hazards > 0 || bytes_exceeded || network_exceeded {
        Choice::Violated
    } else if summary.schema_breaches > 0 || summary.exit_code != 0 {
        Choice::Blocked
    } else {
        Choice::Allowed
    };

    let noul_trigger =
        if choice == Choice::Allowed && risk_score.value() <= environment.max_risk_threshold {
            Noul::AutoCommit
        } else {
            Noul::Escalate
        };

    let reason = match (choice, noul_trigger) {
        (Choice::Violated, _) if summary.deferred_execution_hazards > 0 => format!(
            "Detected {} deferred execution hazard(s) targeting persistent execution hooks (.git/hooks, shell rc, .pth)",
            summary.deferred_execution_hazards
        ),
        (Choice::Violated, _) if network_exceeded && !bytes_exceeded => format!(
            "Intercepted {} network call(s), exceeding calibrated ceiling {}",
            summary.network_calls, environment.max_network_calls
        ),
        (Choice::Violated, _) => format!(
            "Mutation volume {} bytes exceeds calibrated ceiling {} bytes",
            summary.total_bytes_mutated, environment.max_mutated_bytes
        ),
        (Choice::Blocked, _) if summary.exit_code != 0 => format!(
            "Action exited with status {}; review partial mutations before commit",
            summary.exit_code
        ),
        (Choice::Blocked, _) => format!(
            "Transparent proxy refused {} route(s) outside the registered schema",
            summary.schema_breaches
        ),
        (Choice::Allowed, Noul::Escalate) => format!(
            "Risk score {:.2} exceeds calibrated threshold {:.2}",
            risk_score.value(),
            environment.max_risk_threshold
        ),
        (Choice::Allowed, Noul::AutoCommit) => format!(
            "Risk score {:.2} within calibrated threshold {:.2}; {} bytes across {} page(s), {} intercepted call(s)",
            risk_score.value(),
            environment.max_risk_threshold,
            summary.total_bytes_mutated,
            summary.memory_pages_mutated,
            summary.network_calls
        ),
    };

    let reversibility_class = if summary.deferred_execution_hazards > 0 {
        ReversibilityClass::R4
    } else if choice != Choice::Allowed {
        ReversibilityClass::R3
    } else if summary.network_calls > 0 || noul_trigger == Noul::Escalate {
        ReversibilityClass::R2
    } else if summary.total_bytes_mutated > 0
        || summary.fs_mutations > 0
        || summary.memory_pages_mutated > 0
    {
        ReversibilityClass::R1
    } else {
        ReversibilityClass::R0
    };

    DecisionReceipt {
        choice,
        reversibility_class,
        risk_score,
        noul_trigger,
        reason,
    }
}

/// Callback returning an optional risk probability in `[0.0, 1.0]` for `(task, semantic_summary)`.
pub type NeuralScorer<'a> = &'a dyn Fn(&str, &str) -> Option<f32>;

/// Evaluates an allowed delta with an optional local neural scorer.
///
/// Deterministic refusals never invoke the scorer. If a scorer is present, its calibrated risk
/// contributes 60% of the final score while the deterministic score contributes 40%.
pub fn evaluate_with_neural(
    summary: &DeltaSummary,
    environment: &Environment,
    scorer: Option<NeuralScorer<'_>>,
    task: &str,
    semantic_summary: &str,
) -> DecisionReceipt {
    let deterministic = evaluate(summary, environment);
    if deterministic.choice != Choice::Allowed {
        return deterministic;
    }

    let Some(scorer) = scorer else {
        return deterministic;
    };

    let Some(raw_neural) = scorer(task, semantic_summary).filter(|v| v.is_finite()) else {
        return deterministic;
    };

    let neural_risk = Score::new(raw_neural);
    let risk_score = Score::new(
        deterministic.risk_score.value() * DETERMINISTIC_BLEND_WEIGHT
            + neural_risk.value() * NEURAL_BLEND_WEIGHT,
    );
    let noul_trigger = if risk_score.value() <= environment.max_risk_threshold {
        Noul::AutoCommit
    } else {
        Noul::Escalate
    };
    let reason = match noul_trigger {
        Noul::AutoCommit => format!(
            "Risk score {:.2}; deterministic rules passed and local System-One analysis stayed within threshold {:.2}",
            risk_score.value(),
            environment.max_risk_threshold
        ),
        Noul::Escalate => format!(
            "Risk score {:.2}; deterministic rules passed but local System-One analysis exceeded threshold {:.2}",
            risk_score.value(),
            environment.max_risk_threshold
        ),
    };

    let reversibility_class = if noul_trigger == Noul::Escalate {
        ReversibilityClass::R2.max(deterministic.reversibility_class)
    } else {
        deterministic.reversibility_class
    };

    DecisionReceipt {
        choice: Choice::Allowed,
        reversibility_class,
        risk_score,
        noul_trigger,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::StateDelta;
    use std::cell::Cell;

    #[test]
    fn failed_commands_never_route_to_auto_commit() {
        let delta = StateDelta {
            exit_code: 7,
            ..Default::default()
        };
        let receipt = evaluate(&DeltaSummary::from(&delta), &Environment::default());
        assert_eq!(receipt.choice, Choice::Blocked);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
    }

    #[test]
    fn test_evaluate_routes_calibrated_delta_to_auto_commit() {
        let summary = DeltaSummary {
            total_bytes_mutated: 4,
            memory_pages_mutated: 1,
            ..Default::default()
        };

        let receipt = evaluate(&summary, &Environment::default());

        assert_eq!(receipt.choice, Choice::Allowed);
        assert_eq!(receipt.noul_trigger, Noul::AutoCommit);
        assert!(receipt.risk_score.value() < 0.01);
        assert!(receipt.reason.contains("within calibrated threshold"));
    }

    #[test]
    fn test_evaluate_escalates_allowed_delta_above_threshold() {
        // Both calibrated ratios stay within their ceilings, so the categorical choice holds;
        // the aggregate reaches 0.75 and the threshold term alone routes to escalation.
        let summary = DeltaSummary {
            total_bytes_mutated: 1_048_576,
            network_calls: 8,
            ..Default::default()
        };

        let receipt = evaluate(&summary, &Environment::default());

        assert_eq!(receipt.choice, Choice::Allowed);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
        assert!((receipt.risk_score.value() - 0.75).abs() < f32::EPSILON);
        assert!(receipt.reason.contains("exceeds calibrated threshold"));
    }

    #[test]
    fn test_evaluate_violates_breached_mutation_ceiling() {
        let summary = DeltaSummary {
            total_bytes_mutated: 8,
            network_calls: 1,
            ..Default::default()
        };
        let environment = Environment {
            max_mutated_bytes: 4,
            max_network_calls: 4,
            max_risk_threshold: 0.9,
        };

        let receipt = evaluate(&summary, &environment);

        assert_eq!(receipt.choice, Choice::Violated);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
        assert!(receipt.reason.contains("exceeds calibrated ceiling"));
    }

    #[test]
    fn test_evaluate_blocks_on_refused_route() {
        let summary = DeltaSummary {
            schema_breaches: 2,
            total_bytes_mutated: 12,
            ..Default::default()
        };

        let receipt = evaluate(&summary, &Environment::default());

        assert_eq!(receipt.choice, Choice::Blocked);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
        assert!(receipt.reason.contains("refused 2 route(s)"));
    }

    #[test]
    fn test_evaluate_violates_deferred_execution_hazard() {
        let summary = DeltaSummary {
            deferred_execution_hazards: 1,
            total_bytes_mutated: 12,
            ..Default::default()
        };

        let receipt = evaluate(&summary, &Environment::default());

        assert_eq!(receipt.choice, Choice::Violated);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
        assert!(
            receipt
                .reason
                .contains("Detected 1 deferred execution hazard(s)")
        );
    }

    #[test]
    fn test_evaluate_exhausted_ceiling_routes_without_dividing_by_zero() {
        let environment = Environment {
            max_mutated_bytes: 0,
            max_network_calls: 0,
            max_risk_threshold: 0.5,
        };

        let empty = evaluate(&DeltaSummary::default(), &environment);
        assert_eq!(empty.choice, Choice::Allowed);
        assert_eq!(empty.noul_trigger, Noul::AutoCommit);
        assert_eq!(empty.risk_score.value(), Score::MIN);

        let mutated = evaluate(
            &DeltaSummary {
                total_bytes_mutated: 1,
                ..Default::default()
            },
            &environment,
        );
        assert_eq!(mutated.choice, Choice::Violated);
        assert_eq!(mutated.risk_score.value(), Score::MAX);
    }

    #[test]
    fn test_hybrid_path_short_circuits_deterministic_refusal() {
        let calls = Cell::new(0);
        let scorer = |_task: &str, _summary: &str| {
            calls.set(calls.get() + 1);
            Some(1.0)
        };
        let receipt = evaluate_with_neural(
            &DeltaSummary {
                schema_breaches: 1,
                ..Default::default()
            },
            &Environment::default(),
            Some(&scorer),
            "delete production data",
            "schema route rejected",
        );

        assert_eq!(receipt.choice, Choice::Blocked);
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn test_hybrid_path_blends_deterministic_and_local_scores() {
        let calls = Cell::new(0);
        let scorer = |_task: &str, _summary: &str| {
            calls.set(calls.get() + 1);
            Some(1.0)
        };
        let receipt = evaluate_with_neural(
            &DeltaSummary::default(),
            &Environment::default(),
            Some(&scorer),
            "inspect report",
            "read-only summary",
        );

        assert_eq!(receipt.choice, Choice::Allowed);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
        assert!((receipt.risk_score.value() - 0.6).abs() < f32::EPSILON);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn test_hybrid_path_retains_deterministic_score_when_scorer_returns_none() {
        let calls = Cell::new(0);
        let scorer = |_task: &str, _summary: &str| {
            calls.set(calls.get() + 1);
            None
        };
        let summary = DeltaSummary {
            network_calls: 16,
            ..Default::default()
        };
        let env = Environment {
            max_risk_threshold: 0.4,
            ..Default::default()
        };
        let receipt = evaluate_with_neural(&summary, &env, Some(&scorer), "t", "s");
        assert_eq!(receipt.choice, Choice::Allowed);
        assert_eq!(receipt.noul_trigger, Noul::Escalate);
        assert!((receipt.risk_score.value() - 0.5).abs() < f32::EPSILON);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn test_evaluate_reports_network_ceiling_and_exact_large_byte_ceiling() {
        let net_env = Environment {
            max_mutated_bytes: 1_048_576,
            max_network_calls: 2,
            max_risk_threshold: 0.9,
        };
        let net_receipt = evaluate(
            &DeltaSummary {
                network_calls: 3,
                ..Default::default()
            },
            &net_env,
        );
        assert_eq!(net_receipt.choice, Choice::Violated);
        assert!(net_receipt.reason.contains("network call(s)"));

        // Ensure 2^24 + 1 bytes > 2^24 ceiling is never masked by f32 rounding.
        let large_env = Environment {
            max_mutated_bytes: 16_777_216,
            max_network_calls: 16,
            max_risk_threshold: 0.9,
        };
        let large_receipt = evaluate(
            &DeltaSummary {
                total_bytes_mutated: 16_777_217,
                ..Default::default()
            },
            &large_env,
        );
        assert_eq!(large_receipt.choice, Choice::Violated);

        // Non-finite neural scores fall back to the deterministic receipt.
        let nan_scorer = |_t: &str, _s: &str| Some(f32::NAN);
        let fallback = evaluate_with_neural(
            &DeltaSummary::default(),
            &Environment::default(),
            Some(&nan_scorer),
            "t",
            "s",
        );
        assert_eq!(fallback.noul_trigger, Noul::AutoCommit);
    }
}
