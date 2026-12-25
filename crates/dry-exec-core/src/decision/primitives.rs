//! System-One decision primitives: categorical choice, calibrated score, and escalation state.

/// Categorical validation of a state delta against environment rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// No categorical refusal and no calibrated mutation ceiling breached.
    Allowed,

    /// A schema route was refused by the transparent proxy or the command exited nonzero.
    Blocked,

    /// A calibrated mutation ceiling was breached or a persistent hook path was modified.
    Violated,
}

impl Choice {
    /// Stable wire representation shared with the Python SDK.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::Violated => "violated",
        }
    }
}

/// Calibrated risk metric, clamped strictly into `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Score(f32);

impl Score {
    /// Lower bound of the calibrated range.
    pub const MIN: f32 = 0.0;

    /// Upper bound of the calibrated range.
    pub const MAX: f32 = 1.0;

    /// Clamps a raw ratio sum into the calibrated range.
    ///
    /// Non-finite input saturates to [`Score::MAX`]: an unevaluable ratio is routed as
    /// maximum risk rather than as an unconstrained value.
    pub fn new(raw: f32) -> Self {
        if !raw.is_finite() {
            return Self(Self::MAX);
        }
        Self(raw.clamp(Self::MIN, Self::MAX))
    }

    /// Scalar value of the calibrated metric.
    pub fn value(self) -> f32 {
        self.0
    }
}

impl Default for Score {
    fn default() -> Self {
        Self(Self::MIN)
    }
}

/// Escalation state routed from the System-One decision layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Noul {
    /// Within calibrated limits; the autonomous execution loop may proceed.
    AutoCommit,

    /// Escalation required: the mutation needs explicit approval before it is applied.
    Escalate,
}

impl Noul {
    /// Stable wire representation shared with the Python SDK.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoCommit => "auto_commit",
            Self::Escalate => "escalate",
        }
    }
}

/// Reversibility tier assigned to a state delta (R0 read-only .. R4 trust-handoff/irreversible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ReversibilityClass {
    /// Read-only; no filesystem, memory, or outbound mutations.
    #[default]
    R0,
    /// Ephemeral local mutations within scratch space.
    R1,
    /// Outbound network activity or large/elevated mutations within ceilings.
    R2,
    /// Failed execution, refused route, or ceiling violation.
    R3,
    /// Post-turn trust-handoff hazard (git hooks, shell rc, CI, build scripts, cron).
    R4,
}

impl ReversibilityClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::R0 => "R0",
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R3 => "R3",
            Self::R4 => "R4",
        }
    }
}

/// Deterministic System-One decision receipt for a single state delta.
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionReceipt {
    /// Categorical validation outcome.
    pub choice: Choice,

    /// Reversibility tier (R0-R4).
    pub reversibility_class: ReversibilityClass,

    /// Calibrated risk metric in `[0.0, 1.0]`.
    pub risk_score: Score,

    /// Escalation routing derived from the choice and the calibrated risk threshold.
    pub noul_trigger: Noul,

    /// Interpolated system reason; never generated text.
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn score_clamps_finite_and_handles_non_finite() {
        assert_eq!(Score::new(-0.5).value(), 0.0);
        assert_eq!(Score::new(1.5).value(), 1.0);
        assert_eq!(Score::new(f32::NAN).value(), 1.0);
        assert_eq!(Score::new(f32::INFINITY).value(), 1.0);
        assert_eq!(Score::new(f32::NEG_INFINITY).value(), 1.0);
        assert_eq!(Choice::Allowed.as_str(), "allowed");
        assert_eq!(Choice::Blocked.as_str(), "blocked");
        assert_eq!(Choice::Violated.as_str(), "violated");
        assert_eq!(Noul::AutoCommit.as_str(), "auto_commit");
        assert_eq!(Noul::Escalate.as_str(), "escalate");
    }

    proptest! {
        #[test]
        fn score_is_always_finite_unit_interval(raw in prop::num::f32::ANY) {
            let s = Score::new(raw).value();
            prop_assert!(s.is_finite());
            prop_assert!((0.0..=1.0).contains(&s));
        }
    }
}
