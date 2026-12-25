//! Minimal declarative ruleset parser and forbid-overrides-permit evaluator.
//!
//! Line format (full-line comments start with `#`):
//!   max_bytes = 1048576
//!   max_network_calls = 16
//!   max_risk_threshold = 0.5
//!   max_reversibility = R2
//!   deny_path = .env
//!   deny_cmd = rm -rf
//!   allow_host = api.stripe.com

use crate::decision::{Environment, ReversibilityClass};
use crate::delta::StateDelta;
use crate::delta::network::{absolute_url_host, normalize_host};

/// Parsed declarative ruleset governing admission and post-execution commit.
#[derive(Debug, Clone, PartialEq)]
pub struct Ruleset {
    pub environment: Environment,
    pub max_reversibility: ReversibilityClass,
    pub deny_paths: Vec<String>,
    pub deny_cmds: Vec<String>,
    pub allow_hosts: Vec<String>,
}

impl Default for Ruleset {
    fn default() -> Self {
        Self {
            environment: Environment::default(),
            max_reversibility: ReversibilityClass::R2,
            deny_paths: Vec::new(),
            deny_cmds: Vec::new(),
            allow_hosts: Vec::new(),
        }
    }
}

/// Deterministic outcome of checking a command or delta against a [`Ruleset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesetVerdict {
    Allow,
    Deny { rule: String, reason: String },
}

fn path_matches_rule(path_lower: &str, rule_lower: &str) -> bool {
    let rule = rule_lower.trim_matches('/');
    if rule.is_empty() {
        return false;
    }
    let path = path_lower.trim_start_matches("./");
    if path == rule || path.starts_with(&format!("{rule}/")) || path.ends_with(&format!("/{rule}"))
    {
        return true;
    }
    path.contains(&format!("/{rule}/"))
}

impl Ruleset {
    /// Parse ruleset text into a [`Ruleset`], failing closed on unknown keys or bad values.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut rules = Self::default();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, val) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: expected key = value", idx + 1))?;
            let key = key.trim();
            let val = val.trim();
            if val.is_empty() {
                return Err(format!("line {}: empty value for '{key}'", idx + 1));
            }
            match key {
                "max_bytes" => {
                    rules.environment.max_mutated_bytes = val
                        .parse()
                        .map_err(|_| format!("line {}: invalid max_bytes '{val}'", idx + 1))?;
                }
                "max_network_calls" => {
                    rules.environment.max_network_calls = val.parse().map_err(|_| {
                        format!("line {}: invalid max_network_calls '{val}'", idx + 1)
                    })?;
                }
                "max_risk_threshold" => {
                    let t: f32 = val.parse().map_err(|_| {
                        format!("line {}: invalid max_risk_threshold '{val}'", idx + 1)
                    })?;
                    if !(0.0..=1.0).contains(&t) {
                        return Err(format!(
                            "line {}: max_risk_threshold must be in [0.0, 1.0]",
                            idx + 1
                        ));
                    }
                    rules.environment.max_risk_threshold = t;
                }
                "max_reversibility" => {
                    rules.max_reversibility = match val.to_ascii_uppercase().as_str() {
                        "R0" => ReversibilityClass::R0,
                        "R1" => ReversibilityClass::R1,
                        "R2" => ReversibilityClass::R2,
                        "R3" => ReversibilityClass::R3,
                        "R4" => ReversibilityClass::R4,
                        _ => {
                            return Err(format!(
                                "line {}: invalid max_reversibility '{val}' (expected R0..R4)",
                                idx + 1
                            ));
                        }
                    };
                }
                "deny_path" => rules.deny_paths.push(val.to_ascii_lowercase()),
                "deny_cmd" => rules.deny_cmds.push(val.to_string()),
                "allow_host" => rules.allow_hosts.push(normalize_host(val)),
                _ => return Err(format!("line {}: unknown rule key '{key}'", idx + 1)),
            }
        }
        Ok(rules)
    }

    /// Pre-execution admission check against denied command substrings.
    pub fn check_command(&self, command_line: &str) -> RulesetVerdict {
        for pattern in &self.deny_cmds {
            if command_line.contains(pattern) {
                return RulesetVerdict::Deny {
                    rule: format!("deny_cmd = {pattern}"),
                    reason: format!("command matched denied pattern '{pattern}'"),
                };
            }
        }
        RulesetVerdict::Allow
    }

    /// Post-execution verdict enforcing forbid-overrides-permit across paths, hosts, and R0-R4.
    pub fn check_delta(
        &self,
        delta: &StateDelta,
        reversibility: ReversibilityClass,
    ) -> RulesetVerdict {
        for mutation in &delta.fs_mutations {
            let path_lower = mutation.path().to_string_lossy().to_ascii_lowercase();
            for denied in &self.deny_paths {
                if path_matches_rule(&path_lower, denied) {
                    return RulesetVerdict::Deny {
                        rule: format!("deny_path = {denied}"),
                        reason: format!(
                            "mutation '{}' matched denied path '{denied}'",
                            mutation.path().display()
                        ),
                    };
                }
            }
        }
        if !self.allow_hosts.is_empty() {
            for req in &delta.network_mutations {
                let host = absolute_url_host(&req.url).or_else(|| {
                    req.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| normalize_host(v))
                });
                let allowed = host
                    .as_deref()
                    .is_some_and(|h| self.allow_hosts.iter().any(|a| a == h));
                if !allowed {
                    return RulesetVerdict::Deny {
                        rule: format!("allow_host ({})", self.allow_hosts.join(", ")),
                        reason: format!("network request '{}' not in allow_host list", req.url),
                    };
                }
            }
        }
        if reversibility > self.max_reversibility {
            return RulesetVerdict::Deny {
                rule: format!("max_reversibility = {}", self.max_reversibility.as_str()),
                reason: format!(
                    "reversibility {} exceeds ruleset ceiling {}",
                    reversibility.as_str(),
                    self.max_reversibility.as_str()
                ),
            };
        }
        RulesetVerdict::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::{FsMutation, InterceptedRequest};
    use std::collections::HashMap;
    use std::path::PathBuf;

    #[test]
    fn parse_and_enforce_forbid_rules() {
        let rules = Ruleset::parse(
            r#"
            # Comment line
            max_bytes = 1024
            max_reversibility = R1
            deny_path = .env
            deny_cmd = rm -rf /
            allow_host = api.stripe.com
            "#,
        )
        .unwrap();

        assert!(matches!(
            rules.check_command("rm -rf /tmp/foo"),
            RulesetVerdict::Deny { .. }
        ));
        assert_eq!(rules.check_command("echo ok"), RulesetVerdict::Allow);

        for (path, blocked) in [
            (".env", true),
            ("app/.env", true),
            ("app/.env.example", false),
            (".envrc", false),
        ] {
            let d = StateDelta {
                fs_mutations: vec![FsMutation::Created {
                    path: PathBuf::from(path),
                    mode: 0o600,
                    size: 10,
                }],
                ..Default::default()
            };
            let is_denied = matches!(
                rules.check_delta(&d, ReversibilityClass::R1),
                RulesetVerdict::Deny { .. }
            );
            assert_eq!(is_denied, blocked, "unexpected verdict for {path}");
        }

        for (url, blocked) in [
            ("https://api.stripe.com/v1/charges", false),
            ("https://api.stripe.com.evil.example/v1", true),
            ("https://evil.example/?next=api.stripe.com", true),
            ("https://api.stripe.com@evil.example/x", true),
        ] {
            let d = StateDelta {
                network_mutations: vec![InterceptedRequest {
                    method: "POST".into(),
                    url: url.into(),
                    headers: HashMap::new(),
                    request_body: Vec::new(),
                    response_status: 200,
                    response_body: Vec::new(),
                }],
                ..Default::default()
            };
            let is_denied = matches!(
                rules.check_delta(&d, ReversibilityClass::R1),
                RulesetVerdict::Deny { .. }
            );
            assert_eq!(is_denied, blocked, "unexpected host verdict for {url}");
        }

        assert_eq!(
            rules.check_delta(&StateDelta::default(), ReversibilityClass::R1),
            RulesetVerdict::Allow
        );
        assert!(matches!(
            rules.check_delta(&StateDelta::default(), ReversibilityClass::R2),
            RulesetVerdict::Deny { .. }
        ));
    }

    #[test]
    fn parse_rejects_unknown_keys_and_preserves_hash_in_values() {
        assert!(Ruleset::parse("bogus_key = 123").is_err());
        assert!(Ruleset::parse("max_reversibility = R9").is_err());
        let r = Ruleset::parse("deny_cmd = echo #tag").unwrap();
        assert_eq!(r.deny_cmds, vec!["echo #tag"]);
    }
}
