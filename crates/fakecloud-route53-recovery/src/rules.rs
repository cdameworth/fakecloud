//! Safety-rule evaluation for routing control state changes.
//!
//! Route 53 ARC guards routing control updates with two kinds of safety rule:
//!
//! * **Assertion rules** name a set of asserted controls and a rule config
//!   (`ATLEAST` a threshold / `AND` / `OR`, optionally `Inverted`). A change to
//!   any asserted control is allowed only if the rule still holds over the
//!   asserted controls' states *after* the change.
//! * **Gating rules** name gating controls and target controls. A change to any
//!   target control is allowed only if the rule holds over the gating
//!   controls' states (after any gating changes in the same request). Gating
//!   controls themselves can always be changed.
//!
//! A routing control that is `On` counts as `true`. Rules named in
//! `SafetyRulesToOverride` are skipped, which is how operators break glass.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::state::{rule_body, Route53RecoveryData};

/// Evaluate a rule config over the `On`/`Off` state of its controls.
pub fn evaluate(config: &Value, states: &[bool]) -> bool {
    let on = states.iter().filter(|s| **s).count();
    let threshold = config.get("Threshold").and_then(Value::as_i64).unwrap_or(0);
    let result = match config.get("Type").and_then(Value::as_str).unwrap_or("") {
        "ATLEAST" => on as i64 >= threshold,
        "AND" => on == states.len(),
        "OR" => on >= 1,
        _ => true,
    };
    let inverted = config
        .get("Inverted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    result != inverted
}

fn arns(body: &Value, key: &str) -> Vec<String> {
    body.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Check a batch of proposed routing control state changes against every
/// safety rule. Returns the ARN of the first rule the change would violate.
pub fn check_update(
    data: &Route53RecoveryData,
    changes: &[(String, String)],
    overrides: &[String],
) -> Result<(), String> {
    let mut proposed: BTreeMap<&str, &str> = BTreeMap::new();
    for (arn, state) in changes {
        proposed.insert(arn.as_str(), state.as_str());
    }
    let changed: BTreeSet<&str> = proposed.keys().copied().collect();
    let state_of = |arn: &str| -> bool {
        proposed
            .get(arn)
            .copied()
            .unwrap_or_else(|| data.routing_control_state(arn))
            == "On"
    };
    for (rule_arn, rule) in &data.safety_rules {
        if overrides.iter().any(|o| o == rule_arn) {
            continue;
        }
        let Some((kind, body)) = rule_body(rule) else {
            continue;
        };
        let config = body.get("RuleConfig").cloned().unwrap_or(Value::Null);
        let holds = match kind {
            "ASSERTION" => {
                let asserted = arns(body, "AssertedControls");
                if !asserted.iter().any(|a| changed.contains(a.as_str())) {
                    continue;
                }
                let states: Vec<bool> = asserted.iter().map(|a| state_of(a)).collect();
                evaluate(&config, &states)
            }
            "GATING" => {
                let targets = arns(body, "TargetControls");
                if !targets.iter().any(|t| changed.contains(t.as_str())) {
                    continue;
                }
                let states: Vec<bool> = arns(body, "GatingControls")
                    .iter()
                    .map(|g| state_of(g))
                    .collect();
                evaluate(&config, &states)
            }
            _ => true,
        };
        if !holds {
            return Err(rule_arn.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(kind: &str, threshold: i64, inverted: bool) -> Value {
        json!({ "Type": kind, "Threshold": threshold, "Inverted": inverted })
    }

    #[test]
    fn rule_types_evaluate() {
        assert!(evaluate(&cfg("ATLEAST", 1, false), &[true, false]));
        assert!(!evaluate(&cfg("ATLEAST", 2, false), &[true, false]));
        assert!(evaluate(&cfg("AND", 0, false), &[true, true]));
        assert!(!evaluate(&cfg("AND", 0, false), &[true, false]));
        assert!(evaluate(&cfg("OR", 0, false), &[false, true]));
        assert!(!evaluate(&cfg("OR", 0, false), &[false, false]));
        assert!(evaluate(&cfg("OR", 0, true), &[false, false]));
    }

    fn data_with(rule: Value, on: &[&str]) -> Route53RecoveryData {
        let mut d = Route53RecoveryData::default();
        d.safety_rules.insert("rule".into(), rule);
        for a in on {
            d.routing_control_states.insert((*a).into(), "On".into());
        }
        d
    }

    #[test]
    fn assertion_rule_blocks_turning_off_last_cell() {
        let d = data_with(
            json!({ "ASSERTION": {
                "AssertedControls": ["a", "b"],
                "RuleConfig": cfg("ATLEAST", 1, false)
            }}),
            &["a"],
        );
        let off = vec![("a".to_string(), "Off".to_string())];
        assert_eq!(check_update(&d, &off, &[]), Err("rule".to_string()));
        // Failing over in one batch keeps the rule satisfied.
        let swap = vec![
            ("a".to_string(), "Off".to_string()),
            ("b".to_string(), "On".to_string()),
        ];
        assert!(check_update(&d, &swap, &[]).is_ok());
        // Overriding the rule lets the change through.
        assert!(check_update(&d, &off, &["rule".to_string()]).is_ok());
        // A control the rule does not assert is unaffected.
        let other = vec![("z".to_string(), "Off".to_string())];
        assert!(check_update(&d, &other, &[]).is_ok());
    }

    #[test]
    fn gating_rule_requires_gate_on() {
        let rule = json!({ "GATING": {
            "GatingControls": ["gate"],
            "TargetControls": ["t1"],
            "RuleConfig": cfg("AND", 0, false)
        }});
        let d = data_with(rule.clone(), &[]);
        let flip = vec![("t1".to_string(), "On".to_string())];
        assert_eq!(check_update(&d, &flip, &[]), Err("rule".to_string()));
        let d = data_with(rule, &["gate"]);
        assert!(check_update(&d, &flip, &[]).is_ok());
        // The gate itself can always move.
        let gate_off = vec![("gate".to_string(), "Off".to_string())];
        assert!(check_update(&d, &gate_off, &[]).is_ok());
    }
}
