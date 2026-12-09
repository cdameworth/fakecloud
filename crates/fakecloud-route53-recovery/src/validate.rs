//! Model-driven input validation for the Route 53 ARC services.
//!
//! AWS validates request members against the Smithy model's `required`,
//! `length`, `range`, `pattern` and `enum` constraints and returns a
//! `ValidationException` before any business logic runs. This module reproduces
//! that: each service's Smithy model is embedded and parsed once, and
//! [`Model::validate`] walks a request body against the operation's input
//! shape, recursing into nested structures, lists and maps, and returns the
//! message for the first violation. Members bound to the URI (`@httpLabel`,
//! `@httpQuery`, `@httpHeader`) are not in the body and are checked by the
//! handlers themselves.

use std::collections::HashMap;
use std::sync::OnceLock;

use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value};

/// A parsed, embedded Smithy model.
pub struct Model {
    shapes: Map<String, Value>,
    /// Operation short name -> input shape id.
    inputs: HashMap<String, String>,
    patterns: Mutex<HashMap<String, Option<Regex>>>,
}

const CONTROL_CONFIG_MODEL: &str = include_str!("../control-config-model.json");
const CLUSTER_MODEL: &str = include_str!("../cluster-model.json");

/// The `route53-recovery-control-config` model.
pub fn control_config_model() -> &'static Model {
    static CELL: OnceLock<Model> = OnceLock::new();
    CELL.get_or_init(|| Model::parse(CONTROL_CONFIG_MODEL))
}

/// The `route53-recovery-cluster` model.
pub fn cluster_model() -> &'static Model {
    static CELL: OnceLock<Model> = OnceLock::new();
    CELL.get_or_init(|| Model::parse(CLUSTER_MODEL))
}

fn short(id: &str) -> &str {
    id.rsplit('#').next().unwrap_or(id)
}

const URI_BINDINGS: &[&str] = &[
    "smithy.api#httpLabel",
    "smithy.api#httpQuery",
    "smithy.api#httpHeader",
    "smithy.api#httpQueryParams",
];

impl Model {
    fn parse(json: &str) -> Self {
        let model: Value = serde_json::from_str(json).expect("embedded Smithy model parses");
        let shapes = model
            .get("shapes")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let inputs = shapes
            .iter()
            .filter(|(_, s)| s.get("type").and_then(Value::as_str) == Some("operation"))
            .filter_map(|(id, s)| {
                let input = s.pointer("/input/target").and_then(Value::as_str)?;
                Some((short(id).to_string(), input.to_string()))
            })
            .collect();
        Self {
            shapes,
            inputs,
            patterns: Mutex::new(HashMap::new()),
        }
    }

    /// Every operation name in the model, sorted.
    #[cfg(test)]
    pub fn operation_names(&self) -> Vec<String> {
        let mut ops: Vec<String> = self
            .shapes
            .iter()
            .filter(|(_, s)| s.get("type").and_then(Value::as_str) == Some("operation"))
            .map(|(id, _)| short(id).to_string())
            .collect();
        ops.sort();
        ops
    }

    /// Validate a request body against the operation's input shape. Returns the
    /// AWS-style message for the first violation.
    pub fn validate(&self, op: &str, body: &Value) -> Result<(), String> {
        let Some(input) = self.inputs.get(op) else {
            return Ok(());
        };
        let Some(shape) = self.shapes.get(input) else {
            return Ok(());
        };
        let Some(members) = shape.get("members").and_then(Value::as_object) else {
            return Ok(());
        };
        for (name, member) in members {
            let traits = member.get("traits").and_then(Value::as_object);
            if traits.is_some_and(|t| URI_BINDINGS.iter().any(|b| t.contains_key(*b))) {
                continue;
            }
            self.check_member(name, member, body.get(name), 0)?;
        }
        Ok(())
    }

    fn check_member(
        &self,
        path: &str,
        member: &Value,
        value: Option<&Value>,
        depth: usize,
    ) -> Result<(), String> {
        let traits = member.get("traits").and_then(Value::as_object);
        let value = value.filter(|v| !v.is_null());
        let Some(value) = value else {
            if traits.is_some_and(|t| t.contains_key("smithy.api#required")) {
                return Err(fail(&format!(
                    "Value null at '{path}' failed to satisfy constraint: Member must not be null"
                )));
            }
            return Ok(());
        };
        let target = member.get("target").and_then(Value::as_str).unwrap_or("");
        if let Some(t) = traits {
            self.check_traits(path, t, value)?;
        }
        self.check_shape(path, target, value, depth)
    }

    fn check_shape(
        &self,
        path: &str,
        target: &str,
        value: &Value,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 16 {
            return Ok(());
        }
        let Some(shape) = self.shapes.get(target) else {
            return Ok(());
        };
        if let Some(t) = shape.get("traits").and_then(Value::as_object) {
            self.check_traits(path, t, value)?;
        }
        match shape.get("type").and_then(Value::as_str) {
            Some("enum") => {
                if let Some(s) = value.as_str() {
                    let vals = enum_values(shape);
                    if !vals.iter().any(|v| v == s) {
                        return Err(fail(&format!(
                            "Value '{s}' at '{path}' failed to satisfy constraint: Member must satisfy enum value set: [{}]",
                            vals.join(", ")
                        )));
                    }
                }
            }
            Some("structure") | Some("union") => {
                let Some(obj) = value.as_object() else {
                    return Ok(());
                };
                if let Some(members) = shape.get("members").and_then(Value::as_object) {
                    for (name, member) in members {
                        self.check_member(
                            &format!("{path}.{name}"),
                            member,
                            obj.get(name),
                            depth + 1,
                        )?;
                    }
                }
            }
            Some("list") => {
                if let (Some(items), Some(member)) = (value.as_array(), shape.get("member")) {
                    let item_target = member.get("target").and_then(Value::as_str).unwrap_or("");
                    for (i, item) in items.iter().enumerate() {
                        let p = format!("{path}.{}.member", i + 1);
                        if let Some(t) = member.get("traits").and_then(Value::as_object) {
                            self.check_traits(&p, t, item)?;
                        }
                        self.check_shape(&p, item_target, item, depth + 1)?;
                    }
                }
            }
            Some("map") => {
                if let Some(obj) = value.as_object() {
                    let key_t = shape.pointer("/key/target").and_then(Value::as_str);
                    let val_t = shape.pointer("/value/target").and_then(Value::as_str);
                    for (k, v) in obj {
                        if let Some(kt) = key_t {
                            self.check_shape(
                                &format!("{path}.key"),
                                kt,
                                &Value::String(k.clone()),
                                depth + 1,
                            )?;
                        }
                        if let Some(vt) = val_t {
                            self.check_shape(&format!("{path}.{k}"), vt, v, depth + 1)?;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn check_traits(
        &self,
        path: &str,
        t: &Map<String, Value>,
        value: &Value,
    ) -> Result<(), String> {
        if let Some(len) = t.get("smithy.api#length") {
            let n = match value {
                Value::String(s) => Some(s.chars().count() as u64),
                Value::Array(a) => Some(a.len() as u64),
                Value::Object(o) => Some(o.len() as u64),
                _ => None,
            };
            if let Some(n) = n {
                if let Some(min) = len.get("min").and_then(Value::as_u64) {
                    if n < min {
                        return Err(fail(&format!(
                            "Value at '{path}' failed to satisfy constraint: Member must have length greater than or equal to {min}"
                        )));
                    }
                }
                if let Some(max) = len.get("max").and_then(Value::as_u64) {
                    if n > max {
                        return Err(fail(&format!(
                            "Value at '{path}' failed to satisfy constraint: Member must have length less than or equal to {max}"
                        )));
                    }
                }
            }
        }
        if let (Some(range), Some(n)) = (t.get("smithy.api#range"), value.as_f64()) {
            if let Some(min) = range.get("min").and_then(Value::as_f64) {
                if n < min {
                    return Err(fail(&format!(
                        "Value '{n}' at '{path}' failed to satisfy constraint: Member must have value greater than or equal to {min}"
                    )));
                }
            }
            if let Some(max) = range.get("max").and_then(Value::as_f64) {
                if n > max {
                    return Err(fail(&format!(
                        "Value '{n}' at '{path}' failed to satisfy constraint: Member must have value less than or equal to {max}"
                    )));
                }
            }
        }
        if let (Some(pattern), Some(s)) = (
            t.get("smithy.api#pattern").and_then(Value::as_str),
            value.as_str(),
        ) {
            if !self.matches(pattern, s) {
                return Err(fail(&format!(
                    "Value '{s}' at '{path}' failed to satisfy constraint: Member must satisfy regular expression pattern: {pattern}"
                )));
            }
        }
        Ok(())
    }

    /// Whether `s` matches a Smithy (ECMA-262) pattern. A pattern the Rust
    /// regex engine cannot compile is treated as satisfied.
    fn matches(&self, pattern: &str, s: &str) -> bool {
        let mut cache = self.patterns.lock();
        let re = cache
            .entry(pattern.to_string())
            .or_insert_with(|| Regex::new(pattern).ok());
        re.as_ref().is_none_or(|re| re.is_match(s))
    }
}

fn enum_values(shape: &Value) -> Vec<String> {
    shape
        .get("members")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| {
                    v.pointer("/traits/smithy.api#enumValue")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| k.clone())
                })
                .collect()
        })
        .unwrap_or_default()
}

fn fail(detail: &str) -> String {
    format!("1 validation error detected: {detail}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn models_expose_every_operation() {
        assert_eq!(control_config_model().operation_names().len(), 25);
        assert_eq!(cluster_model().operation_names().len(), 4);
    }

    #[test]
    fn required_member_missing_is_rejected() {
        let err = control_config_model()
            .validate("CreateCluster", &json!({}))
            .unwrap_err();
        assert!(err.contains("'ClusterName'"), "{err}");
    }

    #[test]
    fn nested_rule_config_is_checked() {
        let body = json!({
            "AssertionRule": {
                "AssertedControls": ["arn"],
                "ControlPanelArn": "arn",
                "Name": "rule",
                "RuleConfig": { "Inverted": false, "Threshold": 1, "Type": "MOST" },
                "WaitPeriodMs": 5000
            }
        });
        let err = control_config_model()
            .validate("CreateSafetyRule", &body)
            .unwrap_err();
        assert!(err.contains("AssertionRule.RuleConfig.Type"), "{err}");
    }

    #[test]
    fn pattern_and_length_are_enforced() {
        let err = control_config_model()
            .validate("CreateCluster", &json!({ "ClusterName": "has space" }))
            .unwrap_err();
        assert!(err.contains("pattern"), "{err}");
        let err = cluster_model()
            .validate(
                "UpdateRoutingControlState",
                &json!({ "RoutingControlArn": "a", "RoutingControlState": "Maybe" }),
            )
            .unwrap_err();
        assert!(err.contains("enum"), "{err}");
    }

    #[test]
    fn uri_bound_members_are_skipped() {
        assert!(control_config_model()
            .validate("DescribeCluster", &json!({}))
            .is_ok());
    }
}
