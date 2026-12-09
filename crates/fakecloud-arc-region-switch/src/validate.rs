//! Model-driven request validation for ARC Region switch.
//!
//! AWS rejects a request whose members break the Smithy model's `required`,
//! `length`, `range`, `enum` or `pattern` constraints before any business
//! logic runs. [`validate_input`] walks the operation's input shape
//! recursively (structures, unions, lists and maps, so a bad step nested in a
//! workflow is caught too) and returns the message for the first violation,
//! which the service surfaces as `ValidationException`.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::model::{model, Shape};

/// Validate a request body against the operation's input shape.
pub fn validate_input(op: &str, body: &Value) -> Result<(), String> {
    let Some(input) = model().input_of(op) else {
        return Ok(());
    };
    let empty = Value::Object(Map::new());
    let body = if body.is_null() { &empty } else { body };
    validate_shape(input, body, "")
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_string()
    } else {
        format!("{path}.{name}")
    }
}

fn fail(path: &str, value: &Value, constraint: impl AsRef<str>) -> String {
    let shown = match value {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    };
    format!(
        "1 validation error detected: Value '{shown}' at '{path}' failed to satisfy constraint: {}",
        constraint.as_ref()
    )
}

fn validate_shape(id: &str, value: &Value, path: &str) -> Result<(), String> {
    let m = model();
    let kind = m.kind_of(id);
    let shape = m.shape(id);
    if let Some(shape) = shape {
        check_traits(shape, value, path)?;
    }
    match kind {
        "structure" | "union" => {
            let Some(shape) = shape else { return Ok(()) };
            let Some(obj) = value.as_object() else {
                return Err(fail(path, value, "Member must be a structure"));
            };
            let mut set = 0usize;
            for (name, member) in &shape.members {
                let child = obj.get(name).filter(|v| !v.is_null());
                let child_path = join(path, name);
                match child {
                    None => {
                        if kind == "structure" && member.required() && !member.has_default() {
                            return Err(fail(&child_path, &Value::Null, "Member must not be null"));
                        }
                    }
                    Some(v) => {
                        set += 1;
                        check_member_traits(&member.traits, v, &child_path)?;
                        validate_shape(&member.target, v, &child_path)?;
                    }
                }
            }
            if kind == "union" && set != 1 {
                return Err(format!(
                    "1 validation error detected: Value at '{path}' failed to satisfy constraint: Member must have exactly one member set"
                ));
            }
            Ok(())
        }
        "list" => {
            let Some(items) = value.as_array() else {
                return Err(fail(path, value, "Member must be a list"));
            };
            if let Some(target) = shape.and_then(|s| s.list_member.as_deref()) {
                for (i, item) in items.iter().enumerate() {
                    validate_shape(target, item, &format!("{path}.{}", i + 1))?;
                }
            }
            Ok(())
        }
        "map" => {
            let Some(obj) = value.as_object() else {
                return Err(fail(path, value, "Member must be a map"));
            };
            if let Some(target) = shape.and_then(|s| s.map_value.as_deref()) {
                for (k, v) in obj {
                    validate_shape(target, v, &format!("{path}.{k}"))?;
                }
            }
            Ok(())
        }
        "string" | "enum" => {
            if !value.is_string() {
                return Err(fail(path, value, "Member must be a string"));
            }
            Ok(())
        }
        "integer" | "long" | "float" | "double" => {
            if !value.is_number() {
                return Err(fail(path, value, "Member must be a number"));
            }
            if matches!(kind, "integer" | "long")
                && value.as_f64().is_some_and(|f| f.fract() != 0.0)
            {
                return Err(fail(path, value, "Member must be an integer"));
            }
            Ok(())
        }
        "boolean" => {
            if !value.is_boolean() {
                return Err(fail(path, value, "Member must be a boolean"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_traits(shape: &Shape, value: &Value, path: &str) -> Result<(), String> {
    check_member_traits(&shape.traits, value, path)?;
    if let (Some(vals), Some(s)) = (&shape.enum_values, value.as_str()) {
        if !vals.iter().any(|v| v == s) {
            return Err(fail(
                path,
                value,
                format!("Member must satisfy enum value set: [{}]", vals.join(", ")),
            ));
        }
    }
    Ok(())
}

fn check_member_traits(
    traits: &Map<String, Value>,
    value: &Value,
    path: &str,
) -> Result<(), String> {
    if let Some(len) = traits.get("smithy.api#length") {
        let n = match value {
            Value::String(s) => Some(s.chars().count() as u64),
            Value::Array(a) => Some(a.len() as u64),
            Value::Object(o) => Some(o.len() as u64),
            _ => None,
        };
        if let Some(n) = n {
            if let Some(min) = len.get("min").and_then(Value::as_u64) {
                if n < min {
                    return Err(fail(
                        path,
                        value,
                        format!("Member must have length greater than or equal to {min}"),
                    ));
                }
            }
            if let Some(max) = len.get("max").and_then(Value::as_u64) {
                if n > max {
                    return Err(fail(
                        path,
                        value,
                        format!("Member must have length less than or equal to {max}"),
                    ));
                }
            }
        }
    }
    if let (Some(range), Some(n)) = (traits.get("smithy.api#range"), value.as_f64()) {
        if let Some(min) = range.get("min").and_then(Value::as_f64) {
            if n < min {
                return Err(fail(
                    path,
                    value,
                    format!("Member must have value greater than or equal to {min}"),
                ));
            }
        }
        if let Some(max) = range.get("max").and_then(Value::as_f64) {
            if n > max {
                return Err(fail(
                    path,
                    value,
                    format!("Member must have value less than or equal to {max}"),
                ));
            }
        }
    }
    if let (Some(pattern), Some(s)) = (
        traits.get("smithy.api#pattern").and_then(Value::as_str),
        value.as_str(),
    ) {
        if let Some(re) = compiled(pattern) {
            if !re.is_match(s) {
                return Err(fail(
                    path,
                    value,
                    format!("Member must satisfy regular expression pattern: {pattern}"),
                ));
            }
        }
    }
    Ok(())
}

/// Compile (once) a Smithy pattern. A few model patterns use look-around,
/// which the `regex` crate does not support; those are skipped rather than
/// rejecting valid input.
fn compiled(pattern: &str) -> Option<&'static Regex> {
    static CACHE: OnceLock<parking_lot::Mutex<HashMap<String, Option<&'static Regex>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let mut guard = cache.lock();
    if let Some(hit) = guard.get(pattern) {
        return *hit;
    }
    let re = Regex::new(pattern).ok().map(|r| &*Box::leak(Box::new(r)));
    guard.insert(pattern.to_string(), re);
    re
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn plan() -> Value {
        json!({
            "name": "web-app",
            "executionRole": "arn:aws:iam::123456789012:role/rs",
            "regions": ["us-east-1", "us-west-2"],
            "recoveryApproach": "activePassive",
            "primaryRegion": "us-east-1",
            "workflows": [{
                "workflowTargetAction": "activate",
                "steps": [{
                    "name": "approve",
                    "executionBlockType": "ManualApproval",
                    "executionBlockConfiguration": {
                        "executionApprovalConfig": {"approvalRole": "arn:aws:iam::123456789012:role/a"}
                    }
                }]
            }]
        })
    }

    #[test]
    fn valid_plan_passes() {
        validate_input("CreatePlan", &plan()).unwrap();
    }

    #[test]
    fn missing_required_is_rejected() {
        let mut p = plan();
        p.as_object_mut().unwrap().remove("executionRole");
        let err = validate_input("CreatePlan", &p).unwrap_err();
        assert!(err.contains("executionRole"), "{err}");
    }

    #[test]
    fn nested_enum_is_rejected() {
        let mut p = plan();
        p["workflows"][0]["steps"][0]["executionBlockType"] = json!("Bogus");
        let err = validate_input("CreatePlan", &p).unwrap_err();
        assert!(
            err.contains("workflows.1.steps.1.executionBlockType"),
            "{err}"
        );
    }

    #[test]
    fn list_length_and_pattern_are_checked() {
        let mut p = plan();
        p["regions"] = json!(["us-east-1"]);
        assert!(validate_input("CreatePlan", &p)
            .unwrap_err()
            .contains("length"));
        let mut p = plan();
        p["name"] = json!("bad name!");
        assert!(validate_input("CreatePlan", &p)
            .unwrap_err()
            .contains("pattern"));
    }

    #[test]
    fn union_needs_exactly_one_member() {
        let mut p = plan();
        p["workflows"][0]["steps"][0]["executionBlockConfiguration"] = json!({});
        assert!(validate_input("CreatePlan", &p)
            .unwrap_err()
            .contains("exactly one"));
    }

    #[test]
    fn range_is_checked() {
        let err = validate_input("ListPlans", &json!({"maxResults": 0})).unwrap_err();
        assert!(err.contains("greater than or equal to 1"), "{err}");
    }
}
