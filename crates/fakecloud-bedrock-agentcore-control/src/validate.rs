//! Model-driven input validation: required members, types, enums, unions,
//! lengths, ranges and patterns, checked recursively the way AWS's request
//! validation does before a handler runs.

use serde_json::Value;

use crate::model::{model, Constraints, Kind};

/// One failed constraint: the dotted path to the value and what it broke.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldError {
    pub path: String,
    pub message: String,
}

/// Validate `input` (an object keyed by wire names) against the input shape.
pub fn validate(input_shape: &str, input: &Value) -> Vec<FieldError> {
    let mut errors = Vec::new();
    check(input_shape, None, input, "", &mut errors, 0);
    errors
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn push(errors: &mut Vec<FieldError>, path: &str, message: String) {
    errors.push(FieldError {
        path: if path.is_empty() {
            "input".into()
        } else {
            path.into()
        },
        message,
    });
}

fn check_constraints(c: &Constraints, value: &Value, path: &str, errors: &mut Vec<FieldError>) {
    if let Some((min, max)) = c.length {
        let len = match value {
            Value::String(s) => Some(s.chars().count() as u64),
            Value::Array(a) => Some(a.len() as u64),
            Value::Object(o) => Some(o.len() as u64),
            _ => None,
        };
        if let Some(len) = len {
            if min.is_some_and(|m| len < m) {
                push(
                    errors,
                    path,
                    format!(
                        "Member must have length greater than or equal to {}",
                        min.unwrap_or(0)
                    ),
                );
            } else if max.is_some_and(|m| len > m) {
                push(
                    errors,
                    path,
                    format!(
                        "Member must have length less than or equal to {}",
                        max.unwrap_or(0)
                    ),
                );
            }
        }
    }
    if let (Some((min, max)), Some(n)) = (c.range, value.as_f64()) {
        if min.is_some_and(|m| n < m) {
            push(
                errors,
                path,
                format!(
                    "Member must have value greater than or equal to {}",
                    min.unwrap_or(0.0)
                ),
            );
        } else if max.is_some_and(|m| n > m) {
            push(
                errors,
                path,
                format!(
                    "Member must have value less than or equal to {}",
                    max.unwrap_or(0.0)
                ),
            );
        }
    }
    if let (Some((src, Some(re))), Some(s)) = (&c.pattern, value.as_str()) {
        if !re.is_match(s) {
            push(
                errors,
                path,
                format!("Member must satisfy regular expression pattern: {src}"),
            );
        }
    }
}

fn check(
    shape_id: &str,
    member_constraints: Option<&Constraints>,
    value: &Value,
    path: &str,
    errors: &mut Vec<FieldError>,
    depth: usize,
) {
    if depth > 40 || value.is_null() {
        return;
    }
    let m = model();
    let Some(shape) = m.shape(shape_id) else {
        return;
    };
    check_constraints(&shape.constraints, value, path, errors);
    if let Some(c) = member_constraints {
        check_constraints(c, value, path, errors);
    }
    let wrong = |errors: &mut Vec<FieldError>, what: &str| {
        push(errors, path, format!("Member must be of type {what}"));
    };
    match &shape.kind {
        Kind::Structure => {
            let Some(obj) = value.as_object() else {
                return wrong(errors, "structure");
            };
            for mem in &shape.members {
                let v = obj.get(mem.wire_name());
                match v {
                    None | Some(Value::Null) => {
                        if mem.required && !mem.has_default {
                            push(
                                errors,
                                &join(path, mem.wire_name()),
                                "Member must not be null".to_string(),
                            );
                        }
                    }
                    Some(v) => check(
                        &mem.target,
                        Some(&mem.constraints),
                        v,
                        &join(path, mem.wire_name()),
                        errors,
                        depth + 1,
                    ),
                }
            }
        }
        Kind::Union => {
            let Some(obj) = value.as_object() else {
                return wrong(errors, "union");
            };
            let set: Vec<_> = shape
                .members
                .iter()
                .filter(|mem| obj.get(mem.wire_name()).is_some_and(|v| !v.is_null()))
                .collect();
            if set.len() != 1 {
                push(
                    errors,
                    path,
                    format!(
                        "Member must have exactly one of its union members set, found {}",
                        set.len()
                    ),
                );
                return;
            }
            let mem = set[0];
            check(
                &mem.target,
                Some(&mem.constraints),
                &obj[mem.wire_name()],
                &join(path, mem.wire_name()),
                errors,
                depth + 1,
            );
        }
        Kind::List => {
            let Some(items) = value.as_array() else {
                return wrong(errors, "list");
            };
            if let Some(t) = &shape.list_member {
                for (i, item) in items.iter().enumerate() {
                    check(
                        t,
                        None,
                        item,
                        &format!("{path}.{}", i + 1),
                        errors,
                        depth + 1,
                    );
                }
            }
        }
        Kind::Map => {
            let Some(obj) = value.as_object() else {
                return wrong(errors, "map");
            };
            if let Some(t) = &shape.map_value {
                for (k, v) in obj {
                    check(t, None, v, &join(path, k), errors, depth + 1);
                }
            }
        }
        Kind::String => {
            if !value.is_string() {
                wrong(errors, "string");
            }
        }
        Kind::Enum => match value.as_str() {
            Some(s) if shape.enum_values.iter().any(|e| e == s) => {}
            Some(_) => push(
                errors,
                path,
                format!(
                    "Member must satisfy enum value set: [{}]",
                    shape.enum_values.join(", ")
                ),
            ),
            None => wrong(errors, "string"),
        },
        Kind::Integer => {
            if !(value.is_i64() || value.is_u64()) {
                wrong(errors, "integer");
            }
        }
        Kind::Float => {
            if !value.is_number() {
                wrong(errors, "number");
            }
        }
        Kind::Boolean => {
            if !value.is_boolean() {
                wrong(errors, "boolean");
            }
        }
        Kind::Timestamp { .. } => {
            if !(value.is_number() || value.is_string()) {
                wrong(errors, "timestamp");
            }
        }
        Kind::Blob => {
            if !value.is_string() {
                wrong(errors, "blob");
            }
        }
        Kind::Document | Kind::Unit => {}
    }
}

/// The AWS-style message for the first few failures.
pub fn message(errors: &[FieldError]) -> String {
    let shown: Vec<String> = errors
        .iter()
        .take(10)
        .map(|e| {
            format!(
                "Value at '{}' failed to satisfy constraint: {}",
                e.path, e.message
            )
        })
        .collect();
    format!(
        "{} validation error{} detected: {}",
        errors.len(),
        if errors.len() == 1 { "" } else { "s" },
        shown.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CREATE_BROWSER: &str = "com.amazonaws.bedrockagentcorecontrol#CreateBrowserRequest";

    #[test]
    fn missing_required_member_is_reported() {
        let errs = validate(CREATE_BROWSER, &json!({"name": "my_browser"}));
        assert!(errs.iter().any(|e| e.path == "networkConfiguration"));
    }

    #[test]
    fn bad_enum_and_pattern_are_reported() {
        let errs = validate(
            CREATE_BROWSER,
            &json!({"name": "has space", "networkConfiguration": {"networkMode": "NOPE"}}),
        );
        assert!(errs.iter().any(|e| e.path == "name"));
        assert!(errs
            .iter()
            .any(|e| e.path == "networkConfiguration.networkMode"));
    }

    #[test]
    fn valid_input_passes() {
        let errs = validate(
            CREATE_BROWSER,
            &json!({"name": "my_browser", "networkConfiguration": {"networkMode": "PUBLIC"}}),
        );
        assert!(errs.is_empty(), "{errs:?}");
    }
}
