//! Output projection: turn a stored record into exactly the response shape
//! the model declares. Members the shape does not declare are dropped,
//! timestamps are written in the shape's wire format, and a required member
//! the record lacks is filled with a well-typed value so every response
//! satisfies its contract.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};

use crate::model::{model, Kind};

/// The current time as the canonical stored timestamp (RFC 3339, millis).
pub fn now() -> Value {
    Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn parse_time(v: &Value) -> Option<DateTime<Utc>> {
    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|d| d.with_timezone(&Utc)),
        Value::Number(n) => {
            let f = n.as_f64()?;
            DateTime::from_timestamp(f.trunc() as i64, ((f.fract()) * 1e9) as u32)
        }
        _ => None,
    }
}

fn timestamp(v: &Value, date_time: bool) -> Value {
    let t = parse_time(v).unwrap_or_else(Utc::now);
    if date_time {
        Value::String(t.to_rfc3339_opts(SecondsFormat::Millis, true))
    } else {
        serde_json::json!(t.timestamp_millis() as f64 / 1000.0)
    }
}

/// Project `value` onto the shape `shape_id`.
pub fn project(shape_id: &str, value: &Value) -> Value {
    project_at(shape_id, value, 0)
}

fn project_at(shape_id: &str, value: &Value, depth: usize) -> Value {
    if depth > 40 {
        return Value::Null;
    }
    let m = model();
    let Some(shape) = m.shape(shape_id) else {
        return value.clone();
    };
    match &shape.kind {
        Kind::Structure => {
            let src = value.as_object();
            let mut out = Map::new();
            for mem in &shape.members {
                if !mem.in_body() {
                    continue;
                }
                let key = mem.wire_name();
                let v = src.and_then(|o| o.get(key).or_else(|| o.get(&mem.name)));
                match v {
                    Some(v) if !v.is_null() => {
                        let p = project_at(&mem.target, v, depth + 1);
                        if !p.is_null() {
                            out.insert(key.to_string(), p);
                        }
                    }
                    _ if mem.required => {
                        out.insert(key.to_string(), default_for(&mem.target, depth + 1));
                    }
                    _ => {}
                }
            }
            Value::Object(out)
        }
        Kind::Union => {
            let src = value.as_object();
            for mem in &shape.members {
                if let Some(v) = src.and_then(|o| o.get(mem.wire_name())) {
                    if !v.is_null() {
                        let mut out = Map::new();
                        out.insert(
                            mem.wire_name().to_string(),
                            project_at(&mem.target, v, depth + 1),
                        );
                        return Value::Object(out);
                    }
                }
            }
            Value::Null
        }
        Kind::List => match (value.as_array(), &shape.list_member) {
            (Some(items), Some(t)) => Value::Array(
                items
                    .iter()
                    .map(|i| project_at(t, i, depth + 1))
                    .filter(|v| !v.is_null())
                    .collect(),
            ),
            _ => Value::Array(Vec::new()),
        },
        Kind::Map => match (value.as_object(), &shape.map_value) {
            (Some(obj), Some(t)) => Value::Object(
                obj.iter()
                    .map(|(k, v)| (k.clone(), project_at(t, v, depth + 1)))
                    .collect(),
            ),
            _ => Value::Object(Map::new()),
        },
        Kind::Timestamp { date_time } => timestamp(value, *date_time),
        Kind::Integer => match value {
            Value::String(s) => s.parse::<i64>().map(Value::from).unwrap_or(Value::Null),
            Value::Number(n) if n.is_f64() => Value::from(n.as_f64().unwrap_or(0.0) as i64),
            v => v.clone(),
        },
        Kind::Float => match value {
            Value::String(s) => s.parse::<f64>().map(Value::from).unwrap_or(Value::Null),
            v => v.clone(),
        },
        Kind::String | Kind::Enum | Kind::Blob => match value {
            Value::String(_) => value.clone(),
            Value::Number(n) => Value::String(n.to_string()),
            Value::Bool(b) => Value::String(b.to_string()),
            _ => Value::Null,
        },
        _ => value.clone(),
    }
}

/// A well-typed value for a required member the record does not carry.
pub fn default_for(shape_id: &str, depth: usize) -> Value {
    let m = model();
    let Some(shape) = m.shape(shape_id) else {
        return Value::Null;
    };
    match &shape.kind {
        Kind::Structure => {
            let mut out = Map::new();
            if depth < 30 {
                for mem in shape.members.iter().filter(|m| m.required && m.in_body()) {
                    out.insert(
                        mem.wire_name().to_string(),
                        default_for(&mem.target, depth + 1),
                    );
                }
            }
            Value::Object(out)
        }
        Kind::Union => {
            let mut out = Map::new();
            // Prefer a member that is a simple value so the filler stays small.
            let pick = shape
                .members
                .iter()
                .find(|mem| {
                    matches!(
                        m.kind(&mem.target),
                        Kind::String | Kind::Enum | Kind::Boolean
                    )
                })
                .or_else(|| shape.members.first());
            if let (Some(mem), true) = (pick, depth < 30) {
                out.insert(
                    mem.wire_name().to_string(),
                    default_for(&mem.target, depth + 1),
                );
            }
            Value::Object(out)
        }
        Kind::List => Value::Array(Vec::new()),
        Kind::Map | Kind::Document => Value::Object(Map::new()),
        Kind::String | Kind::Blob => Value::String(String::new()),
        Kind::Enum => Value::String(shape.enum_values.first().cloned().unwrap_or_default()),
        Kind::Integer => Value::from(0),
        Kind::Float => Value::from(0.0),
        Kind::Boolean => Value::Bool(false),
        Kind::Timestamp { date_time } => timestamp(&now(), *date_time),
        Kind::Unit => Value::Object(Map::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn drops_undeclared_members_and_fills_required_ones() {
        let out = project(
            "com.amazonaws.bedrockagentcorecontrol#CreateBrowserResponse",
            &json!({"browserId": "b-1", "extra": 1, "__seq": 3, "status": "READY"}),
        );
        let obj = out.as_object().unwrap();
        assert_eq!(obj["browserId"], "b-1");
        assert!(!obj.contains_key("extra"));
        assert!(!obj.contains_key("__seq"));
        assert!(obj.contains_key("browserArn"));
        assert!(obj["createdAt"].is_string(), "DateTimestamp is date-time");
    }

    #[test]
    fn epoch_timestamps_are_numbers() {
        let out = project(
            "com.amazonaws.bedrockagentcorecontrol#CreateConfigurationBundleResponse",
            &json!({"createdAt": "2026-01-02T03:04:05.000Z"}),
        );
        assert!(out["createdAt"].is_number());
    }
}
