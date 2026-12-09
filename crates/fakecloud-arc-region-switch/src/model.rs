//! The embedded ARC Region switch Smithy model, indexed once.
//!
//! Both request validation ([`crate::validate`]) and response rendering
//! ([`crate::wire`]) walk shapes from the vendored model, so the service never
//! hand-maintains a copy of a shape's members, constraints or wire types.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Map, Value};

/// The vendored ARC Region switch Smithy model (byte-for-byte from
/// aws/api-models-aws), embedded so no runtime file access is needed.
const MODEL_JSON: &str = include_str!("../model.json");

#[cfg(test)]
const NAMESPACE: &str = "com.amazonaws.arcregionswitch#";

/// One shape of the model, reduced to what validation and rendering need.
#[derive(Debug)]
pub(crate) struct Shape {
    pub kind: String,
    /// Structure / union members in model order: `(name, member)`.
    pub members: Vec<(String, Member)>,
    /// List element target.
    pub list_member: Option<String>,
    /// Map value target.
    pub map_value: Option<String>,
    /// Enum values (Smithy 2.0 `enum` shapes).
    pub enum_values: Option<Vec<String>>,
    pub traits: Map<String, Value>,
}

#[derive(Debug)]
pub(crate) struct Member {
    pub target: String,
    pub traits: Map<String, Value>,
}

impl Member {
    pub fn required(&self) -> bool {
        self.traits.contains_key("smithy.api#required")
    }

    pub fn has_default(&self) -> bool {
        self.traits.contains_key("smithy.api#default")
    }
}

pub(crate) struct Model {
    shapes: HashMap<String, Shape>,
    /// Operation name -> (input shape id, output shape id).
    operations: HashMap<String, (Option<String>, Option<String>)>,
}

pub(crate) fn model() -> &'static Model {
    static CELL: OnceLock<Model> = OnceLock::new();
    CELL.get_or_init(build)
}

fn build() -> Model {
    let raw: Value = serde_json::from_str(MODEL_JSON).expect("embedded model parses");
    let mut shapes = HashMap::new();
    let mut operations = HashMap::new();
    let Some(all) = raw.get("shapes").and_then(Value::as_object) else {
        return Model { shapes, operations };
    };
    for (id, shape) in all {
        let kind = shape
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if kind == "operation" {
            let target = |k: &str| {
                shape
                    .pointer(&format!("/{k}/target"))
                    .and_then(Value::as_str)
                    .map(String::from)
            };
            operations.insert(short(id).to_string(), (target("input"), target("output")));
            continue;
        }
        let traits = shape
            .get("traits")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut members = Vec::new();
        let mut enum_values = None;
        if let Some(map) = shape.get("members").and_then(Value::as_object) {
            if kind == "enum" {
                enum_values = Some(
                    map.iter()
                        .map(|(k, m)| {
                            m.pointer("/traits/smithy.api#enumValue")
                                .and_then(Value::as_str)
                                .map(String::from)
                                .unwrap_or_else(|| k.clone())
                        })
                        .collect(),
                );
            } else {
                for (name, m) in map {
                    members.push((
                        name.clone(),
                        Member {
                            target: m
                                .get("target")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string(),
                            traits: m
                                .get("traits")
                                .and_then(Value::as_object)
                                .cloned()
                                .unwrap_or_default(),
                        },
                    ));
                }
            }
        }
        let list_member = shape
            .pointer("/member/target")
            .and_then(Value::as_str)
            .map(String::from);
        let map_value = shape
            .pointer("/value/target")
            .and_then(Value::as_str)
            .map(String::from);
        shapes.insert(
            id.clone(),
            Shape {
                kind,
                members,
                list_member,
                map_value,
                enum_values,
                traits,
            },
        );
    }
    Model { shapes, operations }
}

pub(crate) fn short(id: &str) -> &str {
    id.rsplit('#').next().unwrap_or(id)
}

impl Model {
    pub fn shape(&self, id: &str) -> Option<&Shape> {
        self.shapes.get(id)
    }

    pub fn input_of(&self, op: &str) -> Option<&str> {
        self.operations.get(op).and_then(|(i, _)| i.as_deref())
    }

    pub fn output_of(&self, op: &str) -> Option<&str> {
        self.operations.get(op).and_then(|(_, o)| o.as_deref())
    }

    #[cfg(test)]
    pub fn operation_names(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.operations.keys().map(String::as_str).collect();
        v.sort_unstable();
        v
    }

    /// The wire type of a shape id: the model's own shapes report their
    /// declared type, prelude (`smithy.api#`) shapes their simple type.
    pub fn kind_of<'a>(&'a self, id: &'a str) -> &'a str {
        if let Some(s) = self.shapes.get(id) {
            return &s.kind;
        }
        match short(id) {
            "String" => "string",
            "Integer" | "PrimitiveInteger" => "integer",
            "Long" | "PrimitiveLong" => "long",
            "Float" | "PrimitiveFloat" => "float",
            "Double" | "PrimitiveDouble" => "double",
            "Boolean" | "PrimitiveBoolean" => "boolean",
            "Timestamp" => "timestamp",
            "Blob" => "blob",
            "Document" => "document",
            _ => "string",
        }
    }
}

/// The fully qualified id of a shape declared in this service's namespace.
#[cfg(test)]
pub(crate) fn id(name: &str) -> String {
    format!("{NAMESPACE}{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexes_all_operations() {
        let ops = model().operation_names();
        assert_eq!(ops.len(), 22, "{ops:?}");
        assert_eq!(
            model().input_of("CreatePlan"),
            Some("com.amazonaws.arcregionswitch#CreatePlanRequest")
        );
    }

    #[test]
    fn prelude_kinds_resolve() {
        assert_eq!(model().kind_of("smithy.api#Timestamp"), "timestamp");
        assert_eq!(model().kind_of("smithy.api#Float"), "float");
        assert_eq!(model().kind_of(&id("ExecutionBlockConfiguration")), "union");
    }
}
