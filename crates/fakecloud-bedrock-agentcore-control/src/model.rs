//! The vendored Smithy model, parsed once into the pieces the service needs:
//! every operation's HTTP binding, and every shape's type and constraints.
//!
//! The service is model-driven: routing, input validation and output
//! projection all read from this, so a request is checked and a response is
//! shaped exactly as the published API describes.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

const MODEL_JSON: &str = include_str!("../model.json");

/// The type of a shape, with the details each type carries.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Structure,
    Union,
    List,
    Map,
    String,
    Enum,
    Integer,
    Float,
    Boolean,
    /// `date_time` is true when the shape carries
    /// `@timestampFormat("date-time")`; otherwise restJson1 uses epoch seconds.
    Timestamp {
        date_time: bool,
    },
    Document,
    Blob,
    Unit,
}

/// Length, range and pattern constraints, from a shape or a member.
#[derive(Debug, Clone, Default)]
pub struct Constraints {
    pub length: Option<(Option<u64>, Option<u64>)>,
    pub range: Option<(Option<f64>, Option<f64>)>,
    pub pattern: Option<(String, Option<Regex>)>,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub target: String,
    pub required: bool,
    pub has_default: bool,
    pub label: bool,
    pub query: Option<String>,
    pub json_name: Option<String>,
    pub constraints: Constraints,
}

impl Member {
    /// The key this member uses in a JSON body.
    pub fn wire_name(&self) -> &str {
        self.json_name.as_deref().unwrap_or(&self.name)
    }

    /// True when the member travels in the JSON body (not a label or query).
    pub fn in_body(&self) -> bool {
        !self.label && self.query.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct Shape {
    pub kind: Kind,
    pub members: Vec<Member>,
    pub list_member: Option<String>,
    pub map_value: Option<String>,
    pub enum_values: Vec<String>,
    pub constraints: Constraints,
}

impl Shape {
    pub fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.name == name)
    }
}

/// One segment of an operation's URI template.
#[derive(Debug, Clone, PartialEq)]
pub enum Segment {
    Literal(String),
    Label(String),
}

/// A matched operation, its decoded labels and how many literal segments
/// matched (more literals is a more specific route).
type RouteMatch<'a> = (&'a Operation, Vec<(String, String)>, usize);

#[derive(Debug, Clone)]
pub struct Operation {
    pub name: String,
    pub method: String,
    pub segments: Vec<Segment>,
    pub code: u16,
    pub input: Option<String>,
    pub output: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Debug)]
pub struct Model {
    pub shapes: HashMap<String, Shape>,
    pub operations: Vec<Operation>,
    op_index: HashMap<String, usize>,
}

pub fn model() -> &'static Model {
    static MODEL: OnceLock<Model> = OnceLock::new();
    MODEL.get_or_init(|| Model::parse(MODEL_JSON))
}

fn constraints_from(traits: Option<&Value>) -> Constraints {
    let mut c = Constraints::default();
    let Some(traits) = traits else {
        return c;
    };
    if let Some(l) = traits.get("smithy.api#length") {
        c.length = Some((
            l.get("min").and_then(Value::as_u64),
            l.get("max").and_then(Value::as_u64),
        ));
    }
    if let Some(r) = traits.get("smithy.api#range") {
        c.range = Some((
            r.get("min").and_then(Value::as_f64),
            r.get("max").and_then(Value::as_f64),
        ));
    }
    if let Some(p) = traits.get("smithy.api#pattern").and_then(Value::as_str) {
        // Smithy patterns are ECMA-262; the few that use look-around don't
        // compile here and are skipped rather than mis-applied.
        c.pattern = Some((p.to_string(), Regex::new(p).ok()));
    }
    c
}

fn prelude(id: &str) -> Option<Kind> {
    Some(match id.strip_prefix("smithy.api#")? {
        "String" => Kind::String,
        "Integer" | "Long" | "Short" | "Byte" | "PrimitiveInteger" | "PrimitiveLong" => {
            Kind::Integer
        }
        "Float" | "Double" | "PrimitiveFloat" | "PrimitiveDouble" => Kind::Float,
        "Boolean" | "PrimitiveBoolean" => Kind::Boolean,
        "Timestamp" => Kind::Timestamp { date_time: false },
        "Document" => Kind::Document,
        "Blob" => Kind::Blob,
        "Unit" => Kind::Unit,
        _ => return None,
    })
}

fn parse_segments(uri: &str) -> Vec<Segment> {
    let path = uri.split('?').next().unwrap_or(uri);
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('{') && s.ends_with('}') {
                Segment::Label(s[1..s.len() - 1].trim_end_matches('+').to_string())
            } else {
                Segment::Literal(s.to_string())
            }
        })
        .collect()
}

fn short(id: &str) -> String {
    id.rsplit('#').next().unwrap_or(id).to_string()
}

impl Model {
    fn parse(json: &str) -> Model {
        let root: Value = serde_json::from_str(json).expect("vendored model is valid JSON");
        let raw = root["shapes"].as_object().expect("model has shapes");
        let mut shapes = HashMap::new();
        let mut operations = Vec::new();

        for (id, s) in raw {
            let ty = s["type"].as_str().unwrap_or_default();
            let traits = s.get("traits");
            let kind = match ty {
                "structure" => Kind::Structure,
                "union" => Kind::Union,
                "list" | "set" => Kind::List,
                "map" => Kind::Map,
                "string" => Kind::String,
                "enum" => Kind::Enum,
                "integer" | "long" | "short" | "byte" | "intEnum" => Kind::Integer,
                "float" | "double" | "bigDecimal" | "bigInteger" => Kind::Float,
                "boolean" => Kind::Boolean,
                "timestamp" => Kind::Timestamp {
                    date_time: traits
                        .and_then(|t| t.get("smithy.api#timestampFormat"))
                        .and_then(Value::as_str)
                        == Some("date-time"),
                },
                "document" => Kind::Document,
                "blob" => Kind::Blob,
                "operation" => {
                    let http = traits.and_then(|t| t.get("smithy.api#http"));
                    let (method, uri, code) = match http {
                        Some(h) => (
                            h["method"].as_str().unwrap_or("POST").to_string(),
                            h["uri"].as_str().unwrap_or("/").to_string(),
                            h.get("code").and_then(Value::as_u64).unwrap_or(200) as u16,
                        ),
                        None => ("POST".into(), "/".into(), 200),
                    };
                    let target = |k: &str| {
                        s.get(k)
                            .and_then(|v| v["target"].as_str())
                            .filter(|t| *t != "smithy.api#Unit")
                            .map(str::to_string)
                    };
                    operations.push(Operation {
                        name: short(id),
                        segments: parse_segments(&uri),
                        method,
                        code,
                        input: target("input"),
                        output: target("output"),
                        errors: s
                            .get("errors")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|e| e["target"].as_str())
                                    .map(short)
                                    .collect()
                            })
                            .unwrap_or_default(),
                    });
                    continue;
                }
                _ => continue,
            };
            let mut members = Vec::new();
            let mut enum_values = Vec::new();
            if let Some(ms) = s.get("members").and_then(Value::as_object) {
                for (name, m) in ms {
                    let mt = m.get("traits");
                    let has = |k: &str| mt.and_then(|t| t.get(k)).is_some();
                    if kind == Kind::Enum {
                        enum_values.push(
                            mt.and_then(|t| t.get("smithy.api#enumValue"))
                                .and_then(Value::as_str)
                                .unwrap_or(name)
                                .to_string(),
                        );
                        continue;
                    }
                    members.push(Member {
                        name: name.clone(),
                        target: m["target"].as_str().unwrap_or_default().to_string(),
                        required: has("smithy.api#required"),
                        has_default: has("smithy.api#default"),
                        label: has("smithy.api#httpLabel"),
                        query: mt
                            .and_then(|t| t.get("smithy.api#httpQuery"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        json_name: mt
                            .and_then(|t| t.get("smithy.api#jsonName"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        constraints: constraints_from(mt),
                    });
                }
            }
            shapes.insert(
                id.clone(),
                Shape {
                    kind,
                    members,
                    list_member: s
                        .get("member")
                        .and_then(|m| m["target"].as_str())
                        .map(str::to_string),
                    map_value: s
                        .get("value")
                        .and_then(|m| m["target"].as_str())
                        .map(str::to_string),
                    enum_values,
                    constraints: constraints_from(traits),
                },
            );
        }
        operations.sort_by(|a, b| a.name.cmp(&b.name));
        let op_index = operations
            .iter()
            .enumerate()
            .map(|(i, o)| (o.name.clone(), i))
            .collect();
        Model {
            shapes,
            operations,
            op_index,
        }
    }

    pub fn operation(&self, name: &str) -> Option<&Operation> {
        self.op_index.get(name).map(|i| &self.operations[*i])
    }

    /// The shape for `id`, synthesizing the Smithy prelude types.
    pub fn shape(&self, id: &str) -> Option<Shape> {
        if let Some(s) = self.shapes.get(id) {
            return Some(s.clone());
        }
        prelude(id).map(|kind| Shape {
            kind,
            members: Vec::new(),
            list_member: None,
            map_value: None,
            enum_values: Vec::new(),
            constraints: Constraints::default(),
        })
    }

    pub fn shape_ref(&self, id: &str) -> Option<&Shape> {
        self.shapes.get(id)
    }

    pub fn kind(&self, id: &str) -> Kind {
        self.shapes
            .get(id)
            .map(|s| s.kind.clone())
            .or_else(|| prelude(id))
            .unwrap_or(Kind::Document)
    }

    /// Find the operation for a method and path. Returns the operation and
    /// its decoded labels. When more than one template matches, the one with
    /// the most literal segments wins.
    pub fn route(
        &self,
        method: &str,
        segments: &[String],
    ) -> Option<(&Operation, Vec<(String, String)>)> {
        let mut best: Option<RouteMatch> = None;
        for op in &self.operations {
            if !op.method.eq_ignore_ascii_case(method) || op.segments.len() != segments.len() {
                continue;
            }
            let mut labels = Vec::new();
            let mut literals = 0;
            let mut ok = true;
            for (tpl, seg) in op.segments.iter().zip(segments) {
                match tpl {
                    Segment::Literal(l) => {
                        if l != seg {
                            ok = false;
                            break;
                        }
                        literals += 1;
                    }
                    Segment::Label(name) => {
                        // An empty label still selects the operation, so the
                        // request fails validation instead of routing.
                        labels.push((name.clone(), seg.clone()));
                    }
                }
            }
            if ok && best.as_ref().is_none_or(|b| literals > b.2) {
                best = Some((op, labels, literals));
            }
        }
        best.map(|(op, labels, _)| (op, labels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_operation() {
        let m = model();
        assert_eq!(m.operations.len(), 175);
        for op in &m.operations {
            if let Some(i) = &op.input {
                assert!(m.shape(i).is_some(), "{} input", op.name);
            }
            if let Some(o) = &op.output {
                assert!(m.shape(o).is_some(), "{} output", op.name);
            }
        }
    }

    #[test]
    fn every_route_resolves_to_its_own_operation() {
        let m = model();
        for op in &m.operations {
            let segs: Vec<String> = op
                .segments
                .iter()
                .map(|s| match s {
                    Segment::Literal(l) => l.clone(),
                    Segment::Label(_) => "x-123".to_string(),
                })
                .collect();
            let (found, _) = m.route(&op.method, &segs).expect("routes");
            assert_eq!(found.name, op.name);
        }
    }
}
