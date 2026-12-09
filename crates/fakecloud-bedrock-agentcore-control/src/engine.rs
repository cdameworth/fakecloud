//! The generic resource engine: create, get, update, delete and list for
//! every kind in `kinds.rs`, driven by the model's input and output shapes.

use serde_json::{json, Map, Value};

use crate::hooks;
use crate::kinds::{self, children, generate_id, spec_for, IdStyle, Spec, Versioning};
use crate::model::{model, Kind, Operation};
use crate::project::{now, project};
use crate::state::RegionState;

/// A failure, named by its AWS error code.
#[derive(Debug, Clone)]
pub struct Fail {
    pub code: &'static str,
    pub message: String,
    pub fields: Vec<(String, String)>,
}

impl Fail {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Fail {
            code,
            message: message.into(),
            fields: Vec::new(),
        }
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Fail::new("ResourceNotFoundException", message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Fail::new("ConflictException", message)
    }
    pub fn validation(message: impl Into<String>) -> Self {
        let mut f = Fail::new("ValidationException", message);
        f.fields
            .push(("reason".into(), "FieldValidationFailed".into()));
        f
    }
}

pub type Result<T> = std::result::Result<T, Fail>;

/// One request, after routing and validation.
pub struct Ctx<'a> {
    pub op: &'a Operation,
    /// Labels, query parameters and body merged under their member names.
    pub input: &'a Value,
    pub region: &'a str,
    pub account: &'a str,
}

impl Ctx<'_> {
    pub fn str(&self, key: &str) -> Option<&str> {
        self.input.get(key).and_then(Value::as_str)
    }

    /// The response body projected onto the operation's output shape.
    pub fn respond(&self, value: &Value) -> Value {
        match &self.op.output {
            Some(o) => project(o, value),
            None => json!({}),
        }
    }
}

// ---------------------------------------------------------------------------
// Shape helpers

fn output_structure(op: &Operation, wrapper: Option<&str>) -> Option<String> {
    let out = op.output.as_ref()?;
    match wrapper {
        Some(w) => model()
            .shape_ref(out)
            .and_then(|s| s.member(w))
            .map(|m| m.target.clone()),
        None => Some(out.clone()),
    }
}

/// The enum values of `member` in a structure shape.
pub fn enum_values(shape_id: &str, member: &str) -> Vec<String> {
    let m = model();
    m.shape_ref(shape_id)
        .and_then(|s| s.member(member))
        .and_then(|mem| m.shape_ref(&mem.target))
        .map(|s| s.enum_values.clone())
        .unwrap_or_default()
}

/// The steady state a kind's records rest in.
pub fn ready_status(spec: &Spec) -> String {
    let op = spec
        .gets
        .first()
        .or(spec.create.as_ref())
        .and_then(|o| model().operation(o));
    let values = op
        .and_then(|op| output_structure(op, spec.wrapper))
        .map(|s| enum_values(&s, "status"))
        .unwrap_or_default();
    for want in ["READY", "ACTIVE", "AVAILABLE", "CREATED", "ENABLED"] {
        if values.iter().any(|v| v == want) {
            return want.to_string();
        }
    }
    values.first().cloned().unwrap_or_else(|| "READY".into())
}

/// `transient` if the operation's status enum has it, else the record's own.
fn status_for(ctx: &Ctx, spec: &Spec, transient: &str, record: &Value) -> Value {
    let values = output_structure(ctx.op, spec.wrapper)
        .map(|s| enum_values(&s, "status"))
        .unwrap_or_default();
    if ctx.op.code == 202 && values.iter().any(|v| v == transient) {
        Value::String(transient.into())
    } else {
        record.get("status").cloned().unwrap_or(Value::Null)
    }
}

fn shape_response(ctx: &Ctx, spec: &Spec, record: &Value) -> Value {
    match spec.wrapper {
        Some(w) => ctx.respond(&json!({ w: record })),
        None => ctx.respond(record),
    }
}

/// Whether a structure is an `Updated*` wrapper: one `optionalValue` member.
fn is_optional_wrapper(shape_id: &str) -> bool {
    model().shape_ref(shape_id).is_some_and(|s| {
        matches!(s.kind, Kind::Structure)
            && s.members.len() == 1
            && s.members[0].name == "optionalValue"
    })
}

// ---------------------------------------------------------------------------
// Records

pub fn arn_for(
    spec: &Spec,
    ctx_region: &str,
    account: &str,
    id: &str,
    name: &str,
    parent_arn: &str,
) -> String {
    spec.arn
        .replace("{region}", ctx_region)
        .replace("{account}", account)
        .replace("{id}", id)
        .replace("{name}", name)
        .replace("{parent_arn}", parent_arn)
}

fn table_key(parent_key: Option<&str>, own: &str) -> String {
    match parent_key {
        Some(p) => format!("{p}/{own}"),
        None => own.to_string(),
    }
}

/// Set the identity fields and their aliases on a record.
pub fn decorate(spec: &Spec, record: &mut Value, parent: Option<&Value>) {
    let obj = record.as_object_mut().expect("record is an object");
    let id = obj.get("__id").cloned().unwrap_or(Value::Null);
    let arn = obj.get("__arn").cloned().unwrap_or(Value::Null);
    let name = obj.get("__name").cloned().unwrap_or(Value::Null);
    let p = spec.prefix;
    obj.insert("id".into(), id.clone());
    obj.insert("arn".into(), arn.clone());
    obj.insert(format!("{p}Id"), id.clone());
    obj.insert(format!("{p}Arn"), arn.clone());
    if !name.is_null() {
        obj.insert("name".into(), name.clone());
        obj.insert(format!("{p}Name"), name.clone());
    }
    if spec.label != "name" {
        obj.insert(spec.label.into(), id.clone());
    }
    if let Some(parent) = parent {
        let pspec = spec_for(spec.parent.expect("child has a parent").0);
        let pp = pspec.prefix;
        let pid = parent.get("__id").cloned().unwrap_or(Value::Null);
        obj.insert(format!("{pp}Id"), pid.clone());
        obj.insert(
            format!("{pp}Arn"),
            parent.get("__arn").cloned().unwrap_or(Value::Null),
        );
        obj.insert(
            format!("{pp}Name"),
            parent.get("__name").cloned().unwrap_or(Value::Null),
        );
        obj.insert(spec.parent.unwrap().1.into(), pid);
    }
    for (field, source) in spec.aliases {
        let v = match *source {
            "id" => id.clone(),
            "arn" => arn.clone(),
            "name" => name.clone(),
            other => parent
                .and_then(|p| p.get(format!("__{}", other.trim_start_matches("parent_"))))
                .cloned()
                .unwrap_or(Value::Null),
        };
        obj.insert((*field).into(), v);
    }
}

pub fn touch(record: &mut Value) {
    let t = now();
    let obj = record.as_object_mut().expect("record is an object");
    for k in [
        "updatedAt",
        "lastUpdatedAt",
        "lastUpdatedTime",
        "lastModifiedAt",
        "lastModifiedDate",
    ] {
        obj.insert(k.into(), t.clone());
    }
}

fn stamp_created(record: &mut Value) {
    let t = now();
    let obj = record.as_object_mut().expect("record is an object");
    for k in ["createdAt", "createdTime", "creationTime"] {
        obj.insert(k.into(), t.clone());
    }
    touch(record);
}

/// Look up a record of `spec` by any identifier: key, id, name or ARN.
pub fn find<'s>(
    state: &'s RegionState,
    spec: &Spec,
    parent_key: Option<&str>,
    ident: &str,
) -> Option<(String, &'s Value)> {
    let table = state.table(spec.kind)?;
    if let Some(v) = table.get(&table_key(parent_key, ident)) {
        return Some((table_key(parent_key, ident), v));
    }
    table.iter().find_map(|(k, v)| {
        let scoped = match parent_key {
            Some(p) => v.get("__parent").and_then(Value::as_str) == Some(p),
            None => true,
        };
        let hit = ["__id", "__arn", "__key"]
            .iter()
            .any(|f| v.get(*f).and_then(Value::as_str) == Some(ident))
            || (spec.key_by_name && v.get("__name").and_then(Value::as_str) == Some(ident));
        (scoped && hit).then(|| (k.clone(), v))
    })
}

fn not_found(spec: &Spec, ident: &str) -> Fail {
    Fail::not_found(format!("{} {ident} not found", spec.kind.replace('-', " ")))
}

/// Resolve the parent chain for a request; returns the parent's key.
pub fn resolve_parent(
    ctx: &Ctx,
    state: &RegionState,
    spec: &Spec,
) -> Result<Option<(String, Value)>> {
    let Some((pkind, plabel)) = spec.parent else {
        return Ok(None);
    };
    let pspec = spec_for(pkind);
    let grand = resolve_parent(ctx, state, pspec)?;
    let ident = ctx
        .str(plabel)
        .ok_or_else(|| Fail::validation(format!("{plabel} is required")))?;
    find(state, pspec, grand.as_ref().map(|g| g.0.as_str()), ident)
        .map(|(k, v)| Some((k, v.clone())))
        .ok_or_else(|| not_found(pspec, ident))
}

/// Resolve the record a request addresses; returns its key.
pub fn resolve(ctx: &Ctx, state: &RegionState, spec: &Spec) -> Result<(String, Value)> {
    let parent = resolve_parent(ctx, state, spec)?;
    let ident = ctx
        .str(spec.label)
        .ok_or_else(|| Fail::validation(format!("{} is required", spec.label)))?;
    find(state, spec, parent.as_ref().map(|p| p.0.as_str()), ident)
        .map(|(k, v)| (k, v.clone()))
        .ok_or_else(|| not_found(spec, ident))
}

/// Members of the request that describe the resource itself.
fn content(ctx: &Ctx, spec: &Spec) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(input) = ctx.input.as_object() else {
        return out;
    };
    let shape = ctx.op.input.as_ref().and_then(|i| model().shape_ref(i));
    for (k, v) in input {
        if matches!(
            k.as_str(),
            "clientToken" | "tags" | "maxResults" | "nextToken"
        ) {
            continue;
        }
        if let Some(mem) = shape.and_then(|s| s.member(k)) {
            if mem.label || mem.query.is_some() {
                continue;
            }
            if let Some(parent) = spec.parent {
                if k == parent.1 {
                    continue;
                }
            }
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

// ---------------------------------------------------------------------------
// Operations

pub fn create(ctx: &Ctx, state: &mut RegionState, spec: &Spec) -> Result<Value> {
    let parent = resolve_parent(ctx, state, spec)?;
    let parent_key = parent.as_ref().map(|p| p.0.clone());

    if let Some(token) = ctx.str("clientToken") {
        let tk = format!("{}/{token}", ctx.op.name);
        if let Some(key) = state.tokens.get(&tk).cloned() {
            if let Some(rec) = state.get(spec.kind, &key).cloned() {
                return Ok(shape_response(ctx, spec, &rec));
            }
        }
    }

    let name = ctx.str(spec.name_in).map(str::to_string);
    if let Some(n) = &name {
        let clash = state.table(spec.kind).is_some_and(|t| {
            t.values().any(|v| {
                v.get("__name").and_then(Value::as_str) == Some(n)
                    && v.get("__parent").and_then(Value::as_str) == parent_key.as_deref()
            })
        });
        if clash {
            return Err(Fail::conflict(format!(
                "A {} named {n} already exists",
                spec.kind.replace('-', " ")
            )));
        }
    }
    let base = name.clone().unwrap_or_else(|| spec.prefix.to_string());
    let given = match spec.id {
        IdStyle::Given(f) => ctx.str(f),
        _ => None,
    };
    let id = generate_id(spec.id, &base, given);
    let own_key = if spec.key_by_name {
        base.clone()
    } else {
        id.clone()
    };
    let key = table_key(parent_key.as_deref(), &own_key);
    if state.get(spec.kind, &key).is_some() {
        return Err(Fail::conflict(format!(
            "{} {own_key} already exists",
            spec.kind
        )));
    }
    let parent_arn = parent
        .as_ref()
        .and_then(|p| p.1.get("__arn"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let arn = arn_for(spec, ctx.region, ctx.account, &id, &base, parent_arn);

    let mut record = Value::Object(content(ctx, spec));
    {
        let obj = record.as_object_mut().unwrap();
        obj.insert("__key".into(), json!(key));
        obj.insert("__id".into(), json!(id));
        obj.insert("__arn".into(), json!(arn));
        if let Some(n) = &name {
            obj.insert("__name".into(), json!(n));
        }
        if let Some(p) = &parent_key {
            obj.insert("__parent".into(), json!(p));
        }
        obj.insert("__seq".into(), json!(state.next_seq()));
        obj.insert("status".into(), json!(ready_status(spec)));
    }
    stamp_created(&mut record);
    decorate(spec, &mut record, parent.as_ref().map(|p| &p.1));
    if let Some(v) = spec.versioning {
        let first = match v {
            Versioning::Counter(_) => json!("1"),
            Versioning::Uuid(_) => json!(uuid::Uuid::new_v4().to_string()),
        };
        record[v.field()] = first;
    }
    hooks::on_create(ctx, state, spec, &mut record)?;
    if spec.versioning.is_some() {
        snapshot_version(&mut record);
    }

    if let Some(tags) = ctx.input.get("tags").and_then(Value::as_object) {
        let entry = state.tags.entry(arn.clone()).or_default();
        for (k, v) in tags {
            entry.insert(k.clone(), v.as_str().unwrap_or_default().to_string());
        }
    }
    if let Some(token) = ctx.str("clientToken") {
        state
            .tokens
            .insert(format!("{}/{token}", ctx.op.name), key.clone());
    }
    state.table_mut(spec.kind).insert(key, record.clone());
    hooks::after_create(ctx, state, spec, &record)?;

    let mut shown = record.clone();
    shown["status"] = status_for(ctx, spec, "CREATING", &record);
    Ok(shape_response(ctx, spec, &shown))
}

/// Keep a copy of the record's current version under `__versions`.
fn snapshot_version(record: &mut Value) {
    let mut copy = record.clone();
    if let Some(o) = copy.as_object_mut() {
        o.remove("__versions");
    }
    let versions = record
        .as_object_mut()
        .unwrap()
        .entry("__versions")
        .or_insert_with(|| json!([]));
    if let Some(a) = versions.as_array_mut() {
        a.push(copy);
    }
}

pub fn get(ctx: &Ctx, state: &mut RegionState, spec: &Spec) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec)?;
    if let Some(v) = spec.versioning {
        if let Some(want) = ctx.str(v.field()) {
            let hit = record
                .get("__versions")
                .and_then(Value::as_array)
                .and_then(|vs| {
                    vs.iter()
                        .find(|r| r.get(v.field()).and_then(Value::as_str) == Some(want))
                })
                .cloned()
                .ok_or_else(|| Fail::not_found(format!("version {want} not found")))?;
            return Ok(shape_response(ctx, spec, &hit));
        }
    }
    Ok(shape_response(ctx, spec, &record))
}

pub fn update(ctx: &Ctx, state: &mut RegionState, spec: &Spec) -> Result<Value> {
    let (key, mut record) = resolve(ctx, state, spec)?;
    let shape = ctx.op.input.as_ref().and_then(|i| model().shape_ref(i));
    for (k, v) in content(ctx, spec) {
        if k == spec.label || k == spec.name_in && spec.key_by_name {
            continue;
        }
        let target = shape.and_then(|s| s.member(&k)).map(|m| m.target.clone());
        let obj = record.as_object_mut().unwrap();
        match target {
            Some(t) if is_optional_wrapper(&t) => match v.get("optionalValue") {
                Some(inner) if !inner.is_null() => {
                    obj.insert(k, inner.clone());
                }
                _ => {
                    obj.remove(&k);
                }
            },
            _ => {
                obj.insert(k, v);
            }
        }
    }
    hooks::on_update(ctx, state, spec, &mut record)?;
    touch(&mut record);
    if let Some(v) = spec.versioning {
        let next = match v {
            Versioning::Counter(f) => {
                let n: u64 = record
                    .get("__versions")
                    .and_then(Value::as_array)
                    .map(|a| a.len() as u64)
                    .unwrap_or(0)
                    + 1;
                let _ = f;
                json!(n.to_string())
            }
            Versioning::Uuid(_) => json!(uuid::Uuid::new_v4().to_string()),
        };
        record[v.field()] = next;
        snapshot_version(&mut record);
    }
    state.table_mut(spec.kind).insert(key, record.clone());
    let mut shown = record.clone();
    shown["status"] = status_for(ctx, spec, "UPDATING", &record);
    Ok(shape_response(ctx, spec, &shown))
}

/// Remove a record, its descendants and their tags and policies.
pub fn remove_tree(state: &mut RegionState, spec: &Spec, key: &str) -> Option<Value> {
    let record = state.table_mut(spec.kind).remove(key)?;
    for child in children(spec.kind) {
        let keys: Vec<String> = state
            .table(child.kind)
            .map(|t| {
                t.iter()
                    .filter(|(_, v)| v.get("__parent").and_then(Value::as_str) == Some(key))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for k in keys {
            remove_tree(state, child, &k);
        }
    }
    if let Some(arn) = record.get("__arn").and_then(Value::as_str) {
        state.tags.remove(arn);
        state.policies.remove(arn);
    }
    Some(record)
}

pub fn delete(ctx: &Ctx, state: &mut RegionState, spec: &Spec) -> Result<Value> {
    let (key, record) = resolve(ctx, state, spec)?;
    hooks::on_delete(ctx, state, spec, &record)?;
    remove_tree(state, spec, &key);
    let mut shown = record.clone();
    shown["status"] = status_for(ctx, spec, "DELETING", &record);
    Ok(shape_response(ctx, spec, &shown))
}

/// The output member holding a list operation's items and the item shape.
pub fn list_member(op: &Operation) -> Option<(String, String)> {
    let m = model();
    let out = m.shape_ref(op.output.as_ref()?)?;
    out.members.iter().find_map(|mem| {
        let list = m.shape_ref(&mem.target)?;
        let item = list.list_member.as_ref()?;
        matches!(m.kind(item), Kind::Structure).then(|| (mem.wire_name().to_string(), item.clone()))
    })
}

/// Page through `items` with an offset `nextToken`.
pub fn paginate(ctx: &Ctx, items: Vec<Value>) -> Result<(Vec<Value>, Option<String>)> {
    let start = match ctx.str("nextToken") {
        Some(t) => t
            .parse::<usize>()
            .map_err(|_| Fail::validation("The nextToken is not valid"))?,
        None => 0,
    };
    let max = ctx
        .input
        .get("maxResults")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .unwrap_or(100) as usize;
    let end = (start + max).min(items.len());
    let page = items
        .get(start.min(items.len())..end)
        .unwrap_or(&[])
        .to_vec();
    let next = (end < items.len()).then(|| end.to_string());
    Ok((page, next))
}

pub fn list_response(ctx: &Ctx, items: Vec<Value>) -> Result<Value> {
    let (member, item_shape) = list_member(ctx.op)
        .ok_or_else(|| Fail::new("InternalServerException", "list shape not found"))?;
    let (page, next) = paginate(ctx, items)?;
    let shaped: Vec<Value> = page.iter().map(|r| project(&item_shape, r)).collect();
    let mut body = json!({ member: shaped });
    if let Some(n) = next {
        body["nextToken"] = json!(n);
    }
    Ok(ctx.respond(&body))
}

pub fn list(ctx: &Ctx, state: &mut RegionState, spec: &Spec) -> Result<Value> {
    let parent = resolve_parent(ctx, state, spec)?;
    let parent_key = parent.map(|p| p.0);
    let shape = ctx.op.input.as_ref().and_then(|i| model().shape_ref(i));
    let filters: Vec<(String, Value)> = ctx
        .input
        .as_object()
        .map(|o| {
            o.iter()
                .filter(|(k, v)| {
                    v.is_string()
                        && !matches!(k.as_str(), "nextToken" | "maxResults")
                        && !shape.and_then(|s| s.member(k)).is_some_and(|m| m.label)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mut items: Vec<Value> = state
        .table(spec.kind)
        .map(|t| {
            t.values()
                .filter(|v| v.get("__parent").and_then(Value::as_str) == parent_key.as_deref())
                .filter(|v| {
                    filters
                        .iter()
                        .all(|(k, want)| v.get(k).is_none_or(|have| have == want))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    items.sort_by_key(|v| v.get("__seq").and_then(Value::as_u64).unwrap_or(0));
    list_response(ctx, items)
}

/// Run a generic operation.
pub fn run(ctx: &Ctx, state: &mut RegionState) -> Option<Result<Value>> {
    let (spec, role) = kinds::role_of(&ctx.op.name)?;
    Some(match role {
        "create" => create(ctx, state, spec),
        "get" => get(ctx, state, spec),
        "update" => update(ctx, state, spec),
        "delete" => delete(ctx, state, spec),
        _ => list(ctx, state, spec),
    })
}
