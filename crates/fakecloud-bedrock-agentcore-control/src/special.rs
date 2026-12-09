//! Operations that are not plain CRUD on one kind: tags, resource policies,
//! the token vault, version histories, dataset examples, registry approval
//! and the gateway, payment and policy-generation actions.

use serde_json::{json, Value};

use crate::engine::{self, find, list_response, resolve, touch, Ctx, Fail, Result};
use crate::kinds::{generate_id, spec_for, specs};
use crate::project::now;
use crate::state::RegionState;

/// The operations `run` handles.
#[cfg_attr(not(test), allow(dead_code))]
pub const OPERATIONS: &[&str] = &[
    "TagResource",
    "UntagResource",
    "ListTagsForResource",
    "PutResourcePolicy",
    "GetResourcePolicy",
    "DeleteResourcePolicy",
    "GetTokenVault",
    "SetTokenVaultCMK",
    "ResetTokenVaultKeyMaterial",
    "ListAgentRuntimeVersions",
    "ListAgentRuntimeVersionsByCapacityProvider",
    "ListHarnessVersions",
    "ListConfigurationBundleVersions",
    "GetConfigurationBundleVersion",
    "ListDatasetVersions",
    "CreateDatasetVersion",
    "AddDatasetExamples",
    "UpdateDatasetExamples",
    "DeleteDatasetExamples",
    "ListDatasetExamples",
    "SubmitRegistryRecordForApproval",
    "UpdateRegistryRecordStatus",
    "BatchPutGatewayRateLimits",
    "SynchronizeGatewayTargets",
    "RotatePaymentConnectorCredentials",
    "ListPolicyGenerationAssets",
];

pub fn run(ctx: &Ctx, state: &mut RegionState) -> Option<Result<Value>> {
    Some(match ctx.op.name.as_str() {
        "TagResource" => tag(ctx, state),
        "UntagResource" => untag(ctx, state),
        "ListTagsForResource" => list_tags(ctx, state),
        "PutResourcePolicy" => put_policy(ctx, state),
        "GetResourcePolicy" => get_policy(ctx, state),
        "DeleteResourcePolicy" => delete_policy(ctx, state),
        "GetTokenVault" => token_vault(ctx, state, None),
        "SetTokenVaultCMK" => token_vault(ctx, state, Some("set")),
        "ResetTokenVaultKeyMaterial" => token_vault(ctx, state, Some("reset")),
        "ListAgentRuntimeVersions" => versions(ctx, state, "runtime"),
        "ListHarnessVersions" => versions(ctx, state, "harness"),
        "ListConfigurationBundleVersions" => bundle_versions(ctx, state),
        "ListAgentRuntimeVersionsByCapacityProvider" => versions_by_capacity_provider(ctx, state),
        "GetConfigurationBundleVersion" => get_bundle_version(ctx, state),
        "ListDatasetVersions" => dataset_versions(ctx, state),
        "CreateDatasetVersion" => create_dataset_version(ctx, state),
        "AddDatasetExamples" => add_examples(ctx, state),
        "UpdateDatasetExamples" => update_examples(ctx, state),
        "DeleteDatasetExamples" => delete_examples(ctx, state),
        "ListDatasetExamples" => list_examples(ctx, state),
        "SubmitRegistryRecordForApproval" => submit_record(ctx, state),
        "UpdateRegistryRecordStatus" => record_status(ctx, state),
        "BatchPutGatewayRateLimits" => batch_rate_limits(ctx, state),
        "SynchronizeGatewayTargets" => sync_targets(ctx, state),
        "RotatePaymentConnectorCredentials" => rotate(ctx, state),
        "ListPolicyGenerationAssets" => generation_assets(ctx, state),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Tags and resource policies

/// Whether any resource in this region has `arn`.
fn arn_exists(state: &RegionState, arn: &str) -> bool {
    specs().iter().any(|s| {
        state.table(s.kind).is_some_and(|t| {
            t.values()
                .any(|v| v.get("__arn").and_then(Value::as_str) == Some(arn))
        })
    })
}

fn require_arn<'a>(ctx: &'a Ctx, state: &RegionState) -> Result<&'a str> {
    let arn = ctx.str("resourceArn").unwrap_or_default();
    if arn_exists(state, arn) {
        Ok(arn)
    } else {
        Err(Fail::not_found(format!("Resource {arn} not found")))
    }
}

fn tag(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let arn = require_arn(ctx, state)?.to_string();
    let entry = state.tags.entry(arn).or_default();
    for (k, v) in ctx
        .input
        .get("tags")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        entry.insert(k.clone(), v.as_str().unwrap_or_default().to_string());
    }
    if entry.len() > 50 {
        return Err(Fail::validation("A resource can have at most 50 tags"));
    }
    Ok(json!({}))
}

fn untag(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let arn = require_arn(ctx, state)?.to_string();
    if let Some(entry) = state.tags.get_mut(&arn) {
        for k in ctx
            .input
            .get("tagKeys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(k) = k.as_str() {
                entry.remove(k);
            }
        }
    }
    Ok(json!({}))
}

fn list_tags(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let arn = require_arn(ctx, state)?;
    let tags = state.tags.get(arn).cloned().unwrap_or_default();
    Ok(ctx.respond(&json!({ "tags": tags })))
}

fn put_policy(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let arn = require_arn(ctx, state)?.to_string();
    let policy = ctx.str("policy").unwrap_or_default().to_string();
    if serde_json::from_str::<Value>(&policy).map_or(true, |v| !v.is_object()) {
        return Err(Fail::validation(
            "The policy is not a valid JSON policy document",
        ));
    }
    state.policies.insert(arn, policy.clone());
    Ok(ctx.respond(&json!({ "policy": policy })))
}

fn get_policy(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let arn = require_arn(ctx, state)?;
    let policy = state
        .policies
        .get(arn)
        .ok_or_else(|| Fail::not_found(format!("No resource policy is attached to {arn}")))?;
    Ok(ctx.respond(&json!({ "policy": policy })))
}

fn delete_policy(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let arn = require_arn(ctx, state)?.to_string();
    state
        .policies
        .remove(&arn)
        .ok_or_else(|| Fail::not_found(format!("No resource policy is attached to {arn}")))?;
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Token vault

fn token_vault(ctx: &Ctx, state: &mut RegionState, action: Option<&str>) -> Result<Value> {
    let id = ctx.str("tokenVaultId").unwrap_or("default").to_string();
    let table = state.table_mut("token-vault");
    if !table.contains_key(&id) {
        if id != "default" {
            return Err(Fail::not_found(format!("Token vault {id} not found")));
        }
        table.insert(
            id.clone(),
            json!({"tokenVaultId": id, "kmsConfiguration": {"keyType": "ServiceManagedKey"},
                   "lastModifiedDate": now()}),
        );
    }
    let vault = table.get_mut(&id).expect("just inserted");
    match action {
        Some("set") => {
            let kms = ctx
                .input
                .get("kmsConfiguration")
                .cloned()
                .unwrap_or(Value::Null);
            let customer = kms.get("keyType").and_then(Value::as_str) == Some("CustomerManagedKey");
            if customer && kms.get("kmsKeyArn").and_then(Value::as_str).is_none() {
                return Err(Fail::validation(
                    "kmsKeyArn is required when keyType is CustomerManagedKey",
                ));
            }
            vault["kmsConfiguration"] = kms;
            vault["lastModifiedDate"] = now();
        }
        Some(_) => vault["lastModifiedDate"] = now(),
        None => {}
    }
    Ok(ctx.respond(vault))
}

// ---------------------------------------------------------------------------
// Version histories

fn history(record: &Value) -> Vec<Value> {
    record
        .get("__versions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// Newest first, as the service lists versions.
fn versions(ctx: &Ctx, state: &mut RegionState, kind: &str) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec_for(kind))?;
    let mut items = history(&record);
    items.reverse();
    list_response(ctx, items)
}

fn bundle_versions(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec_for("configuration-bundle"))?;
    let filter = ctx.input.get("filter").cloned().unwrap_or(Value::Null);
    let branch = |v: &Value| {
        v.get("lineageMetadata")
            .and_then(|l| l.get("branchName"))
            .and_then(Value::as_str)
            .unwrap_or("main")
            .to_string()
    };
    let mut items: Vec<Value> = history(&record)
        .into_iter()
        .filter(|v| {
            filter
                .get("branchName")
                .and_then(Value::as_str)
                .is_none_or(|b| branch(v) == b)
        })
        .filter(|v| {
            filter
                .get("createdByName")
                .and_then(Value::as_str)
                .is_none_or(|n| {
                    v.get("lineageMetadata")
                        .and_then(|l| l.get("createdBy"))
                        .and_then(|c| c.get("name"))
                        .and_then(Value::as_str)
                        == Some(n)
                })
        })
        .collect();
    items.reverse();
    if filter.get("latestPerBranch").and_then(Value::as_bool) == Some(true) {
        let mut seen = std::collections::HashSet::new();
        items.retain(|v| seen.insert(branch(v)));
    }
    list_response(ctx, items)
}

fn get_bundle_version(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec_for("configuration-bundle"))?;
    let want = ctx.str("versionId").unwrap_or_default();
    let version = history(&record)
        .into_iter()
        .find(|v| v.get("versionId").and_then(Value::as_str) == Some(want))
        .ok_or_else(|| Fail::not_found(format!("Configuration bundle version {want} not found")))?;
    Ok(ctx.respond(&version))
}

fn versions_by_capacity_provider(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (_, cp) = resolve(ctx, state, spec_for("capacity-provider"))?;
    let arn = cp["__arn"].as_str().unwrap_or_default().to_string();
    let mut items: Vec<Value> = state
        .table("runtime")
        .into_iter()
        .flat_map(|t| t.values())
        .flat_map(history)
        .filter(|v| {
            v.get("capacityProviderConfiguration")
                .and_then(|c| c.get("capacityProviderArn"))
                .and_then(Value::as_str)
                == Some(arn.as_str())
        })
        .collect();
    items.sort_by_key(|v| v.get("__seq").and_then(Value::as_u64).unwrap_or(0));
    list_response(ctx, items)
}

// ---------------------------------------------------------------------------
// Datasets

fn example_counts(examples: &[Value]) -> Value {
    let has = |k: &str| examples.iter().filter(|e| e.get(k).is_some()).count();
    json!({"turns": has("turns"), "input": has("input"), "actorProfile": has("actorProfile")})
}

fn dataset_view(record: &Value) -> Value {
    let mut v = record.clone();
    let examples = record
        .get("__examples")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    v["exampleCount"] = json!(examples.len());
    v["exampleCountByField"] = example_counts(&examples);
    v
}

fn with_dataset<F>(ctx: &Ctx, state: &mut RegionState, f: F) -> Result<Value>
where
    F: FnOnce(&mut Vec<Value>, &mut Value) -> Result<Value>,
{
    let spec = spec_for("dataset");
    let (key, mut record) = resolve(ctx, state, spec)?;
    let mut examples = record
        .get("__examples")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut extra = f(&mut examples, &mut record)?;
    record["__examples"] = Value::Array(examples);
    touch(&mut record);
    state.table_mut(spec.kind).insert(key, record.clone());
    let mut view = dataset_view(&record);
    view["status"] = json!("UPDATING");
    if let (Some(e), Some(v)) = (extra.as_object_mut(), view.as_object_mut()) {
        v.append(e);
    }
    Ok(ctx.respond(&view))
}

fn example_id(e: &Value) -> Option<&str> {
    e.get("exampleId").and_then(Value::as_str)
}

fn add_examples(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let source = ctx.input.get("source").cloned().unwrap_or(Value::Null);
    let Some(new) = source
        .get("inlineExamples")
        .and_then(|i| i.get("examples"))
        .and_then(Value::as_array)
        .cloned()
    else {
        return Err(Fail::validation(
            "Only inlineExamples sources are supported by this emulator; s3Source is not",
        ));
    };
    with_dataset(ctx, state, |examples, _| {
        let mut ids = Vec::new();
        for mut e in new {
            if !e.is_object() {
                return Err(Fail::validation("Each example must be a JSON object"));
            }
            let id = example_id(&e)
                .map(str::to_string)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            e["exampleId"] = json!(id);
            examples.retain(|x| example_id(x) != Some(id.as_str()));
            examples.push(e);
            ids.push(id);
        }
        Ok(json!({"addedCount": ids.len(), "exampleIds": ids}))
    })
}

fn update_examples(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let changes = ctx
        .input
        .get("examples")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    with_dataset(ctx, state, |examples, _| {
        let mut n = 0;
        for c in changes {
            let id = example_id(&c)
                .ok_or_else(|| Fail::validation("Each example to update needs an exampleId"))?
                .to_string();
            let slot = examples
                .iter_mut()
                .find(|e| example_id(e) == Some(id.as_str()))
                .ok_or_else(|| Fail::not_found(format!("Example {id} not found")))?;
            *slot = c;
            n += 1;
        }
        Ok(json!({"updatedCount": n}))
    })
}

fn delete_examples(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let ids: Vec<String> = ctx
        .input
        .get("exampleIds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    with_dataset(ctx, state, |examples, _| {
        let before = examples.len();
        examples.retain(|e| !example_id(e).is_some_and(|id| ids.iter().any(|x| x == id)));
        Ok(json!({"deletedCount": before - examples.len()}))
    })
}

fn has_field(e: &Value, field: &str) -> bool {
    let key = match field {
        "TURNS" => "turns",
        "INPUT" => "input",
        _ => "actorProfile",
    };
    e.get(key).is_some()
}

fn list_examples(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec_for("dataset"))?;
    let version = ctx.str("datasetVersion").unwrap_or("DRAFT").to_string();
    let examples = if version == "DRAFT" {
        record.get("__examples").cloned()
    } else {
        record
            .get("__dataset_versions")
            .and_then(Value::as_array)
            .and_then(|vs| {
                vs.iter()
                    .find(|v| v.get("datasetVersion").and_then(Value::as_str) == Some(&version))
            })
            .and_then(|v| v.get("__examples").cloned())
    }
    .ok_or_else(|| Fail::not_found(format!("Dataset version {version} not found")))?;
    let fields: Vec<String> = ctx
        .input
        .pointer("/filter/exampleFields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|c| {
            c.get("anyOf")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let items: Vec<Value> = examples
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| fields.is_empty() || fields.iter().any(|f| has_field(e, f)))
        .collect();
    let (page, next) = engine::paginate(ctx, items)?;
    let mut body = json!({
        "datasetArn": record["__arn"], "datasetId": record["__id"],
        "datasetVersion": version, "examples": page,
    });
    if let Some(n) = next {
        body["nextToken"] = json!(n);
    }
    Ok(ctx.respond(&body))
}

fn create_dataset_version(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let spec = spec_for("dataset");
    let (key, mut record) = resolve(ctx, state, spec)?;
    let mut published = record
        .get("__dataset_versions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let examples = record
        .get("__examples")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let number = (published.len() + 1).to_string();
    published.push(json!({
        "datasetVersion": number,
        "exampleCount": examples.len(),
        "exampleCountByField": example_counts(&examples),
        "createdAt": now(),
        "__examples": examples,
    }));
    record["__dataset_versions"] = Value::Array(published);
    touch(&mut record);
    state.table_mut(spec.kind).insert(key, record.clone());
    let mut view = record.clone();
    view["datasetVersion"] = json!(number);
    view["status"] = json!("CREATING");
    view["createdAt"] = now();
    Ok(ctx.respond(&view))
}

fn dataset_versions(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec_for("dataset"))?;
    let draft = dataset_view(&record);
    let mut items = vec![json!({
        "datasetVersion": "DRAFT",
        "exampleCount": draft["exampleCount"],
        "exampleCountByField": draft["exampleCountByField"],
        "createdAt": record["createdAt"],
    })];
    items.extend(
        record
            .get("__dataset_versions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    );
    let conditions = ctx
        .input
        .pointer("/filter/exampleCountByField")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    items.retain(|v| {
        conditions.iter().all(|c| {
            let fields: Vec<&str> = c
                .get("anyOf")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_else(|| vec!["TURNS", "INPUT", "ACTOR_PROFILE"]);
            let min = c.get("min").and_then(Value::as_u64).unwrap_or(0);
            let max = c.get("max").and_then(Value::as_u64).unwrap_or(u64::MAX);
            fields.iter().any(|f| {
                let key = match *f {
                    "TURNS" => "turns",
                    "INPUT" => "input",
                    _ => "actorProfile",
                };
                let n = v
                    .pointer(&format!("/exampleCountByField/{key}"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                (min..=max).contains(&n)
            })
        })
    });
    list_response(ctx, items)
}

// ---------------------------------------------------------------------------
// Registry records

fn save_record(state: &mut RegionState, key: String, mut record: Value) -> Value {
    touch(&mut record);
    state
        .table_mut("registry-record")
        .insert(key, record.clone());
    record
}

fn submit_record(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (key, mut record) = resolve(ctx, state, spec_for("registry-record"))?;
    let status = record
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("DRAFT");
    if status != "DRAFT" && status != "REJECTED" {
        return Err(Fail::conflict(format!(
            "Only DRAFT or REJECTED records can be submitted; this record is {status}"
        )));
    }
    let parent = record["__parent"].as_str().unwrap_or_default().to_string();
    let auto = state
        .get("registry", &parent)
        .and_then(|r| r.pointer("/approvalConfiguration/autoApproval"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    record["status"] = json!(if auto { "APPROVED" } else { "PENDING_APPROVAL" });
    let record = save_record(state, key, record);
    Ok(ctx.respond(&record))
}

fn record_status(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (key, mut record) = resolve(ctx, state, spec_for("registry-record"))?;
    record["status"] = ctx.input["status"].clone();
    record["statusReason"] = ctx.input["statusReason"].clone();
    let record = save_record(state, key, record);
    Ok(ctx.respond(&record))
}

// ---------------------------------------------------------------------------
// Gateways, payments and policy generations

fn batch_rate_limits(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let spec = spec_for("gateway-rate-limit");
    let (gateway_key, gateway) = resolve(ctx, state, spec_for("gateway"))?;
    let entries = ctx
        .input
        .get("rateLimits")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for entry in entries {
        let id = generate_id(
            spec.id,
            "",
            entry.get("rateLimitId").and_then(Value::as_str),
        );
        let existing = find(state, spec, Some(&gateway_key), &id).map(|(k, v)| (k, v.clone()));
        let (key, mut record) = match existing {
            Some((k, v)) => (k, v),
            None => {
                let key = format!("{gateway_key}/{id}");
                let parent_arn = gateway["__arn"].as_str().unwrap_or_default();
                let mut r = json!({
                    "__key": key, "__id": id, "__parent": gateway_key,
                    "__arn": engine::arn_for(spec, ctx.region, ctx.account, &id, &id, parent_arn),
                    "__seq": state.next_seq(), "createdAt": now(),
                    "status": engine::ready_status(spec),
                });
                engine::decorate(spec, &mut r, Some(&gateway));
                (key, r)
            }
        };
        for (k, v) in entry.as_object().into_iter().flatten() {
            record[k.as_str()] = v.clone();
        }
        touch(&mut record);
        state.table_mut(spec.kind).insert(key, record.clone());
        out.push(record);
    }
    Ok(ctx.respond(&json!({ "rateLimits": out })))
}

fn sync_targets(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let spec = spec_for("gateway-target");
    let (gateway_key, _) = resolve(ctx, state, spec_for("gateway"))?;
    let ids: Vec<String> = ctx
        .input
        .get("targetIdList")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let mut out = Vec::new();
    for id in ids {
        let (key, mut record) = find(state, spec, Some(&gateway_key), &id)
            .map(|(k, v)| (k, v.clone()))
            .ok_or_else(|| Fail::not_found(format!("Gateway target {id} not found")))?;
        record["lastSynchronizedAt"] = now();
        touch(&mut record);
        state.table_mut(spec.kind).insert(key, record.clone());
        record["status"] = json!("SYNCHRONIZING");
        out.push(record);
    }
    Ok(ctx.respond(&json!({ "targets": out })))
}

fn rotate(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let spec = spec_for("payment-connector");
    let (key, mut record) = resolve(ctx, state, spec)?;
    record["lastRotatedSecrets"] = ctx.input["credentialsToRotate"].clone();
    touch(&mut record);
    state.table_mut(spec.kind).insert(key, record.clone());
    record["status"] = json!("UPDATING");
    Ok(ctx.respond(&record))
}

fn generation_assets(ctx: &Ctx, state: &mut RegionState) -> Result<Value> {
    let (_, record) = resolve(ctx, state, spec_for("policy-generation"))?;
    let items = record
        .get("__assets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    list_response(ctx, items)
}
