//! Per-kind behaviour on top of the generic engine: defaults the service
//! fills in, derived fields, and the resources a create brings with it.

use serde_json::{json, Map, Value};

use crate::engine::{arn_for, decorate, find, ready_status, touch, Ctx, Fail, Result};
use crate::kinds::{random_alnum, spec_for, Spec};
use crate::model::model;
use crate::project::{now, project};
use crate::state::RegionState;

const NS: &str = "com.amazonaws.bedrockagentcorecontrol#";

fn obj(v: &mut Value) -> &mut Map<String, Value> {
    v.as_object_mut().expect("record is an object")
}

fn set_default(record: &mut Value, key: &str, value: Value) {
    let o = obj(record);
    if o.get(key).is_none_or(Value::is_null) {
        o.insert(key.into(), value);
    }
}

fn workload_identity_arn(ctx: &Ctx, name: &str) -> String {
    format!(
        "arn:aws:bedrock-agentcore:{}:{}:workload-identity-directory/default/workload-identity/{name}",
        ctx.region, ctx.account
    )
}

pub fn secret_arn(ctx: &Ctx, kind: &str, name: &str) -> String {
    format!(
        "arn:aws:secretsmanager:{}:{}:secret:bedrock-agentcore-identity!default/{kind}/{name}-{}",
        ctx.region,
        ctx.account,
        random_alnum(6)
    )
}

/// Replace empty `secretArn` values the projection left with real ARNs.
fn fill_secret_arns(ctx: &Ctx, value: &mut Value, kind: &str, name: &str) {
    match value {
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                if k == "secretArn" && v.as_str().is_some_and(str::is_empty) {
                    *v = json!(secret_arn(ctx, kind, name));
                } else {
                    fill_secret_arns(ctx, v, kind, name);
                }
            }
        }
        Value::Array(a) => a
            .iter_mut()
            .for_each(|v| fill_secret_arns(ctx, v, kind, name)),
        _ => {}
    }
}

/// Well-known OAuth2 authorization servers, by provider config key.
fn oauth_discovery(config_key: &str) -> Option<Value> {
    let meta = |issuer: &str, auth: &str, token: &str| {
        json!({"authorizationServerMetadata": {
            "issuer": issuer, "authorizationEndpoint": auth, "tokenEndpoint": token}})
    };
    Some(match config_key {
        "googleOauth2ProviderConfig" => {
            json!({"discoveryUrl": "https://accounts.google.com/.well-known/openid-configuration"})
        }
        "githubOauth2ProviderConfig" => meta(
            "https://github.com",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
        ),
        "slackOauth2ProviderConfig" => meta(
            "https://slack.com",
            "https://slack.com/oauth/v2/authorize",
            "https://slack.com/api/oauth.v2.access",
        ),
        "salesforceOauth2ProviderConfig" => json!({
            "discoveryUrl": "https://login.salesforce.com/.well-known/openid-configuration"}),
        "microsoftOauth2ProviderConfig" => json!({
            "discoveryUrl": "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"}),
        "atlassianOauth2ProviderConfig" => meta(
            "https://auth.atlassian.com",
            "https://auth.atlassian.com/authorize",
            "https://auth.atlassian.com/oauth/token",
        ),
        "linkedinOauth2ProviderConfig" => json!({
            "discoveryUrl": "https://www.linkedin.com/oauth/.well-known/openid-configuration"}),
        _ => return None,
    })
}

/// Turn a credential provider's `*Input` configuration into the `*Output`
/// form the service returns: secrets become Secrets Manager ARNs and are
/// never stored.
fn credential_config(ctx: &Ctx, record: &mut Value, kind: &str) {
    let name = record
        .get("__name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let pairs = [
        (
            "oauth2ProviderConfigInput",
            "oauth2ProviderConfigOutput",
            "Oauth2ProviderConfigOutput",
        ),
        (
            "providerConfigurationInput",
            "providerConfigurationOutput",
            "PaymentProviderConfigurationOutput",
        ),
    ];
    for (input_key, output_key, output_shape) in pairs {
        let Some(input) = obj(record).remove(input_key) else {
            continue;
        };
        let mut out = project(&format!("{NS}{output_shape}"), &input);
        if let Some((config_key, cfg)) = out.as_object_mut().and_then(|o| o.iter_mut().next()) {
            let given = input
                .get(config_key.as_str())
                .and_then(|c| c.get("oauthDiscovery"));
            if given.is_none() {
                if let (Some(d), Some(c)) = (oauth_discovery(config_key), cfg.as_object_mut()) {
                    if c.contains_key("oauthDiscovery") {
                        c.insert("oauthDiscovery".into(), d);
                    }
                }
            }
        }
        fill_secret_arns(ctx, &mut out, kind, &name);
        obj(record).insert(output_key.into(), out);
    }
    if obj(record).remove("apiKey").is_some() || kind == "apikey" {
        let source = record
            .get("apiKeySecretSource")
            .and_then(Value::as_str)
            .unwrap_or("MANAGED")
            .to_string();
        if source == "EXTERNAL" {
            if let Some(arn) = record
                .get("apiKeySecretConfig")
                .and_then(|c| c.get("secretArn"))
                .cloned()
            {
                obj(record).insert("apiKeySecretArn".into(), json!({"secretArn": arn}));
            }
        }
        if record.get("apiKeySecretArn").is_none() {
            obj(record).insert(
                "apiKeySecretArn".into(),
                json!({"secretArn": secret_arn(ctx, kind, &name)}),
            );
        }
        set_default(record, "apiKeySecretSource", json!(source));
    }
    if kind == "oauth2" {
        if record.get("clientSecretArn").is_none() {
            obj(record).insert(
                "clientSecretArn".into(),
                json!({"secretArn": secret_arn(ctx, kind, &name)}),
            );
        }
        set_default(record, "clientSecretSource", json!("MANAGED"));
        set_default(
            record,
            "callbackUrl",
            json!(format!(
                "https://bedrock-agentcore.{}.amazonaws.com/identities/oauth2/callback",
                ctx.region
            )),
        );
    }
}

fn strategy_type(union_key: &str) -> &'static str {
    match union_key {
        "semanticMemoryStrategy" => "SEMANTIC",
        "summaryMemoryStrategy" => "SUMMARIZATION",
        "userPreferenceMemoryStrategy" => "USER_PREFERENCE",
        "episodicMemoryStrategy" => "EPISODIC",
        _ => "CUSTOM",
    }
}

fn default_namespace(kind: &str) -> &'static str {
    match kind {
        "SUMMARIZATION" => "/strategies/{memoryStrategyId}/actors/{actorId}/sessions/{sessionId}",
        _ => "/strategies/{memoryStrategyId}/actors/{actorId}",
    }
}

/// Build a stored memory strategy from one `MemoryStrategyInput` union.
fn memory_strategy(input: &Value) -> Option<Value> {
    let (key, body) = input.as_object()?.iter().next()?;
    let kind = strategy_type(key);
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("strategy");
    let id = format!(
        "{}-{}",
        name.chars().take(48).collect::<String>(),
        random_alnum(10)
    );
    let mut s = body.clone();
    let o = s.as_object_mut()?;
    o.insert("strategyId".into(), json!(id));
    o.insert("type".into(), json!(kind));
    o.insert("status".into(), json!("ACTIVE"));
    o.insert("createdAt".into(), now());
    o.insert("updatedAt".into(), now());
    let ns = o
        .get("namespaces")
        .or_else(|| o.get("namespaceTemplates"))
        .cloned()
        .unwrap_or_else(|| json!([default_namespace(kind)]));
    o.insert("namespaces".into(), ns.clone());
    o.entry("namespaceTemplates").or_insert(ns);
    if let Some(cfg) = o.remove("customConfiguration") {
        o.insert(
            "configuration".into(),
            json!({"type": kind, "customConfiguration": cfg}),
        );
    }
    Some(s)
}

fn strategy_id(s: &Value) -> Option<&str> {
    s.get("strategyId").and_then(Value::as_str)
}

fn update_memory(record: &mut Value) -> Result<()> {
    let Some(change) = obj(record).remove("memoryStrategies") else {
        return Ok(());
    };
    let mut strategies = record
        .get("strategies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for d in change
        .get("deleteMemoryStrategies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = d
            .get("memoryStrategyId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let before = strategies.len();
        strategies.retain(|s| strategy_id(s) != Some(id));
        if before == strategies.len() {
            return Err(Fail::validation(format!("Memory strategy {id} not found")));
        }
    }
    for m in change
        .get("modifyMemoryStrategies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = m
            .get("memoryStrategyId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let s = strategies
            .iter_mut()
            .find(|s| strategy_id(s) == Some(id))
            .ok_or_else(|| Fail::validation(format!("Memory strategy {id} not found")))?;
        for (k, v) in m.as_object().into_iter().flatten() {
            if k != "memoryStrategyId" {
                s[k.as_str()] = v.clone();
            }
        }
        s["updatedAt"] = now();
    }
    for a in change
        .get("addMemoryStrategies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        strategies.extend(memory_strategy(a));
    }
    obj(record).insert("strategies".into(), Value::Array(strategies));
    Ok(())
}

pub fn on_create(
    ctx: &Ctx,
    state: &mut RegionState,
    spec: &Spec,
    record: &mut Value,
) -> Result<()> {
    let id = record["__id"].as_str().unwrap_or_default().to_string();
    let name = record
        .get("__name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    match spec.kind {
        "runtime" => {
            set_default(
                record,
                "lifecycleConfiguration",
                json!({"idleRuntimeSessionTimeout": 900, "maxLifetime": 28800}),
            );
            set_default(
                record,
                "networkConfiguration",
                json!({"networkMode": "PUBLIC"}),
            );
            set_default(
                record,
                "workloadIdentityDetails",
                json!({"workloadIdentityArn": workload_identity_arn(ctx, &id)}),
            );
        }
        "runtime-endpoint" => {
            let parent = record["__parent"].as_str().unwrap_or_default().to_string();
            let current = state
                .get("runtime", &parent)
                .and_then(|r| r.get("agentRuntimeVersion"))
                .cloned()
                .unwrap_or(json!("1"));
            let version = record
                .get("agentRuntimeVersion")
                .cloned()
                .unwrap_or(current);
            let available = state
                .get("runtime", &parent)
                .and_then(|r| r.get("__versions"))
                .and_then(Value::as_array)
                .is_some_and(|vs| {
                    vs.iter()
                        .any(|v| v.get("agentRuntimeVersion") == Some(&version))
                });
            if !available {
                return Err(Fail::validation(format!(
                    "Agent runtime version {} does not exist",
                    version.as_str().unwrap_or_default()
                )));
            }
            obj(record).insert("liveVersion".into(), version.clone());
            obj(record).insert("targetVersion".into(), version);
        }
        "browser" | "code-interpreter" => {
            obj(record).insert("type".into(), json!("CUSTOM"));
        }
        "consent-portal" => {
            set_default(
                record,
                "portalUrl",
                json!(format!(
                    "https://{id}.consent-portal.bedrock-agentcore.{}.amazonaws.com",
                    ctx.region
                )),
            );
        }
        "configuration-bundle" => {
            let lineage = json!({
                "parentVersionIds": [],
                "branchName": record.get("branchName").cloned().unwrap_or(json!("main")),
                "createdBy": record.get("createdBy").cloned().unwrap_or(Value::Null),
                "commitMessage": record.get("commitMessage").cloned().unwrap_or(Value::Null),
            });
            obj(record).insert("lineageMetadata".into(), lineage);
            obj(record).insert("versionCreatedAt".into(), now());
        }
        "dataset" => {
            obj(record).insert("datasetVersion".into(), json!("DRAFT"));
            obj(record).insert("draftStatus".into(), json!("ACTIVE"));
            obj(record).insert("exampleCount".into(), json!(0));
            obj(record).insert("__examples".into(), json!([]));
        }
        "evaluator" => {
            obj(record).insert("evaluatorType".into(), json!("Custom"));
            set_default(record, "provider", json!("Custom"));
            set_default(record, "lockedForModification", json!(false));
        }
        "gateway" => {
            set_default(record, "protocolType", json!("MCP"));
            obj(record).insert(
                "gatewayUrl".into(),
                json!(format!(
                    "https://{id}.gateway.bedrock-agentcore.{}.amazonaws.com/mcp",
                    ctx.region
                )),
            );
            obj(record).insert(
                "workloadIdentityDetails".into(),
                json!({"workloadIdentityArn": workload_identity_arn(ctx, &id)}),
            );
        }
        "gateway-target" => {
            if record.get("__name").is_none() {
                let n = format!("target-{}", id.to_lowercase());
                obj(record).insert("__name".into(), json!(n));
                obj(record).insert("name".into(), json!(n));
                obj(record).insert("targetName".into(), json!(n));
            }
            set_default(record, "credentialProviderConfigurations", json!([]));
            obj(record).insert("lastSynchronizedAt".into(), now());
        }
        "harness" => harness_environment(ctx, record, &id, &name),
        "memory" => {
            let strategies: Vec<Value> = record
                .get("memoryStrategies")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(memory_strategy)
                .collect();
            obj(record).remove("memoryStrategies");
            obj(record).insert("strategies".into(), Value::Array(strategies));
        }
        "oauth2-credential-provider" => credential_config(ctx, record, "oauth2"),
        "apikey-credential-provider" => credential_config(ctx, record, "apikey"),
        "payment-credential-provider" => credential_config(ctx, record, "payment"),
        "online-evaluation-config" => {
            let on = record
                .get("enableOnCreate")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            obj(record).insert(
                "executionStatus".into(),
                json!(if on { "ENABLED" } else { "DISABLED" }),
            );
        }
        "policy-generation" => {
            obj(record).insert("status".into(), json!("GENERATED"));
            obj(record).insert("statusReasons".into(), json!([]));
            let text = record
                .get("content")
                .and_then(|c| c.get("rawText"))
                .and_then(Value::as_str)
                .unwrap_or("policy")
                .to_string();
            let asset = json!({
                "policyGenerationAssetId": format!("asset-{}", crate::kinds::random_lower(10)),
                "rawTextFragment": text,
                "findings": [{"type": "VALID", "description": "The statement was translated into a policy."}],
            });
            obj(record).insert("__assets".into(), json!([asset]));
        }
        "registry-record" => {
            obj(record).insert("status".into(), json!("DRAFT"));
            set_default(record, "recordVersion", json!("1"));
        }
        _ => {}
    }
    Ok(())
}

fn harness_environment(ctx: &Ctx, record: &mut Value, id: &str, name: &str) {
    let requested = record
        .get("environment")
        .and_then(|e| e.get("agentCoreRuntimeEnvironment"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let runtime_name = format!("harness_{}", name.chars().take(39).collect::<String>());
    let runtime_id = format!("{runtime_name}-{}", random_alnum(10));
    let mut env = requested.as_object().cloned().unwrap_or_default();
    env.insert(
        "agentRuntimeArn".into(),
        json!(format!(
            "arn:aws:bedrock-agentcore:{}:{}:runtime/{runtime_id}",
            ctx.region, ctx.account
        )),
    );
    env.insert("agentRuntimeName".into(), json!(runtime_name));
    env.insert("agentRuntimeId".into(), json!(runtime_id));
    env.entry("lifecycleConfiguration")
        .or_insert_with(|| json!({"idleRuntimeSessionTimeout": 900, "maxLifetime": 28800}));
    env.entry("networkConfiguration")
        .or_insert_with(|| json!({"networkMode": "PUBLIC"}));
    obj(record).insert(
        "environment".into(),
        json!({"agentCoreRuntimeEnvironment": Value::Object(env)}),
    );
    for (k, v) in [
        ("systemPrompt", json!([])),
        ("tools", json!([])),
        ("skills", json!([])),
        ("allowedTools", json!(["*"])),
        ("truncation", json!({"strategy": "sliding_window"})),
    ] {
        set_default(record, k, v);
    }
    let _ = id;
}

/// Resources a create brings with it.
pub fn after_create(ctx: &Ctx, state: &mut RegionState, spec: &Spec, record: &Value) -> Result<()> {
    if spec.kind == "runtime" {
        let espec = spec_for("runtime-endpoint");
        let parent_key = record["__key"].as_str().unwrap_or_default().to_string();
        let parent_arn = record["__arn"].as_str().unwrap_or_default();
        let id = crate::kinds::generate_id(espec.id, "DEFAULT", None);
        let mut ep = json!({
            "__key": format!("{parent_key}/DEFAULT"),
            "__id": id,
            "__arn": arn_for(espec, ctx.region, ctx.account, &id, "DEFAULT", parent_arn),
            "__name": "DEFAULT",
            "__parent": parent_key,
            "__seq": state.next_seq(),
            "status": ready_status(espec),
            "liveVersion": record.get("agentRuntimeVersion").cloned().unwrap_or(json!("1")),
            "targetVersion": record.get("agentRuntimeVersion").cloned().unwrap_or(json!("1")),
            "createdAt": now(),
        });
        touch(&mut ep);
        decorate(espec, &mut ep, Some(record));
        state
            .table_mut(espec.kind)
            .insert(format!("{parent_key}/DEFAULT"), ep);
    }
    Ok(())
}

pub fn on_update(
    ctx: &Ctx,
    state: &mut RegionState,
    spec: &Spec,
    record: &mut Value,
) -> Result<()> {
    match spec.kind {
        "memory" => update_memory(record)?,
        "oauth2-credential-provider" => credential_config(ctx, record, "oauth2"),
        "apikey-credential-provider" => credential_config(ctx, record, "apikey"),
        "payment-credential-provider" => credential_config(ctx, record, "payment"),
        "runtime" => {
            // The DEFAULT endpoint always serves the newest version.
            let next = record
                .get("__versions")
                .and_then(Value::as_array)
                .map_or(1, |a| a.len() + 1)
                .to_string();
            let key = format!("{}/DEFAULT", record["__key"].as_str().unwrap_or_default());
            if let Some(ep) = state.get_mut("runtime-endpoint", &key) {
                ep["liveVersion"] = json!(next);
                ep["targetVersion"] = json!(next);
                touch(ep);
            }
        }
        "runtime-endpoint" => {
            if let Some(v) = record.get("agentRuntimeVersion").cloned() {
                let parent = record["__parent"].as_str().unwrap_or_default().to_string();
                let available = state
                    .get("runtime", &parent)
                    .and_then(|r| r.get("__versions"))
                    .and_then(Value::as_array)
                    .is_some_and(|vs| vs.iter().any(|x| x.get("agentRuntimeVersion") == Some(&v)));
                if !available {
                    return Err(Fail::validation(format!(
                        "Agent runtime version {} does not exist",
                        v.as_str().unwrap_or_default()
                    )));
                }
                obj(record).insert("liveVersion".into(), v.clone());
                obj(record).insert("targetVersion".into(), v);
            }
        }
        "configuration-bundle" => {
            let previous = record.get("versionId").cloned().unwrap_or(Value::Null);
            let parents = record
                .get("parentVersionIds")
                .cloned()
                .unwrap_or_else(|| json!([previous]));
            let lineage = json!({
                "parentVersionIds": parents,
                "branchName": record.get("branchName").cloned().unwrap_or(json!("main")),
                "createdBy": record.get("createdBy").cloned().unwrap_or(Value::Null),
                "commitMessage": record.get("commitMessage").cloned().unwrap_or(Value::Null),
            });
            obj(record).insert("lineageMetadata".into(), lineage);
            obj(record).insert("versionCreatedAt".into(), now());
        }
        "registry-record" => {
            obj(record).insert("status".into(), json!("DRAFT"));
            obj(record).remove("triggerSynchronization");
        }
        _ => {}
    }
    // A renamed resource keeps its identity fields in step.
    if !spec.key_by_name {
        if let Some(n) = ctx.str(spec.name_in) {
            obj(record).insert("__name".into(), json!(n));
            decorate(spec, record, None);
        }
    }
    Ok(())
}

pub fn on_delete(_ctx: &Ctx, _state: &mut RegionState, spec: &Spec, record: &Value) -> Result<()> {
    if record.get("__builtin").and_then(Value::as_bool) == Some(true) {
        return Err(Fail::conflict(format!(
            "The built-in {} {} cannot be deleted",
            spec.kind.replace('-', " "),
            record["__id"].as_str().unwrap_or_default()
        )));
    }
    if spec.kind == "runtime-endpoint"
        && record.get("__name").and_then(Value::as_str) == Some("DEFAULT")
    {
        return Err(Fail::conflict("The DEFAULT endpoint cannot be deleted"));
    }
    Ok(())
}

/// Built-in resources every account sees: the AWS-managed browser and code
/// interpreter, the built-in evaluators and the default insight store.
pub fn seed(region: &str, account: &str, state: &mut RegionState) {
    if state
        .table("__meta")
        .is_some_and(|t| t.contains_key("seeded"))
    {
        return;
    }
    state
        .table_mut("__meta")
        .insert("seeded".into(), json!(true));
    let mut put = |state: &mut RegionState,
                   kind: &str,
                   id: &str,
                   arn: String,
                   name: Option<&str>,
                   extra: Value| {
        let spec = spec_for(kind);
        let mut rec = json!({
            "__key": id, "__id": id, "__arn": arn, "__seq": state.next_seq(),
            "__builtin": true, "status": ready_status(spec), "createdAt": now(),
        });
        if let Some(n) = name {
            rec["__name"] = json!(n);
        }
        touch(&mut rec);
        for (k, v) in extra.as_object().into_iter().flatten() {
            rec[k.as_str()] = v.clone();
        }
        decorate(spec, &mut rec, None);
        state.table_mut(kind).insert(id.to_string(), rec);
    };
    put(
        state,
        "browser",
        "aws.browser.v1",
        format!("arn:aws:bedrock-agentcore:{region}:aws:browser/aws.browser.v1"),
        None,
        json!({"type": "SYSTEM", "description": "AWS-managed browser"}),
    );
    put(
        state,
        "code-interpreter",
        "aws.codeinterpreter.v1",
        format!("arn:aws:bedrock-agentcore:{region}:aws:code-interpreter/aws.codeinterpreter.v1"),
        None,
        json!({"type": "SYSTEM", "description": "AWS-managed code interpreter"}),
    );
    for (name, level) in BUILTIN_EVALUATORS {
        let id = format!("Builtin.{name}");
        put(
            state,
            "evaluator",
            &id,
            format!("arn:aws:bedrock-agentcore:::evaluator/{id}"),
            Some(&id),
            json!({"evaluatorType": "Builtin", "provider": "AWS", "level": level,
                   "lockedForModification": true}),
        );
    }
    put(
        state,
        "agent-insight-store",
        "default",
        format!("arn:aws:bedrock-agentcore:{region}:{account}:agent-insight-store/default"),
        None,
        json!({"enablementStatus": "DISABLED"}),
    );
    let _ = model();
    let _ = find;
}

const BUILTIN_EVALUATORS: &[(&str, &str)] = &[
    ("Correctness", "TRACE"),
    ("Faithfulness", "TRACE"),
    ("Helpfulness", "TRACE"),
    ("Harmfulness", "TRACE"),
    ("Stereotyping", "TRACE"),
    ("Refusal", "TRACE"),
    ("Coherence", "TRACE"),
    ("Conciseness", "TRACE"),
    ("InstructionFollowing", "TRACE"),
    ("ResponseRelevance", "TRACE"),
    ("ContextRelevance", "TRACE"),
    ("GoalSuccessRate", "SESSION"),
    ("ToolSelectionAccuracy", "TOOL_CALL"),
    ("ToolParameterAccuracy", "TOOL_CALL"),
];
