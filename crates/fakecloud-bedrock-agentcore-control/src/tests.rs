//! Service-level tests: requests go through routing, validation, the engine
//! and output projection exactly as they do behind the server.

use std::collections::HashMap;
use std::sync::Arc;

use http::{HeaderMap, Method};
use parking_lot::RwLock;
use serde_json::{json, Value};

use fakecloud_core::multi_account::MultiAccountState;
use fakecloud_core::service::{AwsRequest, AwsService, AwsServiceError};

use crate::kinds::{role_of, specs};
use crate::model::model;
use crate::service::AgentCoreControlService;
use crate::special::OPERATIONS;

const ROLE: &str = "arn:aws:iam::123456789012:role/agentcore";
const IMAGE: &str = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest";

fn service() -> AgentCoreControlService {
    let state = Arc::new(RwLock::new(MultiAccountState::new(
        "123456789012",
        "us-east-1",
        "http://localhost:4566",
    )));
    AgentCoreControlService::new(state)
}

fn request(method: Method, path: &str, body: Value) -> AwsRequest {
    let (raw_path, raw_query) = match path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path.to_string(), String::new()),
    };
    AwsRequest {
        service: "bedrock-agentcore-control".into(),
        action: String::new(),
        region: "us-east-1".into(),
        account_id: "123456789012".into(),
        request_id: "test".into(),
        headers: HeaderMap::new(),
        query_params: HashMap::new(),
        body: if body.is_null() {
            Default::default()
        } else {
            body.to_string().into()
        },
        body_stream: parking_lot::Mutex::new(None),
        path_segments: raw_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        raw_path,
        raw_query,
        method,
        is_query_protocol: false,
        access_key_id: None,
        principal: None,
    }
}

struct Harness(AgentCoreControlService);

impl Harness {
    fn new() -> Self {
        Harness(service())
    }

    async fn try_call(
        &self,
        method: Method,
        path: &str,
        body: Value,
    ) -> Result<(u16, Value), (u16, String, String)> {
        match self.0.handle(request(method, path, body)).await {
            Ok(resp) => {
                let bytes = resp.body.expect_bytes();
                let v = if bytes.is_empty() {
                    json!({})
                } else {
                    serde_json::from_slice(bytes).unwrap()
                };
                Ok((resp.status.as_u16(), v))
            }
            Err(AwsServiceError::AwsError {
                status,
                code,
                message,
                ..
            }) => Err((status.as_u16(), code, message)),
            Err(e) => Err((0, "NotImplemented".into(), e.to_string())),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Value) -> Value {
        match self.try_call(method.clone(), path, body).await {
            Ok((_, v)) => v,
            Err(e) => panic!("{method} {path} failed: {e:?}"),
        }
    }

    async fn fail(&self, method: Method, path: &str, body: Value) -> (u16, String) {
        match self.try_call(method.clone(), path, body).await {
            Ok(v) => panic!("{method} {path} unexpectedly succeeded: {v:?}"),
            Err((s, c, _)) => (s, c),
        }
    }
}

fn enc(s: &str) -> String {
    s.replace(':', "%3A").replace('/', "%2F")
}

#[test]
fn every_operation_has_a_handler() {
    let mut missing = Vec::new();
    for op in &model().operations {
        if role_of(&op.name).is_none() && !OPERATIONS.contains(&op.name.as_str()) {
            missing.push(op.name.clone());
        }
    }
    assert!(missing.is_empty(), "unhandled: {missing:?}");
    for op in OPERATIONS {
        assert!(role_of(op).is_none(), "{op} is both generic and special");
        assert!(model().operation(op).is_some(), "{op} is not in the model");
    }
    assert!(specs().len() >= 30);
}

#[tokio::test]
async fn agent_runtime_lifecycle_with_versions_and_endpoints() {
    let h = Harness::new();
    let created = h
        .call(
            Method::PUT,
            "/runtimes/",
            json!({"agentRuntimeName": "support_agent", "roleArn": ROLE,
                   "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": IMAGE}},
                   "networkConfiguration": {"networkMode": "PUBLIC"},
                   "tags": {"team": "ai"}}),
        )
        .await;
    assert_eq!(created["status"], "CREATING");
    assert_eq!(created["agentRuntimeVersion"], "1");
    let id = created["agentRuntimeId"].as_str().unwrap().to_string();
    assert!(id.starts_with("support_agent-"));
    let arn = created["agentRuntimeArn"].as_str().unwrap().to_string();
    assert_eq!(
        arn,
        format!("arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/{id}")
    );

    let got = h
        .call(Method::GET, &format!("/runtimes/{id}/"), Value::Null)
        .await;
    assert_eq!(got["status"], "READY");
    assert_eq!(got["agentRuntimeName"], "support_agent");
    assert_eq!(
        got["agentRuntimeArtifact"]["containerConfiguration"]["containerUri"],
        IMAGE
    );
    assert_eq!(
        got["lifecycleConfiguration"]["idleRuntimeSessionTimeout"],
        900
    );
    assert!(
        got["createdAt"].is_string(),
        "date-time timestamps are ISO 8601"
    );

    let updated = h
        .call(
            Method::PUT,
            &format!("/runtimes/{id}/"),
            json!({"agentRuntimeArtifact": {"containerConfiguration": {"containerUri": IMAGE}},
                   "roleArn": ROLE, "networkConfiguration": {"networkMode": "PUBLIC"},
                   "description": "v2"}),
        )
        .await;
    assert_eq!(updated["agentRuntimeVersion"], "2");
    assert_eq!(updated["status"], "UPDATING");

    let v1 = h
        .call(
            Method::GET,
            &format!("/runtimes/{id}/?version=1"),
            Value::Null,
        )
        .await;
    assert!(v1.get("description").is_none());
    let versions = h
        .call(
            Method::POST,
            &format!("/runtimes/{id}/versions/"),
            json!({}),
        )
        .await;
    let vs: Vec<&str> = versions["agentRuntimes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["agentRuntimeVersion"].as_str().unwrap())
        .collect();
    assert_eq!(vs, vec!["2", "1"]);

    // The DEFAULT endpoint follows the newest version.
    let endpoints = h
        .call(
            Method::POST,
            &format!("/runtimes/{id}/runtime-endpoints/"),
            json!({}),
        )
        .await;
    let eps = endpoints["runtimeEndpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 1);
    assert_eq!(eps[0]["name"], "DEFAULT");
    assert_eq!(eps[0]["liveVersion"], "2");

    let ep = h
        .call(
            Method::PUT,
            &format!("/runtimes/{id}/runtime-endpoints/"),
            json!({"name": "prod", "agentRuntimeVersion": "1"}),
        )
        .await;
    assert_eq!(ep["targetVersion"], "1");
    assert!(ep["agentRuntimeEndpointArn"]
        .as_str()
        .unwrap()
        .ends_with("/runtime-endpoint/prod"));
    let (status, code) = h
        .fail(
            Method::PUT,
            &format!("/runtimes/{id}/runtime-endpoints/prod/"),
            json!({"agentRuntimeVersion": "9"}),
        )
        .await;
    assert_eq!((status, code.as_str()), (400, "ValidationException"));
    let (_, code) = h
        .fail(
            Method::DELETE,
            &format!("/runtimes/{id}/runtime-endpoints/DEFAULT/"),
            Value::Null,
        )
        .await;
    assert_eq!(code, "ConflictException");

    let tags = h
        .call(Method::GET, &format!("/tags/{}", enc(&arn)), Value::Null)
        .await;
    assert_eq!(tags["tags"]["team"], "ai");

    let deleted = h
        .call(Method::DELETE, &format!("/runtimes/{id}/"), Value::Null)
        .await;
    assert_eq!(deleted["status"], "DELETING");
    let (status, code) = h
        .fail(Method::GET, &format!("/runtimes/{id}/"), Value::Null)
        .await;
    assert_eq!((status, code.as_str()), (404, "ResourceNotFoundException"));
    let (status, _) = h
        .fail(
            Method::POST,
            &format!("/runtimes/{id}/runtime-endpoints/"),
            json!({}),
        )
        .await;
    // ListAgentRuntimeEndpoints declares no ResourceNotFoundException.
    assert_eq!(status, 400);
}

#[tokio::test]
async fn validation_names_the_failing_field() {
    let h = Harness::new();
    let (status, code) = h
        .fail(
            Method::PUT,
            "/runtimes/",
            json!({"agentRuntimeName": "1bad", "roleArn": ROLE}),
        )
        .await;
    assert_eq!((status, code.as_str()), (400, "ValidationException"));
    // GetBrowser declares no ValidationException; a malformed id is "not found".
    let (status, code) = h
        .fail(Method::GET, "/browsers/not%20valid", Value::Null)
        .await;
    assert_eq!((status, code.as_str()), (404, "ResourceNotFoundException"));
    let (_, code) = h.fail(Method::GET, "/no-such-path", Value::Null).await;
    assert_eq!(code, "NotImplemented");
}

#[tokio::test]
async fn names_are_unique_and_client_tokens_are_idempotent() {
    let h = Harness::new();
    let body = json!({"name": "engine1", "clientToken": "token-123456789012345678901234567890"});
    let a = h.call(Method::POST, "/policy-engines", body.clone()).await;
    let b = h.call(Method::POST, "/policy-engines", body).await;
    assert_eq!(a["policyEngineId"], b["policyEngineId"]);
    let (status, code) = h
        .fail(Method::POST, "/policy-engines", json!({"name": "engine1"}))
        .await;
    assert_eq!((status, code.as_str()), (409, "ConflictException"));
    let list = h.call(Method::GET, "/policy-engines", Value::Null).await;
    assert_eq!(list["policyEngines"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn built_in_tools_and_evaluators_are_listed() {
    let h = Harness::new();
    let browsers = h.call(Method::POST, "/browsers", json!({})).await;
    assert_eq!(
        browsers["browserSummaries"][0]["browserId"],
        "aws.browser.v1"
    );
    let ci = h
        .call(
            Method::GET,
            "/code-interpreters/aws.codeinterpreter.v1",
            Value::Null,
        )
        .await;
    assert_eq!(ci["status"], "READY");
    let ev = h
        .call(Method::GET, "/evaluators/Builtin.Helpfulness", Value::Null)
        .await;
    assert_eq!(ev["evaluatorType"], "Builtin");
    let (_, code) = h
        .fail(
            Method::DELETE,
            "/evaluators/Builtin.Helpfulness",
            Value::Null,
        )
        .await;
    assert_eq!(code, "ConflictException");
    let store = h
        .call(Method::GET, "/agent-insight-stores/default", Value::Null)
        .await;
    assert!(store["agentInsightStoreArn"]
        .as_str()
        .unwrap()
        .ends_with(":agent-insight-store/default"));
}

#[tokio::test]
async fn gateway_with_targets_rules_and_rate_limits() {
    let h = Harness::new();
    let gw = h
        .call(
            Method::POST,
            "/gateways/",
            json!({"name": "Tools-Gateway", "roleArn": ROLE, "authorizerType": "AWS_IAM", "protocolType": "MCP"}),
        )
        .await;
    let gid = gw["gatewayId"].as_str().unwrap().to_string();
    assert!(gid.starts_with("tools-gateway-"), "{gid}");
    assert!(gw["gatewayUrl"].as_str().unwrap().contains(&gid));
    let target = h
        .call(
            Method::POST,
            &format!("/gateways/{gid}/targets/"),
            json!({"name": "weather", "targetConfiguration": {"mcp": {"mcpServer": {"endpoint": "https://example.com/mcp"}}}}),
        )
        .await;
    let tid = target["targetId"].as_str().unwrap().to_string();
    assert_eq!(tid.len(), 10);
    assert_eq!(target["gatewayArn"], gw["gatewayArn"]);
    let synced = h
        .call(
            Method::PUT,
            &format!("/gateways/{gid}/synchronizeTargets"),
            json!({"targetIdList": [tid]}),
        )
        .await;
    assert_eq!(synced["targets"][0]["status"], "SYNCHRONIZING");

    let rl = h
        .call(
            Method::PUT,
            &format!("/gateways/{gid}/rate-limits/batch"),
            json!({"rateLimits": [{"rateLimitId": "per-tool", "dimensionKeys": ["toolName"],
                                   "entries": [{"dimensions": {"toolName": "*"}}]}]}),
        )
        .await;
    assert_eq!(rl["rateLimits"][0]["rateLimitId"], "per-tool");
    let got = h
        .call(
            Method::GET,
            &format!("/gateways/{gid}/rate-limits/per-tool"),
            Value::Null,
        )
        .await;
    assert_eq!(got["gatewayIdentifier"], gid.as_str());

    let targets = h
        .call(
            Method::GET,
            &format!("/gateways/{gid}/targets/"),
            Value::Null,
        )
        .await;
    assert_eq!(targets["items"].as_array().unwrap().len(), 1);
    h.call(Method::DELETE, &format!("/gateways/{gid}/"), Value::Null)
        .await;
    let (status, _) = h
        .fail(
            Method::GET,
            &format!("/gateways/{gid}/targets/{tid}/"),
            Value::Null,
        )
        .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn memory_strategies_are_added_modified_and_deleted() {
    let h = Harness::new();
    let created = h
        .call(
            Method::POST,
            "/memories/create",
            json!({"name": "chat_memory", "eventExpiryDuration": 30,
                   "memoryStrategies": [{"semanticMemoryStrategy": {"name": "facts"}},
                                        {"summaryMemoryStrategy": {"name": "summaries"}}]}),
        )
        .await;
    let mem = &created["memory"];
    let id = mem["id"].as_str().unwrap().to_string();
    let strategies = mem["strategies"].as_array().unwrap();
    assert_eq!(strategies.len(), 2);
    assert_eq!(strategies[0]["type"], "SEMANTIC");
    assert_eq!(strategies[1]["type"], "SUMMARIZATION");
    let facts = strategies[0]["strategyId"].as_str().unwrap().to_string();

    let updated = h
        .call(
            Method::PUT,
            &format!("/memories/{id}/update"),
            json!({"memoryStrategies": {
                "addMemoryStrategies": [{"userPreferenceMemoryStrategy": {"name": "prefs"}}],
                "modifyMemoryStrategies": [{"memoryStrategyId": facts, "description": "facts v2"}],
                "deleteMemoryStrategies": [{"memoryStrategyId": strategies[1]["strategyId"]}]}}),
        )
        .await;
    let after = updated["memory"]["strategies"].as_array().unwrap();
    let types: Vec<&str> = after.iter().map(|s| s["type"].as_str().unwrap()).collect();
    assert_eq!(types, vec!["SEMANTIC", "USER_PREFERENCE"]);
    assert_eq!(after[0]["description"], "facts v2");
    let got = h
        .call(Method::GET, &format!("/memories/{id}/details"), Value::Null)
        .await;
    assert_eq!(got["memory"]["status"], "ACTIVE");
    let list = h.call(Method::POST, "/memories/", json!({})).await;
    assert_eq!(list["memories"][0]["id"], id.as_str());
}

#[tokio::test]
async fn credential_providers_never_return_secrets() {
    let h = Harness::new();
    let created = h
        .call(
            Method::POST,
            "/identities/CreateOauth2CredentialProvider",
            json!({"name": "github", "credentialProviderVendor": "GithubOauth2",
                   "oauth2ProviderConfigInput": {"githubOauth2ProviderConfig": {"clientId": "abc", "clientSecret": "s3cret"}}}),
        )
        .await;
    let text = created.to_string();
    assert!(!text.contains("s3cret"));
    assert!(created["clientSecretArn"]["secretArn"]
        .as_str()
        .unwrap()
        .starts_with("arn:aws:secretsmanager:us-east-1:123456789012:secret:"));
    assert_eq!(
        created["oauth2ProviderConfigOutput"]["githubOauth2ProviderConfig"]["oauthDiscovery"]
            ["authorizationServerMetadata"]["issuer"],
        "https://github.com"
    );
    let got = h
        .call(
            Method::POST,
            "/identities/GetOauth2CredentialProvider",
            json!({"name": "github"}),
        )
        .await;
    assert_eq!(
        got["credentialProviderArn"],
        created["credentialProviderArn"]
    );

    let api = h
        .call(
            Method::POST,
            "/identities/CreateApiKeyCredentialProvider",
            json!({"name": "openai", "apiKey": "sk-123"}),
        )
        .await;
    assert!(!api.to_string().contains("sk-123"));
    h.call(
        Method::POST,
        "/identities/DeleteApiKeyCredentialProvider",
        json!({"name": "openai"}),
    )
    .await;
    let (status, _) = h
        .fail(
            Method::POST,
            "/identities/GetApiKeyCredentialProvider",
            json!({"name": "openai"}),
        )
        .await;
    assert_eq!(status, 404);

    let vault = h
        .call(Method::POST, "/identities/get-token-vault", json!({}))
        .await;
    assert_eq!(vault["kmsConfiguration"]["keyType"], "ServiceManagedKey");
    let (_, code) = h
        .fail(
            Method::POST,
            "/identities/set-token-vault-cmk",
            json!({"kmsConfiguration": {"keyType": "CustomerManagedKey"}}),
        )
        .await;
    assert_eq!(code, "ValidationException");
}

#[tokio::test]
async fn tags_and_resource_policies() {
    let h = Harness::new();
    let reg = h
        .call(Method::POST, "/registries", json!({"name": "tools"}))
        .await;
    let arn = reg["registryArn"].as_str().unwrap().to_string();
    let path = format!("/tags/{}", enc(&arn));
    h.call(Method::POST, &path, json!({"tags": {"a": "1", "b": "2"}}))
        .await;
    h.call(Method::DELETE, &format!("{path}?tagKeys=a"), Value::Null)
        .await;
    let tags = h.call(Method::GET, &path, Value::Null).await;
    assert_eq!(tags["tags"], json!({"b": "2"}));
    let missing = format!(
        "/tags/{}",
        enc("arn:aws:bedrock-agentcore:us-east-1:123456789012:registry/AAAAAAAAAAAA")
    );
    assert_eq!(h.fail(Method::GET, &missing, Value::Null).await.0, 404);

    let ppath = format!("/resourcepolicy/{}", enc(&arn));
    let doc = r#"{"Version":"2012-10-17","Statement":[]}"#;
    let put = h.call(Method::PUT, &ppath, json!({"policy": doc})).await;
    assert_eq!(put["policy"], doc);
    assert_eq!(
        h.call(Method::GET, &ppath, Value::Null).await["policy"],
        doc
    );
    h.call(Method::DELETE, &ppath, Value::Null).await;
    assert_eq!(h.fail(Method::GET, &ppath, Value::Null).await.0, 404);
}

#[tokio::test]
async fn registry_records_go_through_approval() {
    let h = Harness::new();
    let reg = h
        .call(
            Method::POST,
            "/registries",
            json!({"name": "tools", "approvalConfiguration": {"autoApproval": false}}),
        )
        .await;
    let rid = reg["registryArn"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(rid.len(), 16);
    let rec = h
        .call(
            Method::POST,
            &format!("/registries/{rid}/records"),
            json!({"name": "weather", "descriptorType": "MCP"}),
        )
        .await;
    assert_eq!(rec["status"], "CREATING");
    let rec_id = rec["recordArn"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let got = h
        .call(
            Method::GET,
            &format!("/registries/{rid}/records/{rec_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(got["status"], "DRAFT");
    let sub = h
        .call(
            Method::POST,
            &format!("/registries/{rid}/records/{rec_id}/submit-for-approval"),
            Value::Null,
        )
        .await;
    assert_eq!(sub["status"], "PENDING_APPROVAL");
    let (status, _) = h
        .fail(
            Method::POST,
            &format!("/registries/{rid}/records/{rec_id}/submit-for-approval"),
            Value::Null,
        )
        .await;
    assert_eq!(status, 409);
    let approved = h
        .call(
            Method::PATCH,
            &format!("/registries/{rid}/records/{rec_id}/status"),
            json!({"status": "APPROVED", "statusReason": "looks good"}),
        )
        .await;
    assert_eq!(approved["status"], "APPROVED");
    let list = h
        .call(
            Method::GET,
            &format!("/registries/{rid}/records?status=APPROVED"),
            Value::Null,
        )
        .await;
    assert_eq!(list["registryRecords"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn dataset_examples_and_versions() {
    let h = Harness::new();
    let ds = h
        .call(Method::POST, "/datasets", json!({"datasetName": "evals"}))
        .await;
    let id = ds["datasetId"].as_str().unwrap().to_string();
    let added = h
        .call(
            Method::POST,
            &format!("/datasets/{id}/examples/add"),
            json!({"source": {"inlineExamples": {"examples": [{"input": "hi"}, {"turns": []}]}}}),
        )
        .await;
    assert_eq!(added["addedCount"], 2);
    let first = added["exampleIds"][0].as_str().unwrap().to_string();
    let v = h
        .call(Method::POST, &format!("/datasets/{id}/versions"), json!({}))
        .await;
    assert_eq!(v["datasetVersion"], "1");
    h.call(
        Method::POST,
        &format!("/datasets/{id}/examples/delete"),
        json!({"exampleIds": [first]}),
    )
    .await;
    let draft = h
        .call(
            Method::POST,
            &format!("/datasets/{id}/examples/list"),
            json!({}),
        )
        .await;
    assert_eq!(draft["examples"].as_array().unwrap().len(), 1);
    let v1 = h
        .call(
            Method::POST,
            &format!("/datasets/{id}/examples/list"),
            json!({"datasetVersion": "1"}),
        )
        .await;
    assert_eq!(v1["examples"].as_array().unwrap().len(), 2);
    let versions = h
        .call(
            Method::POST,
            &format!("/datasets/{id}/versions/list"),
            json!({}),
        )
        .await;
    let counts: Vec<(String, u64)> = versions["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["datasetVersion"].as_str().unwrap().to_string(),
                v["exampleCount"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(counts, vec![("DRAFT".into(), 1), ("1".into(), 2)]);
}

#[tokio::test]
async fn harness_endpoints_and_configuration_bundle_versions() {
    let h = Harness::new();
    let created = h
        .call(
            Method::POST,
            "/harnesses",
            json!({"harnessName": "coder", "executionRoleArn": ROLE}),
        )
        .await;
    let harness = &created["harness"];
    let id = harness["harnessId"].as_str().unwrap().to_string();
    assert_eq!(harness["harnessVersion"], "1");
    assert!(harness["environment"]["agentCoreRuntimeEnvironment"]["agentRuntimeId"].is_string());
    h.call(
        Method::PATCH,
        &format!("/harnesses/{id}"),
        json!({"maxIterations": 5}),
    )
    .await;
    let versions = h
        .call(
            Method::GET,
            &format!("/harnesses/{id}/versions"),
            Value::Null,
        )
        .await;
    assert_eq!(versions["harnessVersions"].as_array().unwrap().len(), 2);
    let ep = h
        .call(
            Method::POST,
            &format!("/harnesses/{id}/endpoints"),
            json!({"endpointName": "live", "targetVersion": "2"}),
        )
        .await;
    assert!(ep["endpoint"]["arn"]
        .as_str()
        .unwrap()
        .ends_with(&format!("harness/{id}/harness-endpoint/live")));

    let bundle = h
        .call(
            Method::POST,
            "/configuration-bundles/create",
            json!({"bundleName": "prompts", "components": {}}),
        )
        .await;
    let bid = bundle["bundleId"].as_str().unwrap().to_string();
    let first = bundle["versionId"].as_str().unwrap().to_string();
    let second = h
        .call(
            Method::PUT,
            &format!("/configuration-bundles/{bid}"),
            json!({"parentVersionIds": [first], "commitMessage": "tune"}),
        )
        .await;
    assert_ne!(second["versionId"], first.as_str());
    let old = h
        .call(
            Method::GET,
            &format!("/configuration-bundles/{bid}/versions/{first}"),
            Value::Null,
        )
        .await;
    assert_eq!(old["versionId"], first.as_str());
    let listed = h
        .call(
            Method::POST,
            &format!("/configuration-bundles/{bid}/versions"),
            json!({}),
        )
        .await;
    assert_eq!(listed["versions"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn list_pagination() {
    let h = Harness::new();
    for i in 0..5 {
        h.call(
            Method::PUT,
            "/browser-profiles",
            json!({"name": format!("p{i}")}),
        )
        .await;
    }
    let page = h
        .call(Method::POST, "/browser-profiles", json!({"maxResults": 2}))
        .await;
    assert_eq!(page["profileSummaries"].as_array().unwrap().len(), 2);
    let next = page["nextToken"].as_str().unwrap().to_string();
    let rest = h
        .call(
            Method::POST,
            "/browser-profiles",
            json!({"nextToken": next, "maxResults": 10}),
        )
        .await;
    assert_eq!(rest["profileSummaries"].as_array().unwrap().len(), 3);
    assert!(rest.get("nextToken").is_none());
}
