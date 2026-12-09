use super::*;
use fakecloud_core::delivery::{LambdaDelivery, LambdaInvocationOutput};
use fakecloud_core::multi_account::MultiAccountState;
use parking_lot::RwLock;

const ACCOUNT: &str = "123456789012";

fn svc() -> ArcRegionSwitchService {
    ArcRegionSwitchService::new(Arc::new(RwLock::new(MultiAccountState::new(
        ACCOUNT,
        "us-east-1",
        "",
    ))))
}

fn req_in(region: &str, action: &str, body: Value) -> AwsRequest {
    AwsRequest {
        service: "arc-region-switch".to_string(),
        action: action.to_string(),
        region: region.to_string(),
        account_id: ACCOUNT.to_string(),
        request_id: "rid".to_string(),
        headers: http::HeaderMap::new(),
        query_params: std::collections::HashMap::new(),
        body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
        body_stream: parking_lot::Mutex::new(None),
        path_segments: vec![],
        raw_path: "/".to_string(),
        raw_query: String::new(),
        method: http::Method::POST,
        is_query_protocol: false,
        access_key_id: None,
        principal: None,
    }
}

async fn call(s: &ArcRegionSwitchService, action: &str, body: Value) -> Result<Value, String> {
    call_in(s, "us-east-1", action, body).await
}

async fn call_in(
    s: &ArcRegionSwitchService,
    region: &str,
    action: &str,
    body: Value,
) -> Result<Value, String> {
    match s.handle(req_in(region, action, body)).await {
        Ok(resp) => {
            let bytes = resp.body.expect_bytes();
            Ok(if bytes.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(bytes).unwrap()
            })
        }
        Err(AwsServiceError::AwsError { code, message, .. }) => Err(format!("{code}: {message}")),
        Err(other) => Err(format!("{other}")),
    }
}

fn step(name: &str, kind: &str, cfg: Value) -> Value {
    json!({"name": name, "executionBlockType": kind, "executionBlockConfiguration": cfg})
}

fn approval(name: &str) -> Value {
    step(
        name,
        "ManualApproval",
        json!({"executionApprovalConfig": {"approvalRole": "arn:aws:iam::123456789012:role/approver"}}),
    )
}

fn health(name: &str) -> Value {
    step(
        name,
        "Route53HealthCheck",
        json!({"route53HealthCheckConfig": {"hostedZoneId": "Z123", "recordName": "app.example.com"}}),
    )
}

fn lambda(name: &str, function: &str) -> Value {
    step(
        name,
        "CustomActionLambda",
        json!({"customActionLambdaConfig": {
            "lambdas": [{"arn": format!("arn:aws:lambda:us-west-2:123456789012:function:{function}")}],
            "retryIntervalMinutes": 1.0,
            "regionToRun": "activatingRegion"
        }}),
    )
}

fn create_body(name: &str, steps: Vec<Value>) -> Value {
    json!({
        "name": name,
        "executionRole": "arn:aws:iam::123456789012:role/region-switch",
        "regions": ["us-east-1", "us-west-2"],
        "recoveryApproach": "activePassive",
        "primaryRegion": "us-east-1",
        "workflows": [
            {"workflowTargetAction": "activate", "steps": steps},
            {"workflowTargetAction": "deactivate", "steps": []}
        ],
        "tags": {"team": "platform"}
    })
}

async fn create(s: &ArcRegionSwitchService, name: &str, steps: Vec<Value>) -> String {
    let out = call(s, "CreatePlan", create_body(name, steps))
        .await
        .unwrap();
    out["plan"]["arn"].as_str().unwrap().to_string()
}

async fn start(s: &ArcRegionSwitchService, arn: &str) -> String {
    let out = call(
        s,
        "StartPlanExecution",
        json!({"planArn": arn, "targetRegion": "us-west-2", "action": "activate"}),
    )
    .await
    .unwrap();
    out["executionId"].as_str().unwrap().to_string()
}

async fn execution(s: &ArcRegionSwitchService, arn: &str, id: &str) -> Value {
    call(
        s,
        "GetPlanExecution",
        json!({"planArn": arn, "executionId": id}),
    )
    .await
    .unwrap()
}

/// Poll until the execution reaches `state` (or panic after ~5s).
async fn wait_for(s: &ArcRegionSwitchService, arn: &str, id: &str, state: &str) -> Value {
    for _ in 0..100 {
        let e = execution(s, arn, id).await;
        if e["executionState"] == state {
            return e;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "execution never reached {state}: {}",
        execution(s, arn, id).await
    );
}

#[tokio::test]
async fn plan_crud_and_versions() {
    let s = svc();
    let arn = create(&s, "web-app", vec![approval("approve")]).await;
    assert!(
        arn.starts_with("arn:aws:arc-region-switch::123456789012:plan/web-app:"),
        "{arn}"
    );
    let got = call(&s, "GetPlan", json!({"arn": arn})).await.unwrap();
    assert_eq!(got["plan"]["version"], "1");
    assert_eq!(got["plan"]["owner"], ACCOUNT);
    assert!(got["plan"].get("tags").is_none());

    let mut update = create_body("web-app", vec![]);
    let o = update.as_object_mut().unwrap();
    for k in [
        "name",
        "regions",
        "recoveryApproach",
        "primaryRegion",
        "tags",
    ] {
        o.remove(k);
    }
    o.insert("arn".into(), arn.clone().into());
    o.insert("description".into(), "updated".into());
    let updated = call(&s, "UpdatePlan", update).await.unwrap();
    assert_eq!(updated["plan"]["version"], "2");
    assert_eq!(updated["plan"]["description"], "updated");
    assert_eq!(updated["plan"]["name"], "web-app");

    let listed = call(&s, "ListPlans", json!({})).await.unwrap();
    assert_eq!(listed["plans"].as_array().unwrap().len(), 1);
    assert!(listed["plans"][0].get("workflows").is_none());

    // Duplicate names are rejected.
    let dup = call(&s, "CreatePlan", create_body("web-app", vec![])).await;
    assert!(dup.unwrap_err().starts_with("ValidationException"));

    call(&s, "DeletePlan", json!({"arn": arn})).await.unwrap();
    let gone = call(&s, "GetPlan", json!({"arn": arn})).await.unwrap_err();
    assert!(gone.starts_with("ResourceNotFoundException"), "{gone}");
}

#[tokio::test]
async fn semantic_validation() {
    let s = svc();
    let mut body = create_body("p", vec![]);
    body.as_object_mut().unwrap().remove("primaryRegion");
    assert!(call(&s, "CreatePlan", body)
        .await
        .unwrap_err()
        .contains("primaryRegion"));

    let mut body = create_body("p", vec![]);
    body["regions"] = json!(["us-east-1", "us-east-1"]);
    assert!(call(&s, "CreatePlan", body).await.is_err());

    let bad = step(
        "x",
        "ManualApproval",
        json!({"parallelConfig": {"steps": []}}),
    );
    let err = call(&s, "CreatePlan", create_body("p", vec![bad]))
        .await
        .unwrap_err();
    assert!(err.contains("executionApprovalConfig"), "{err}");
}

#[tokio::test]
async fn in_region_views_follow_plan_regions() {
    let s = svc();
    let arn = create(&s, "p", vec![]).await;
    let east = call_in(&s, "us-east-1", "ListPlansInRegion", json!({}))
        .await
        .unwrap();
    assert_eq!(east["plans"].as_array().unwrap().len(), 1);
    let eu = call_in(&s, "eu-west-1", "ListPlansInRegion", json!({}))
        .await
        .unwrap();
    assert_eq!(eu["plans"].as_array().unwrap().len(), 0);
    assert!(
        call_in(&s, "eu-west-1", "GetPlanInRegion", json!({"arn": arn}))
            .await
            .is_err()
    );
    assert!(
        call_in(&s, "us-west-2", "GetPlanInRegion", json!({"arn": arn}))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn tags_round_trip() {
    let s = svc();
    let arn = create(&s, "p", vec![]).await;
    call(
        &s,
        "TagResource",
        json!({"arn": arn, "tags": {"env": "dev"}}),
    )
    .await
    .unwrap();
    call(
        &s,
        "UntagResource",
        json!({"arn": arn, "resourceTagKeys": ["team"]}),
    )
    .await
    .unwrap();
    let tags = call(&s, "ListTagsForResource", json!({"arn": arn}))
        .await
        .unwrap();
    assert_eq!(tags["resourceTags"], json!({"env": "dev"}));
}

#[tokio::test]
async fn evaluation_reports_missing_child_plan() {
    let s = svc();
    let child = step(
        "child",
        "ARCRegionSwitchPlan",
        json!({"regionSwitchPlanConfig": {"arn": "arn:aws:arc-region-switch::123456789012:plan/nope:abcdef"}}),
    );
    let arn = create(&s, "p", vec![child]).await;
    let eval = call(&s, "GetPlanEvaluationStatus", json!({"planArn": arn}))
        .await
        .unwrap();
    assert_eq!(eval["evaluationState"], "actionRequired");
    assert_eq!(eval["warnings"][0]["stepName"], "child");
    assert_eq!(eval["lastEvaluatedVersion"], "1");
}

#[tokio::test]
async fn manual_approval_execution_lifecycle() {
    let s = svc();
    let arn = create(&s, "p", vec![approval("approve"), health("dns")]).await;
    let id = start(&s, &arn).await;
    assert_eq!(id.len(), 16);

    // A second start while one is active conflicts.
    let again = call(
        &s,
        "StartPlanExecution",
        json!({"planArn": arn, "targetRegion": "us-west-2", "action": "activate"}),
    )
    .await
    .unwrap_err();
    assert!(again.starts_with("ConflictException"), "{again}");
    // The plan can't be deleted while it runs.
    assert!(call(&s, "DeletePlan", json!({"arn": arn}))
        .await
        .unwrap_err()
        .starts_with("IllegalStateException"));

    wait_for(&s, &arn, &id, "pendingManualApproval").await;
    let plans = call(&s, "ListPlans", json!({})).await.unwrap();
    assert_eq!(plans["plans"][0]["activePlanExecution"], id.as_str());

    call(
        &s,
        "ApprovePlanExecutionStep",
        json!({"planArn": arn, "executionId": id, "stepName": "approve", "approval": "approve"}),
    )
    .await
    .unwrap();
    let done = wait_for(&s, &arn, &id, "completed").await;
    assert_eq!(done["stepStates"][1]["status"], "completed");
    assert!(done["actualRecoveryTime"]
        .as_str()
        .unwrap()
        .starts_with("PT"));

    // The health check for the activated Region now reports healthy.
    let hcs = call(&s, "ListRoute53HealthChecks", json!({"arn": arn}))
        .await
        .unwrap();
    let by_region: std::collections::HashMap<String, String> = hcs["healthChecks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["region"].as_str().unwrap().to_string(),
                h["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(by_region["us-west-2"], "healthy");
    assert_eq!(by_region["us-east-1"], "unhealthy");
    let in_west = call_in(
        &s,
        "us-west-2",
        "ListRoute53HealthChecksInRegion",
        json!({"arn": arn}),
    )
    .await
    .unwrap();
    assert_eq!(in_west["healthChecks"].as_array().unwrap().len(), 1);

    let events = call(
        &s,
        "ListPlanExecutionEvents",
        json!({"planArn": arn, "executionId": id, "name": "approve"}),
    )
    .await
    .unwrap();
    let kinds: Vec<&str> = events["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        vec!["stepStarted", "stepPendingApproval", "stepSucceeded"]
    );
}

#[tokio::test]
async fn declined_approval_fails_execution() {
    let s = svc();
    let arn = create(&s, "p", vec![approval("approve")]).await;
    let id = start(&s, &arn).await;
    wait_for(&s, &arn, &id, "pendingManualApproval").await;
    call(
        &s,
        "ApprovePlanExecutionStep",
        json!({"planArn": arn, "executionId": id, "stepName": "approve", "approval": "decline"}),
    )
    .await
    .unwrap();
    wait_for(&s, &arn, &id, "failed").await;
}

#[tokio::test]
async fn pause_resume_and_cancel() {
    let s = svc();
    let arn = create(&s, "p", vec![approval("a")]).await;
    let id = start(&s, &arn).await;
    wait_for(&s, &arn, &id, "pendingManualApproval").await;
    let upd = |action: &'static str| json!({"planArn": arn, "executionId": id, "action": action});
    call(&s, "UpdatePlanExecution", upd("pause")).await.unwrap();
    wait_for(&s, &arn, &id, "pausedByOperator").await;
    assert!(call(&s, "UpdatePlanExecution", upd("pause"))
        .await
        .unwrap_err()
        .starts_with("IllegalStateException"));
    call(&s, "UpdatePlanExecution", upd("resume"))
        .await
        .unwrap();
    wait_for(&s, &arn, &id, "pendingManualApproval").await;
    call(&s, "UpdatePlanExecution", upd("switchToUngraceful"))
        .await
        .unwrap();
    assert_eq!(execution(&s, &arn, &id).await["mode"], "ungraceful");
    call(
        &s,
        "CancelPlanExecution",
        json!({"planArn": arn, "executionId": id}),
    )
    .await
    .unwrap();
    let e = wait_for(&s, &arn, &id, "canceled").await;
    assert_eq!(e["stepStates"][0]["status"], "canceled");
    assert!(call(&s, "UpdatePlanExecution", upd("resume"))
        .await
        .unwrap_err()
        .starts_with("IllegalStateException"));
    let canceled = call(
        &s,
        "ListPlanExecutions",
        json!({"planArn": arn, "state": "canceled"}),
    )
    .await
    .unwrap();
    assert_eq!(canceled["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn failed_lambda_pauses_and_skip_continues() {
    // No Lambda service is wired, so the step fails.
    let s = svc();
    let arn = create(&s, "p", vec![lambda("hook", "missing"), health("dns")]).await;
    let id = start(&s, &arn).await;
    wait_for(&s, &arn, &id, "pausedByFailedStep").await;
    call(
        &s,
        "UpdatePlanExecutionStep",
        json!({"planArn": arn, "executionId": id, "stepName": "hook",
               "comment": "known issue", "actionToTake": "skip"}),
    )
    .await
    .unwrap();
    let e = wait_for(&s, &arn, &id, "completedWithExceptions").await;
    assert_eq!(e["stepStates"][0]["status"], "skipped");
    assert_eq!(e["stepStates"][1]["status"], "completed");
}

struct FakeLambda;

impl LambdaDelivery for FakeLambda {
    fn invoke_lambda(
        &self,
        function_arn: &str,
        payload: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<LambdaInvocationOutput, String>> + Send>,
    > {
        let arn = function_arn.to_string();
        let payload: Value = serde_json::from_str(payload).unwrap_or_default();
        Box::pin(async move {
            if arn.ends_with(":ok") {
                assert_eq!(payload["regionToRun"], "us-west-2");
                Ok(LambdaInvocationOutput::success(b"{}".to_vec()))
            } else if arn.ends_with(":broken") {
                Ok(LambdaInvocationOutput::unhandled(
                    br#"{"errorMessage":"nope"}"#.to_vec(),
                ))
            } else {
                Err("Function not found".to_string())
            }
        })
    }
}

fn svc_with_lambda() -> ArcRegionSwitchService {
    svc().with_delivery(Arc::new(
        DeliveryBus::new().with_lambda(Arc::new(FakeLambda)),
    ))
}

#[tokio::test]
async fn lambda_step_invokes_function() {
    let s = svc_with_lambda();
    let arn = create(&s, "p", vec![lambda("hook", "ok")]).await;
    let id = start(&s, &arn).await;
    wait_for(&s, &arn, &id, "completed").await;
    let events = call(
        &s,
        "ListPlanExecutionEvents",
        json!({"planArn": arn, "executionId": id, "name": "hook"}),
    )
    .await
    .unwrap();
    let done = events["items"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(done["type"], "stepSucceeded");
    assert!(done["resources"][0].as_str().unwrap().ends_with(":ok"));
}

#[tokio::test]
async fn lambda_function_error_fails_step_and_resume_retries() {
    let s = svc_with_lambda();
    let arn = create(&s, "p", vec![lambda("hook", "broken")]).await;
    let id = start(&s, &arn).await;
    wait_for(&s, &arn, &id, "pausedByFailedStep").await;
    let events = call(
        &s,
        "ListPlanExecutionEvents",
        json!({"planArn": arn, "executionId": id, "name": "hook"}),
    )
    .await
    .unwrap();
    let failed = events["items"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(failed["type"], "stepFailed");
    assert!(failed["error"].as_str().unwrap().contains("nope"));
    call(
        &s,
        "UpdatePlanExecution",
        json!({"planArn": arn, "executionId": id, "action": "resume"}),
    )
    .await
    .unwrap();
    // The retry fails the same way.
    wait_for(&s, &arn, &id, "pausedByFailedStep").await;
}

#[tokio::test]
async fn child_plan_execution() {
    let s = svc();
    let child_arn = create(&s, "child", vec![approval("child-approve")]).await;
    let parent_arn = create(
        &s,
        "parent",
        vec![step(
            "run-child",
            "ARCRegionSwitchPlan",
            json!({"regionSwitchPlanConfig": {"arn": child_arn}}),
        )],
    )
    .await;
    let id = start(&s, &parent_arn).await;
    let mut child_id = None;
    for _ in 0..100 {
        let list = call(&s, "ListPlanExecutions", json!({"planArn": child_arn}))
            .await
            .unwrap();
        if let Some(e) = list["items"].as_array().unwrap().first() {
            child_id = Some(e["executionId"].as_str().unwrap().to_string());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let child_id = child_id.expect("child execution started");
    wait_for(&s, &child_arn, &child_id, "pendingManualApproval").await;
    call(
        &s,
        "ApprovePlanExecutionStep",
        json!({"planArn": child_arn, "executionId": child_id,
               "stepName": "child-approve", "approval": "approve"}),
    )
    .await
    .unwrap();
    wait_for(&s, &parent_arn, &id, "completed").await;
}

#[tokio::test]
async fn start_errors() {
    let s = svc();
    let arn = create(&s, "p", vec![]).await;
    let bad_region = call(
        &s,
        "StartPlanExecution",
        json!({"planArn": arn, "targetRegion": "eu-west-1", "action": "activate"}),
    )
    .await
    .unwrap_err();
    assert!(
        bad_region.starts_with("IllegalArgumentException"),
        "{bad_region}"
    );
    let no_workflow = call(
        &s,
        "StartPlanExecution",
        json!({"planArn": arn, "targetRegion": "us-west-2", "action": "postRecovery"}),
    )
    .await
    .unwrap_err();
    assert!(no_workflow.starts_with("IllegalArgumentException"));
    let missing = call(
        &s,
        "StartPlanExecution",
        json!({"planArn": "arn:aws:arc-region-switch::123456789012:plan/x:abcdef",
               "targetRegion": "us-west-2", "action": "activate"}),
    )
    .await
    .unwrap_err();
    assert!(missing.starts_with("ResourceNotFoundException"));
}

#[tokio::test]
async fn client_token_is_idempotent() {
    let s = svc();
    let arn = create(&s, "p", vec![approval("a")]).await;
    let body = json!({"planArn": arn, "targetRegion": "us-west-2", "action": "activate",
                      "clientToken": "token-1"});
    let a = call(&s, "StartPlanExecution", body.clone()).await.unwrap();
    let b = call(&s, "StartPlanExecution", body).await.unwrap();
    assert_eq!(a["executionId"], b["executionId"]);
    assert_eq!(a["activateRegion"], "us-west-2");
    assert_eq!(a["deactivateRegion"], "us-east-1");
}

#[tokio::test]
async fn pagination_and_bad_tokens() {
    let s = svc();
    for i in 0..3 {
        create(&s, &format!("p{i}"), vec![]).await;
    }
    let first = call(&s, "ListPlans", json!({"maxResults": 2}))
        .await
        .unwrap();
    assert_eq!(first["plans"].as_array().unwrap().len(), 2);
    let token = first["nextToken"].as_str().unwrap();
    let second = call(
        &s,
        "ListPlans",
        json!({"maxResults": 2, "nextToken": token}),
    )
    .await
    .unwrap();
    assert_eq!(second["plans"].as_array().unwrap().len(), 1);
    assert!(second.get("nextToken").is_none());
    assert!(call(&s, "ListPlans", json!({"nextToken": "garbage"}))
        .await
        .unwrap_err()
        .starts_with("ValidationException"));
    let quotas = call(&s, "ListServiceQuotaWarnings", json!({}))
        .await
        .unwrap();
    assert_eq!(quotas["serviceQuotaWarningSummaries"], json!([]));
}

#[tokio::test]
async fn cbor_callers_get_typed_cbor() {
    let s = svc();
    let arn = create(&s, "p", vec![]).await;
    let mut r = req_in("us-east-1", "GetPlan", json!({"arn": arn}));
    r.headers
        .insert("smithy-protocol", "rpc-v2-cbor".parse().unwrap());
    let resp = s.handle(r).await.unwrap();
    assert_eq!(resp.content_type, "application/cbor");
    let decoded = fakecloud_core::cbor::decode_to_json(resp.body.expect_bytes()).unwrap();
    assert_eq!(decoded["plan"]["arn"], arn.as_str());
}
