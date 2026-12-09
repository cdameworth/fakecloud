//! ARC Region switch dispatch, operation handlers and the execution driver.
//!
//! Requests arrive as awsJson1_0 (`X-Amz-Target: ArcRegionSwitch.<Op>`) or
//! rpcv2Cbor (`/service/ArcRegionSwitch/operation/<Op>`); dispatch hands both
//! to [`ArcRegionSwitchService::handle`] as a JSON document. Every request is
//! validated against the model first, then served from account-partitioned,
//! persisted state. Plan executions run in the background (see
//! [`crate::engine`]); every change is persisted and visible through
//! `GetPlanExecution` / `ListPlanExecutionEvents` as it happens.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use serde_json::{json, Map, Value};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use fakecloud_aws::arn::Arn;
use fakecloud_core::delivery::DeliveryBus;
use fakecloud_core::pagination::paginate_checked;
use fakecloud_core::service::{AwsRequest, AwsResponse, AwsService, AwsServiceError};
use fakecloud_persistence::SnapshotStore;

use crate::engine::{self, Effect, InFlight};
use crate::evaluation::evaluate;
use crate::state::{
    string_list, ArcRegionSwitchState, ExecutionRecord, HealthCheck, PlanRecord,
    SharedArcRegionSwitchState,
};
use crate::wire;

pub const ARC_REGION_SWITCH_ACTIONS: &[&str] = &[
    "ApprovePlanExecutionStep",
    "CancelPlanExecution",
    "CreatePlan",
    "DeletePlan",
    "GetPlan",
    "GetPlanEvaluationStatus",
    "GetPlanExecution",
    "GetPlanInRegion",
    "ListPlanExecutionEvents",
    "ListPlanExecutions",
    "ListPlans",
    "ListPlansInRegion",
    "ListRoute53HealthChecks",
    "ListRoute53HealthChecksInRegion",
    "ListServiceQuotaWarnings",
    "ListTagsForResource",
    "StartPlanExecution",
    "TagResource",
    "UntagResource",
    "UpdatePlan",
    "UpdatePlanExecution",
    "UpdatePlanExecutionStep",
];

/// Plan members a caller sets on `CreatePlan` / `UpdatePlan`.
const MUTABLE_PLAN_MEMBERS: &[&str] = &[
    "description",
    "workflows",
    "executionRole",
    "recoveryTimeObjectiveMinutes",
    "associatedAlarms",
    "triggers",
    "reportConfiguration",
    "serviceQuotaChecksEnabled",
];

/// Execution block type -> its `ExecutionBlockConfiguration` union member.
const BLOCK_CONFIG_MEMBERS: &[(&str, &str)] = &[
    ("CustomActionLambda", "customActionLambdaConfig"),
    ("ManualApproval", "executionApprovalConfig"),
    ("AuroraGlobalDatabase", "globalAuroraConfig"),
    ("EC2AutoScaling", "ec2AsgCapacityIncreaseConfig"),
    ("ARCRoutingControl", "arcRoutingControlConfig"),
    ("ARCRegionSwitchPlan", "regionSwitchPlanConfig"),
    ("Parallel", "parallelConfig"),
    ("ECSServiceScaling", "ecsCapacityIncreaseConfig"),
    ("EKSResourceScaling", "eksResourceScalingConfig"),
    ("Route53HealthCheck", "route53HealthCheckConfig"),
    ("DocumentDb", "documentDbConfig"),
    ("RdsPromoteReadReplica", "rdsPromoteReadReplicaConfig"),
    (
        "RdsCreateCrossRegionReplica",
        "rdsCreateCrossRegionReadReplicaConfig",
    ),
    ("LambdaEventSourceMapping", "lambdaEventSourceMappingConfig"),
    ("AuroraServerlessScaling", "auroraServerlessScalingConfig"),
    ("AuroraProvisionedScaling", "auroraProvisionedScalingConfig"),
    ("NeptuneGlobalDatabase", "neptuneGlobalDatabaseConfig"),
    ("RdsSwitchoverReadReplica", "rdsSwitchoverReadReplicaConfig"),
    ("SSMSendCommand", "ssmSendCommandConfig"),
];

fn is_mutating_action(action: &str) -> bool {
    !(action.starts_with("Get") || action.starts_with("List"))
}

/// State and plumbing shared by the request handlers and the background
/// execution drivers.
pub(crate) struct Engine {
    state: SharedArcRegionSwitchState,
    snapshot_store: Option<Arc<dyn SnapshotStore>>,
    snapshot_lock: Arc<AsyncMutex<()>>,
    delivery: Option<Arc<DeliveryBus>>,
    /// Woken on every execution change so drivers re-evaluate promptly.
    notify: Notify,
    inflight: parking_lot::Mutex<InFlight>,
    /// (account, execution id) pairs that have a running driver.
    driving: parking_lot::Mutex<HashSet<(String, String)>>,
    /// Whether drivers for executions restored from a snapshot were started.
    resumed: AtomicBool,
}

impl Engine {
    async fn save(&self) {
        crate::persistence::save_snapshot(
            &self.state,
            self.snapshot_store.clone(),
            &self.snapshot_lock,
        )
        .await;
    }

    fn spawn_driver(self: &Arc<Self>, account: String, execution_id: String) {
        if !self
            .driving
            .lock()
            .insert((account.clone(), execution_id.clone()))
        {
            return;
        }
        let engine = self.clone();
        tokio::spawn(async move {
            engine.drive(&account, &execution_id).await;
            engine.driving.lock().remove(&(account, execution_id));
        });
    }

    async fn drive(self: &Arc<Self>, account: &str, execution_id: &str) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let tick = {
                let inflight = self.inflight.lock().clone();
                let mut guard = self.state.write();
                let acct = guard.get_or_create(account);
                engine::tick(acct, execution_id, &inflight)
            };
            for effect in tick.effects {
                match effect {
                    Effect::Drive { execution_id } => {
                        self.spawn_driver(account.to_string(), execution_id)
                    }
                    Effect::Lambda {
                        execution_id,
                        step,
                        function_arn,
                        payload,
                    } => self.spawn_lambda(
                        account.to_string(),
                        execution_id,
                        step,
                        function_arn,
                        payload,
                    ),
                }
            }
            if tick.changed {
                self.save().await;
                self.notify.notify_waiters();
            }
            if tick.terminal {
                return;
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    }

    fn spawn_lambda(
        self: &Arc<Self>,
        account: String,
        execution_id: String,
        step: usize,
        function_arn: String,
        payload: String,
    ) {
        if !self.inflight.lock().insert((execution_id.clone(), step)) {
            return;
        }
        let engine = self.clone();
        tokio::spawn(async move {
            let result = match &engine.delivery {
                Some(bus) => bus.invoke_lambda(&function_arn, &payload).await,
                None => None,
            };
            let outcome = match result {
                None => Err("Lambda invocation is not available".to_string()),
                Some(Err(e)) => Err(format!("Failed to invoke {function_arn}: {e}")),
                Some(Ok(out)) => match out.function_error {
                    Some(kind) => Err(format!(
                        "Function {function_arn} returned an error ({kind}): {}",
                        String::from_utf8_lossy(&out.payload)
                    )),
                    None => Ok(()),
                },
            };
            let changed = {
                let mut guard = engine.state.write();
                let acct = guard.get_or_create(&account);
                engine::lambda_finished(acct, &execution_id, step, &function_arn, outcome)
            };
            engine.inflight.lock().remove(&(execution_id, step));
            if changed {
                engine.save().await;
            }
            engine.notify.notify_waiters();
        });
    }

    /// Start drivers for executions restored from a snapshot (once).
    fn resume_restored(self: &Arc<Self>) {
        if self.resumed.swap(true, Ordering::SeqCst) {
            return;
        }
        let pending: Vec<(String, String)> = {
            let guard = self.state.read();
            guard
                .iter()
                .flat_map(|(acct, s)| {
                    s.executions
                        .values()
                        .filter(|e| !e.is_terminal())
                        .map(|e| (acct.to_string(), e.execution_id.clone()))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        for (acct, id) in pending {
            self.spawn_driver(acct, id);
        }
    }
}

pub struct ArcRegionSwitchService {
    engine: Arc<Engine>,
}

impl ArcRegionSwitchService {
    pub fn new(state: SharedArcRegionSwitchState) -> Self {
        Self {
            engine: Arc::new(Engine {
                state,
                snapshot_store: None,
                snapshot_lock: Arc::new(AsyncMutex::new(())),
                delivery: None,
                notify: Notify::new(),
                inflight: parking_lot::Mutex::new(InFlight::new()),
                driving: parking_lot::Mutex::new(HashSet::new()),
                resumed: AtomicBool::new(false),
            }),
        }
    }

    fn engine_mut(&mut self) -> &mut Engine {
        Arc::get_mut(&mut self.engine).expect("configure before first use")
    }

    pub fn with_snapshot_store(mut self, store: Arc<dyn SnapshotStore>) -> Self {
        self.engine_mut().snapshot_store = Some(store);
        self
    }

    /// The delivery bus `CustomActionLambda` steps invoke functions through.
    pub fn with_delivery(mut self, delivery: Arc<DeliveryBus>) -> Self {
        self.engine_mut().delivery = Some(delivery);
        self
    }

    /// Persist hook for the CloudFormation provisioner; `None` in memory mode.
    pub fn snapshot_hook(&self) -> Option<fakecloud_persistence::SnapshotHook> {
        let store = self.engine.snapshot_store.clone()?;
        let state = self.engine.state.clone();
        let lock = self.engine.snapshot_lock.clone();
        Some(Arc::new(move || {
            let state = state.clone();
            let store = store.clone();
            let lock = lock.clone();
            Box::pin(async move {
                crate::persistence::save_snapshot(&state, Some(store), &lock).await;
            })
        }))
    }
}

#[async_trait]
impl AwsService for ArcRegionSwitchService {
    fn service_name(&self) -> &str {
        "arc-region-switch"
    }

    async fn handle(&self, req: AwsRequest) -> Result<AwsResponse, AwsServiceError> {
        self.engine.resume_restored();
        let action = req.action.clone();
        let body = req.json_body();
        if let Err(msg) = crate::validate::validate_input(&action, &body) {
            return Err(validation(msg));
        }
        let body = if body.is_null() { json!({}) } else { body };
        let result = self.dispatch(&action, &req, &body);
        if is_mutating_action(&action)
            && matches!(result.as_ref(), Ok(resp) if resp.status.is_success())
        {
            self.engine.save().await;
            self.engine.notify.notify_waiters();
        }
        result
    }

    fn supported_actions(&self) -> &[&str] {
        ARC_REGION_SWITCH_ACTIONS
    }
}

// ---- errors ----------------------------------------------------------------

fn validation(msg: impl Into<String>) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::BAD_REQUEST, "ValidationException", msg.into())
}

fn not_found(msg: impl Into<String>) -> AwsServiceError {
    AwsServiceError::aws_error(
        StatusCode::NOT_FOUND,
        "ResourceNotFoundException",
        msg.into(),
    )
}

fn conflict(msg: impl Into<String>) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::CONFLICT, "ConflictException", msg.into())
}

fn illegal_argument(msg: impl Into<String>) -> AwsServiceError {
    AwsServiceError::aws_error(
        StatusCode::BAD_REQUEST,
        "IllegalArgumentException",
        msg.into(),
    )
}

fn illegal_state(msg: impl Into<String>) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::BAD_REQUEST, "IllegalStateException", msg.into())
}

fn plan_not_found(arn: &str) -> AwsServiceError {
    not_found(format!("Plan {arn} was not found"))
}

fn execution_not_found(id: &str) -> AwsServiceError {
    not_found(format!("Plan execution {id} was not found"))
}

// ---- helpers ---------------------------------------------------------------

fn s<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(Value::as_str)
}

fn page(
    items: &[Value],
    body: &Value,
    default_max: usize,
) -> Result<(Vec<Value>, Option<String>), AwsServiceError> {
    let max = body
        .get("maxResults")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(default_max);
    paginate_checked(items, s(body, "nextToken").filter(|t| !t.is_empty()), max)
        .map_err(|_| validation("The nextToken is not valid"))
}

fn with_token(mut v: Value, token: Option<String>) -> Value {
    if let (Some(t), Some(o)) = (token, v.as_object_mut()) {
        o.insert("nextToken".into(), t.into());
    }
    v
}

pub fn plan_arn(region: &str, account: &str, name: &str) -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let suffix: String = (0..6)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect();
    Arn::global_in(
        region,
        "arc-region-switch",
        account,
        &format!("plan/{name}:{suffix}"),
    )
    .to_string()
}

/// Checks the model can't express: Regions, workflow targets, triggers and
/// that each step's configuration matches its execution block type.
fn check_plan_semantics(plan: &Value) -> Result<(), AwsServiceError> {
    let regions = string_list(&plan["regions"]);
    if regions.len() == 2 && regions[0] == regions[1] {
        return Err(validation("The plan's two Regions must be different"));
    }
    match (s(plan, "recoveryApproach"), s(plan, "primaryRegion")) {
        (Some("activePassive"), None) => {
            return Err(validation(
                "primaryRegion is required when recoveryApproach is activePassive",
            ))
        }
        (_, Some(p)) if !regions.iter().any(|r| r == p) => {
            return Err(validation(format!(
                "primaryRegion {p} must be one of the plan's Regions"
            )))
        }
        _ => {}
    }
    for wf in plan["workflows"].as_array().into_iter().flatten() {
        if let Some(r) = s(wf, "workflowTargetRegion") {
            if !regions.iter().any(|x| x == r) {
                return Err(validation(format!(
                    "workflowTargetRegion {r} must be one of the plan's Regions"
                )));
            }
        }
        check_steps(&wf["steps"])?;
    }
    for t in plan["triggers"].as_array().into_iter().flatten() {
        if let Some(r) = s(t, "targetRegion") {
            if !regions.iter().any(|x| x == r) {
                return Err(validation(format!(
                    "Trigger targetRegion {r} must be one of the plan's Regions"
                )));
            }
        }
    }
    Ok(())
}

fn check_steps(steps: &Value) -> Result<(), AwsServiceError> {
    for step in steps.as_array().into_iter().flatten() {
        let kind = s(step, "executionBlockType").unwrap_or_default();
        let name = s(step, "name").unwrap_or_default();
        if name.is_empty() {
            return Err(validation("Every step must have a name"));
        }
        let Some((_, member)) = BLOCK_CONFIG_MEMBERS.iter().find(|(k, _)| *k == kind) else {
            continue;
        };
        if step["executionBlockConfiguration"].get(*member).is_none() {
            return Err(validation(format!(
                "Step {name} has executionBlockType {kind} but its executionBlockConfiguration does not set {member}"
            )));
        }
        if let Some(children) = step.pointer("/executionBlockConfiguration/parallelConfig/steps") {
            check_steps(children)?;
        }
    }
    Ok(())
}

/// The health checks a plan's `Route53HealthCheck` steps manage, keeping the
/// id and status of ones that already exist.
fn derive_health_checks(plan: &Value, existing: &[HealthCheck]) -> Vec<HealthCheck> {
    let regions = string_list(&plan["regions"]);
    let primary = s(plan, "primaryRegion");
    let active_passive = plan["recoveryApproach"] == "activePassive";
    let mut out: Vec<HealthCheck> = Vec::new();
    for step in engine::all_plan_steps(plan) {
        if step["executionBlockType"] != "Route53HealthCheck" {
            continue;
        }
        let cfg = &step["executionBlockConfiguration"]["route53HealthCheckConfig"];
        let zone = s(cfg, "hostedZoneId").unwrap_or_default().to_string();
        let record = s(cfg, "recordName").unwrap_or_default().to_string();
        let mut hc_regions: Vec<String> = cfg["recordSets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| s(r, "region").map(String::from))
            .collect();
        if hc_regions.is_empty() {
            hc_regions = regions.clone();
        }
        for region in hc_regions {
            if out
                .iter()
                .any(|h| h.hosted_zone_id == zone && h.record_name == record && h.region == region)
            {
                continue;
            }
            let kept = existing.iter().find(|h| {
                h.hosted_zone_id == zone && h.record_name == record && h.region == region
            });
            let status = match kept {
                Some(h) => h.status.clone(),
                None if !active_passive => "healthy".into(),
                None if primary == Some(region.as_str()) => "healthy".into(),
                None => "unhealthy".into(),
            };
            out.push(HealthCheck {
                hosted_zone_id: zone.clone(),
                record_name: record.clone(),
                health_check_id: kept
                    .map(|h| h.health_check_id.clone())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                region,
                status,
            });
        }
    }
    out
}

fn abbreviated_plan(state: &ArcRegionSwitchState, rec: &PlanRecord) -> Value {
    let p = &rec.plan;
    let mut out = Map::new();
    for key in [
        "arn",
        "owner",
        "name",
        "regions",
        "recoveryApproach",
        "primaryRegion",
        "version",
        "updatedAt",
        "description",
        "executionRole",
        "recoveryTimeObjectiveMinutes",
    ] {
        if let Some(v) = p.get(key).filter(|v| !v.is_null()) {
            out.insert(key.into(), v.clone());
        }
    }
    if let Some(active) = active_execution(state, rec.arn()) {
        out.insert(
            "activePlanExecution".into(),
            active.execution_id.clone().into(),
        );
    }
    Value::Object(out)
}

fn active_execution<'a>(state: &'a ArcRegionSwitchState, arn: &str) -> Option<&'a ExecutionRecord> {
    state
        .executions
        .values()
        .find(|e| e.plan_arn == arn && !e.is_terminal())
}

fn sorted_plans(state: &ArcRegionSwitchState) -> Vec<&PlanRecord> {
    let mut plans: Vec<&PlanRecord> = state.plans.values().collect();
    plans.sort_by(|a, b| {
        (a.plan["name"].as_str(), a.arn()).cmp(&(b.plan["name"].as_str(), b.arn()))
    });
    plans
}

// ---- operations ------------------------------------------------------------

impl ArcRegionSwitchService {
    fn dispatch(
        &self,
        action: &str,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let out = match action {
            "CreatePlan" => self.create_plan(req, body),
            "UpdatePlan" => self.update_plan(req, body),
            "GetPlan" => self.get_plan(req, body, false),
            "GetPlanInRegion" => self.get_plan(req, body, true),
            "DeletePlan" => self.delete_plan(req, body),
            "ListPlans" => self.list_plans(req, body, false),
            "ListPlansInRegion" => self.list_plans(req, body, true),
            "GetPlanEvaluationStatus" => self.get_plan_evaluation_status(req, body),
            "StartPlanExecution" => self.start_plan_execution(req, body),
            "GetPlanExecution" => self.get_plan_execution(req, body),
            "ListPlanExecutions" => self.list_plan_executions(req, body),
            "ListPlanExecutionEvents" => self.list_plan_execution_events(req, body),
            "ApprovePlanExecutionStep" => self.approve_plan_execution_step(req, body),
            "CancelPlanExecution" => self.cancel_plan_execution(req, body),
            "UpdatePlanExecution" => self.update_plan_execution(req, body),
            "UpdatePlanExecutionStep" => self.update_plan_execution_step(req, body),
            "ListRoute53HealthChecks" => self.list_route53_health_checks(req, body, false),
            "ListRoute53HealthChecksInRegion" => self.list_route53_health_checks(req, body, true),
            "ListServiceQuotaWarnings" => self.list_service_quota_warnings(req, body),
            "TagResource" => self.tag_resource(req, body),
            "UntagResource" => self.untag_resource(req, body),
            "ListTagsForResource" => self.list_tags_for_resource(req, body),
            _ => {
                return Err(AwsServiceError::action_not_implemented(
                    self.service_name(),
                    action,
                ))
            }
        }?;
        Ok(wire::respond(req, action, out))
    }

    fn write<R>(&self, req: &AwsRequest, f: impl FnOnce(&mut ArcRegionSwitchState) -> R) -> R {
        let mut guard = self.engine.state.write();
        f(guard.get_or_create(&req.account_id))
    }

    fn read<R>(&self, req: &AwsRequest, f: impl FnOnce(&ArcRegionSwitchState) -> R) -> R {
        let guard = self.engine.state.read();
        match guard.get(&req.account_id) {
            Some(acct) => f(acct),
            None => f(&ArcRegionSwitchState::default()),
        }
    }

    fn create_plan(&self, req: &AwsRequest, body: &Value) -> Result<Value, AwsServiceError> {
        check_plan_semantics(body)?;
        let name = s(body, "name").unwrap_or_default().to_string();
        let tags: std::collections::BTreeMap<String, String> = body["tags"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                    .collect()
            })
            .unwrap_or_default();
        self.write(req, |st| {
            if st.plans.values().any(|p| p.plan["name"] == name.as_str()) {
                return Err(validation(format!("A plan named {name} already exists")));
            }
            let arn = plan_arn(&req.region, &req.account_id, &name);
            let mut plan = Map::new();
            plan.insert("arn".into(), arn.clone().into());
            for key in ["name", "regions", "recoveryApproach", "primaryRegion"]
                .iter()
                .chain(MUTABLE_PLAN_MEMBERS)
            {
                if let Some(v) = body.get(*key).filter(|v| !v.is_null()) {
                    plan.insert((*key).into(), v.clone());
                }
            }
            plan.insert("owner".into(), req.account_id.clone().into());
            plan.insert("version".into(), "1".into());
            plan.insert("updatedAt".into(), engine::now().into());
            let plan = Value::Object(plan);
            let health_checks = derive_health_checks(&plan, &[]);
            st.plans.insert(
                arn,
                PlanRecord {
                    plan: plan.clone(),
                    tags,
                    health_checks,
                },
            );
            Ok(json!({ "plan": plan }))
        })
    }

    fn update_plan(&self, req: &AwsRequest, body: &Value) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default().to_string();
        self.write(req, |st| {
            let Some(rec) = st.plans.get(&arn) else {
                return Err(plan_not_found(&arn));
            };
            let mut plan = rec.plan.clone();
            {
                let o = plan.as_object_mut().expect("plan object");
                for key in MUTABLE_PLAN_MEMBERS {
                    match body.get(*key).filter(|v| !v.is_null()) {
                        Some(v) => o.insert((*key).into(), v.clone()),
                        None => o.remove(*key),
                    };
                }
            }
            check_plan_semantics(&plan)?;
            let version = rec.version().parse::<u64>().unwrap_or(1) + 1;
            plan["version"] = version.to_string().into();
            plan["updatedAt"] = engine::now().into();
            let health_checks = derive_health_checks(&plan, &rec.health_checks);
            let rec = st.plans.get_mut(&arn).expect("checked above");
            rec.plan = plan.clone();
            rec.health_checks = health_checks;
            Ok(json!({ "plan": plan }))
        })
    }

    fn get_plan(
        &self,
        req: &AwsRequest,
        body: &Value,
        in_region: bool,
    ) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default();
        self.read(req, |st| {
            let rec = st.plans.get(arn).ok_or_else(|| plan_not_found(arn))?;
            if in_region && !rec.regions().contains(&req.region) {
                return Err(not_found(format!(
                    "Plan {arn} is not available in Region {}",
                    req.region
                )));
            }
            Ok(json!({ "plan": rec.plan }))
        })
    }

    fn delete_plan(&self, req: &AwsRequest, body: &Value) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default().to_string();
        self.write(req, |st| {
            if !st.plans.contains_key(&arn) {
                return Err(plan_not_found(&arn));
            }
            if let Some(active) = active_execution(st, &arn) {
                return Err(illegal_state(format!(
                    "Plan {arn} has an active execution ({}); cancel it before deleting the plan",
                    active.execution_id
                )));
            }
            st.plans.remove(&arn);
            st.executions.retain(|_, e| e.plan_arn != arn);
            Ok(json!({}))
        })
    }

    fn list_plans(
        &self,
        req: &AwsRequest,
        body: &Value,
        in_region: bool,
    ) -> Result<Value, AwsServiceError> {
        let items: Vec<Value> = self.read(req, |st| {
            sorted_plans(st)
                .into_iter()
                .filter(|p| !in_region || p.regions().contains(&req.region))
                .map(|p| abbreviated_plan(st, p))
                .collect()
        });
        let (plans, token) = page(&items, body, 100)?;
        Ok(with_token(json!({ "plans": plans }), token))
    }

    fn get_plan_evaluation_status(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let arn = s(body, "planArn").unwrap_or_default();
        let (plan, status, warnings) = self.read(req, |st| {
            let rec = st.plans.get(arn).ok_or_else(|| plan_not_found(arn))?;
            let (status, warnings) = evaluate(st, &rec.plan);
            Ok::<_, AwsServiceError>((rec.plan.clone(), status, warnings))
        })?;
        let (warnings, token) = page(&warnings, body, 100)?;
        Ok(with_token(
            json!({
                "planArn": arn,
                "lastEvaluationTime": plan["updatedAt"],
                "lastEvaluatedVersion": plan["version"],
                "region": req.region,
                "evaluationState": status,
                "warnings": warnings,
            }),
            token,
        ))
    }

    fn start_plan_execution(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let arn = s(body, "planArn").unwrap_or_default().to_string();
        let target = s(body, "targetRegion").unwrap_or_default().to_string();
        let action = s(body, "action").unwrap_or_default().to_string();
        let mode = s(body, "mode").unwrap_or("graceful").to_string();
        let token = s(body, "clientToken").map(String::from);
        let started = self.write(req, |st| {
            let rec = st.plans.get(&arn).ok_or_else(|| plan_not_found(&arn))?;
            let respond = |e: &ExecutionRecord| {
                let mut v = json!({
                    "executionId": e.execution_id,
                    "plan": e.plan_arn,
                    "planVersion": e.version,
                });
                if let Some(r) = &e.activate_region {
                    v["activateRegion"] = r.clone().into();
                }
                if let Some(r) = &e.deactivate_region {
                    v["deactivateRegion"] = r.clone().into();
                }
                v
            };
            if let Some(t) = &token {
                if let Some(prev) = st
                    .executions
                    .values()
                    .find(|e| e.plan_arn == arn && e.client_token.as_deref() == Some(t))
                {
                    return Ok((respond(prev), None));
                }
            }
            if let Some(active) = active_execution(st, &arn) {
                return Err(conflict(format!(
                    "Plan {arn} already has an active execution ({})",
                    active.execution_id
                )));
            }
            let recovery = s(body, "recoveryExecutionId").map(String::from);
            if let Some(r) = &recovery {
                let id = r.rsplit('/').next().unwrap_or_default();
                if !st
                    .executions
                    .values()
                    .any(|e| e.plan_arn == arn && e.execution_id == id)
                {
                    return Err(illegal_argument(format!(
                        "Recovery execution {r} was not found for plan {arn}"
                    )));
                }
            }
            let exec = engine::build_execution(
                &rec.plan,
                &target,
                &action,
                &mode,
                s(body, "comment").map(String::from),
                &req.region,
                recovery,
                token.clone(),
            )
            .map_err(illegal_argument)?;
            let out = respond(&exec);
            let id = exec.execution_id.clone();
            st.executions.insert(id.clone(), exec);
            Ok((out, Some(id)))
        })?;
        let (out, new_id) = started;
        if let Some(id) = new_id {
            self.engine.spawn_driver(req.account_id.clone(), id);
        }
        Ok(out)
    }

    fn find_execution<'a>(
        st: &'a ArcRegionSwitchState,
        body: &Value,
    ) -> Result<&'a ExecutionRecord, AwsServiceError> {
        let arn = s(body, "planArn").unwrap_or_default();
        let id = s(body, "executionId").unwrap_or_default();
        st.executions
            .get(id)
            .filter(|e| e.plan_arn == arn)
            .ok_or_else(|| execution_not_found(id))
    }

    fn get_plan_execution(&self, req: &AwsRequest, body: &Value) -> Result<Value, AwsServiceError> {
        let (mut out, steps) = self.read(req, |st| {
            let e = Self::find_execution(st, body)?;
            let steps: Vec<Value> = e.steps.iter().map(|s| e.step_state(s)).collect();
            let mut out = e.abbreviated();
            out["plan"] = e.plan.clone();
            Ok::<_, AwsServiceError>((out, steps))
        })?;
        let (steps, token) = page(&steps, body, 100)?;
        out["stepStates"] = Value::Array(steps);
        Ok(with_token(out, token))
    }

    fn list_plan_executions(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let arn = s(body, "planArn").unwrap_or_default();
        let filter = s(body, "state");
        let items = self.read(req, |st| {
            if !st.plans.contains_key(arn) {
                return Err(plan_not_found(arn));
            }
            let mut execs: Vec<&ExecutionRecord> = st
                .executions
                .values()
                .filter(|e| e.plan_arn == arn)
                .filter(|e| filter.is_none_or(|f| e.state == f))
                .collect();
            execs.sort_by(|a, b| {
                b.start_time
                    .partial_cmp(&a.start_time)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.execution_id.cmp(&b.execution_id))
            });
            Ok(execs
                .into_iter()
                .map(ExecutionRecord::abbreviated)
                .collect::<Vec<_>>())
        })?;
        let (items, token) = page(&items, body, 100)?;
        Ok(with_token(json!({ "items": items }), token))
    }

    fn list_plan_execution_events(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let name = s(body, "name");
        let events = self.read(req, |st| {
            let e = Self::find_execution(st, body)?;
            Ok::<_, AwsServiceError>(
                e.events
                    .iter()
                    .filter(|ev| name.is_none_or(|n| ev["stepName"] == n))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })?;
        let (items, token) = page(&events, body, 100)?;
        Ok(with_token(json!({ "items": items }), token))
    }

    /// Run `f` on the execution the request names, which must not have ended.
    fn mutate_execution<R>(
        &self,
        req: &AwsRequest,
        body: &Value,
        f: impl FnOnce(&mut ExecutionRecord) -> Result<R, AwsServiceError>,
    ) -> Result<R, AwsServiceError> {
        self.write(req, |st| {
            Self::find_execution(st, body)?;
            let id = s(body, "executionId").unwrap_or_default();
            let exec = st.executions.get_mut(id).expect("found above");
            f(exec)
        })
    }

    fn approve_plan_execution_step(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let step_name = s(body, "stepName").unwrap_or_default();
        let approve = s(body, "approval") == Some("approve");
        let comment = s(body, "comment").map(String::from);
        self.mutate_execution(req, body, |exec| {
            let idx = exec
                .steps
                .iter()
                .position(|st| st.name == step_name)
                .ok_or_else(|| not_found(format!("Step {step_name} was not found")))?;
            if exec.steps[idx].status != "pendingApproval" {
                return Err(validation(format!(
                    "Step {step_name} is not waiting for approval (status {})",
                    exec.steps[idx].status
                )));
            }
            let extra = comment.map(|c| json!({"description": c}));
            if approve {
                engine::complete_step(exec, idx, "completed", extra);
                if exec.state == "pendingManualApproval" {
                    exec.state = "inProgress".into();
                }
            } else {
                exec.steps[idx].error = Some("The approval was declined".into());
                engine::complete_step(exec, idx, "failed", extra);
                exec.state = "failed".into();
                exec.end_time = Some(engine::now());
                engine::push_event(
                    exec,
                    "executionFailed",
                    None,
                    json!({"error": format!("Step {step_name} was declined")}),
                );
            }
            Ok(json!({}))
        })
    }

    fn cancel_plan_execution(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let comment = s(body, "comment").map(String::from);
        self.write(req, |st| {
            let root = Self::find_execution(st, body)?.execution_id.clone();
            // Cancel the execution and every child execution it started.
            let mut queue = vec![root];
            while let Some(id) = queue.pop() {
                let Some(exec) = st.executions.get_mut(&id) else {
                    continue;
                };
                if exec.is_terminal() {
                    continue;
                }
                let extra = comment
                    .as_ref()
                    .map(|c| json!({"description": c}))
                    .unwrap_or_else(|| json!({}));
                engine::push_event(exec, "executionCanceling", None, extra);
                for idx in 0..exec.steps.len() {
                    if matches!(
                        exec.steps[idx].status.as_str(),
                        "running" | "pendingApproval"
                    ) {
                        if let Some(child) = exec.steps[idx].child_execution_id.clone() {
                            queue.push(child);
                        }
                        engine::complete_step(exec, idx, "canceled", None);
                    }
                }
                exec.state = "canceled".into();
                exec.end_time = Some(engine::now());
                engine::push_event(exec, "executionCanceled", None, json!({}));
            }
            Ok(json!({}))
        })
    }

    fn update_plan_execution(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let action = s(body, "action").unwrap_or_default();
        let comment = s(body, "comment").map(String::from);
        self.mutate_execution(req, body, |exec| {
            if exec.is_terminal() {
                return Err(illegal_state(format!(
                    "Plan execution {} has already ended ({})",
                    exec.execution_id, exec.state
                )));
            }
            let extra = comment
                .map(|c| json!({"description": c}))
                .unwrap_or_else(|| json!({}));
            let state = exec.state.clone();
            match action {
                "pause" => {
                    if !matches!(state.as_str(), "inProgress" | "pendingManualApproval") {
                        return Err(illegal_state(format!(
                            "A plan execution in state {state} can't be paused"
                        )));
                    }
                    engine::push_event(exec, "executionPausing", None, extra);
                    exec.state = "pausedByOperator".into();
                    engine::push_event(exec, "executionPaused", None, json!({}));
                }
                "resume" => {
                    if !matches!(state.as_str(), "pausedByOperator" | "pausedByFailedStep") {
                        return Err(illegal_state(format!(
                            "A plan execution in state {state} can't be resumed"
                        )));
                    }
                    // Resuming after a failure retries the failed steps.
                    for st in exec.steps.iter_mut().filter(|s| s.status == "failed") {
                        st.status = "notStarted".into();
                        st.error = None;
                    }
                    exec.state = "inProgress".into();
                    engine::push_event(exec, "executionStarted", None, extra);
                }
                "switchToUngraceful" | "switchToGraceful" => {
                    let target = if action == "switchToUngraceful" {
                        "ungraceful"
                    } else {
                        "graceful"
                    };
                    if exec.mode == target {
                        return Err(illegal_state(format!(
                            "Plan execution {} is already {target}",
                            exec.execution_id
                        )));
                    }
                    exec.mode = target.into();
                    let kind = if target == "ungraceful" {
                        "executionBehaviorChangedToUngraceful"
                    } else {
                        "executionBehaviorChangedToGraceful"
                    };
                    engine::push_event(exec, kind, None, extra);
                }
                other => {
                    return Err(validation(format!("Unknown action {other}")));
                }
            }
            Ok(json!({}))
        })
    }

    fn update_plan_execution_step(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let step_name = s(body, "stepName").unwrap_or_default();
        let action = s(body, "actionToTake").unwrap_or_default();
        let comment = s(body, "comment").unwrap_or_default().to_string();
        self.mutate_execution(req, body, |exec| {
            let idx = exec
                .steps
                .iter()
                .position(|st| st.name == step_name)
                .ok_or_else(|| not_found(format!("Step {step_name} was not found")))?;
            if exec.is_terminal() {
                return Err(validation(format!(
                    "Plan execution {} has already ended ({})",
                    exec.execution_id, exec.state
                )));
            }
            let status = exec.steps[idx].status.clone();
            if matches!(status.as_str(), "completed" | "skipped" | "canceled") {
                return Err(validation(format!(
                    "Step {step_name} has already finished ({status})"
                )));
            }
            match action {
                "skip" => {
                    // Skip the step and anything still open beneath it.
                    let mut targets = vec![idx];
                    let mut i = 0;
                    while i < targets.len() {
                        let parent = targets[i];
                        for (j, s) in exec.steps.iter().enumerate() {
                            if s.parent == Some(parent) {
                                targets.push(j);
                            }
                        }
                        i += 1;
                    }
                    for j in targets {
                        let st = exec.steps[j].status.clone();
                        if !matches!(st.as_str(), "completed" | "skipped" | "canceled") {
                            engine::complete_step(
                                exec,
                                j,
                                "skipped",
                                Some(json!({"description": comment})),
                            );
                        }
                    }
                    if exec.state == "pausedByFailedStep"
                        && !exec.steps.iter().any(|s| s.status == "failed")
                    {
                        exec.state = "inProgress".into();
                    }
                }
                "switchToUngraceful" => {
                    exec.steps[idx].ungraceful = true;
                    if status != "notStarted" {
                        exec.steps[idx].step_mode = Some("ungraceful".into());
                    }
                    let snapshot = exec.steps[idx].clone();
                    engine::push_event(
                        exec,
                        "stepExecutionBehaviorChangedToUngraceful",
                        Some(&snapshot),
                        json!({"description": comment}),
                    );
                }
                other => return Err(validation(format!("Unknown actionToTake {other}"))),
            }
            Ok(json!({}))
        })
    }

    fn list_route53_health_checks(
        &self,
        req: &AwsRequest,
        body: &Value,
        in_region: bool,
    ) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default();
        let zone = s(body, "hostedZoneId");
        let record = s(body, "recordName");
        let items = self.read(req, |st| {
            let rec = st.plans.get(arn).ok_or_else(|| plan_not_found(arn))?;
            Ok::<_, AwsServiceError>(
                rec.health_checks
                    .iter()
                    .filter(|h| zone.is_none_or(|z| h.hosted_zone_id == z))
                    .filter(|h| record.is_none_or(|r| h.record_name == r))
                    .filter(|h| !in_region || h.region == req.region)
                    .map(HealthCheck::to_json)
                    .collect::<Vec<_>>(),
            )
        })?;
        let (items, token) = page(&items, body, 100)?;
        Ok(with_token(json!({ "healthChecks": items }), token))
    }

    fn list_service_quota_warnings(
        &self,
        _req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        // fakecloud imposes no service quotas on the resources a plan scales,
        // so no plan ever has a quota warning.
        let (items, token) = page(&[], body, 100)?;
        Ok(with_token(
            json!({ "serviceQuotaWarningSummaries": items }),
            token,
        ))
    }

    fn tag_resource(&self, req: &AwsRequest, body: &Value) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default();
        self.write(req, |st| {
            let rec = st.plans.get_mut(arn).ok_or_else(|| plan_not_found(arn))?;
            let mut tags = rec.tags.clone();
            for (k, v) in body["tags"].as_object().into_iter().flatten() {
                tags.insert(k.clone(), v.as_str().unwrap_or_default().to_string());
            }
            if tags.len() > 200 {
                return Err(validation("A plan can have at most 200 tags"));
            }
            rec.tags = tags;
            Ok(json!({}))
        })
    }

    fn untag_resource(&self, req: &AwsRequest, body: &Value) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default();
        self.write(req, |st| {
            let rec = st.plans.get_mut(arn).ok_or_else(|| plan_not_found(arn))?;
            for k in string_list(&body["resourceTagKeys"]) {
                rec.tags.remove(&k);
            }
            Ok(json!({}))
        })
    }

    fn list_tags_for_resource(
        &self,
        req: &AwsRequest,
        body: &Value,
    ) -> Result<Value, AwsServiceError> {
        let arn = s(body, "arn").unwrap_or_default();
        self.read(req, |st| {
            let rec = st.plans.get(arn).ok_or_else(|| plan_not_found(arn))?;
            Ok(json!({ "resourceTags": rec.tags }))
        })
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
