//! The plan execution engine.
//!
//! An execution walks the steps of the workflow it selected: top-level steps
//! run in order, the children of a `Parallel` step run together. [`tick`]
//! advances one execution as far as it can without waiting on anything
//! outside the state lock and reports the side effects the caller has to
//! carry out (invoking a Lambda function, driving a child execution).
//!
//! What each execution block does here:
//! - `ManualApproval` waits for `ApprovePlanExecutionStep`.
//! - `CustomActionLambda` invokes the function through fakecloud's Lambda
//!   service; a function error or a missing function fails the step.
//! - `ARCRegionSwitchPlan` starts an execution of the child plan and waits
//!   for it.
//! - `Route53HealthCheck` flips the plan's managed health checks so the
//!   activated Region reports healthy.
//! - `Parallel` runs its child steps concurrently.
//! - The resource blocks (EC2 Auto Scaling, ECS, EKS, Aurora, DocumentDB,
//!   Neptune, RDS, ARC routing controls, Lambda event source mappings, SSM
//!   commands) complete without changing the referenced resources.
//!
//! A failed step pauses the execution (`pausedByFailedStep`) until it is
//! resumed (the step is retried) or the step is skipped.

use std::collections::HashSet;

use serde_json::{json, Value};

use crate::state::{ArcRegionSwitchState, ExecutionRecord, StepRecord};

/// Work the caller has to do after a tick, outside the state lock.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// Invoke `function_arn` for step `step` of execution `execution_id`.
    Lambda {
        execution_id: String,
        step: usize,
        function_arn: String,
        payload: String,
    },
    /// Start driving the (new) execution `execution_id`.
    Drive { execution_id: String },
}

#[derive(Debug, Default)]
pub struct Tick {
    pub effects: Vec<Effect>,
    pub changed: bool,
    pub terminal: bool,
}

/// Identifies an in-flight Lambda invocation: (execution id, step index).
pub type InFlight = HashSet<(String, usize)>;

pub fn now() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

/// 16 lowercase hex characters, the shape of a Region switch execution id.
pub fn new_execution_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..16)
        .map(|_| std::char::from_digit(rng.gen_range(0..16), 16).unwrap_or('0'))
        .collect()
}

pub fn push_event(exec: &mut ExecutionRecord, kind: &str, step: Option<&StepRecord>, extra: Value) {
    let ts = now();
    let mut ev = json!({
        "eventId": uuid::Uuid::new_v4().to_string(),
        "timestamp": ts,
        "type": kind,
    });
    let o = ev.as_object_mut().expect("object");
    if let Some(prev) = exec
        .events
        .last()
        .and_then(|e| e["eventId"].as_str())
        .map(String::from)
    {
        o.insert("previousEventId".into(), prev.into());
    }
    if let Some(s) = step {
        o.insert("stepName".into(), s.name.clone().into());
        o.insert("executionBlockType".into(), s.block_type.clone().into());
    }
    if let Some(extra) = extra.as_object() {
        for (k, v) in extra {
            o.insert(k.clone(), v.clone());
        }
    }
    exec.events.push(ev);
    exec.updated_at = ts;
}

/// Flatten a workflow's steps (pre-order; `Parallel` children follow their
/// parent and point back at it).
pub fn flatten_steps(steps: &Value) -> Vec<StepRecord> {
    let mut out = Vec::new();
    flatten_into(steps, None, &mut out);
    out
}

fn flatten_into(steps: &Value, parent: Option<usize>, out: &mut Vec<StepRecord>) {
    for s in steps.as_array().into_iter().flatten() {
        let idx = out.len();
        out.push(StepRecord {
            name: s["name"].as_str().unwrap_or_default().to_string(),
            block_type: s["executionBlockType"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            config: s["executionBlockConfiguration"].clone(),
            parent,
            status: "notStarted".into(),
            start_time: None,
            end_time: None,
            step_mode: None,
            ungraceful: false,
            error: None,
            child_execution_id: None,
        });
        if let Some(children) = s.pointer("/executionBlockConfiguration/parallelConfig/steps") {
            flatten_into(children, Some(idx), out);
        }
    }
}

/// Every step document of a plan, nested `Parallel` children included.
pub fn all_plan_steps(plan: &Value) -> Vec<Value> {
    fn walk(steps: &Value, out: &mut Vec<Value>) {
        for s in steps.as_array().into_iter().flatten() {
            out.push(s.clone());
            if let Some(children) = s.pointer("/executionBlockConfiguration/parallelConfig/steps") {
                walk(children, out);
            }
        }
    }
    let mut out = Vec::new();
    for wf in plan["workflows"].as_array().into_iter().flatten() {
        walk(&wf["steps"], &mut out);
    }
    out
}

fn children_of(exec: &ExecutionRecord, idx: Option<usize>) -> Vec<usize> {
    exec.steps
        .iter()
        .enumerate()
        .filter(|(_, s)| s.parent == idx)
        .map(|(i, _)| i)
        .collect()
}

fn is_done(status: &str) -> bool {
    matches!(status, "completed" | "skipped")
}

/// Outcome of advancing a group of steps.
#[derive(PartialEq)]
enum Progress {
    Done,
    Waiting,
    Failed,
}

struct Ctx<'a> {
    inflight: &'a InFlight,
    effects: Vec<Effect>,
    changed: bool,
    new_children: Vec<ExecutionRecord>,
}

/// Advance execution `execution_id` as far as it can go.
pub fn tick(state: &mut ArcRegionSwitchState, execution_id: &str, inflight: &InFlight) -> Tick {
    let Some(mut exec) = state.executions.get(execution_id).cloned() else {
        return Tick {
            terminal: true,
            ..Default::default()
        };
    };
    if exec.is_terminal() {
        return Tick {
            terminal: true,
            ..Default::default()
        };
    }
    let mut ctx = Ctx {
        inflight,
        effects: Vec::new(),
        changed: false,
        new_children: Vec::new(),
    };
    if matches!(exec.state.as_str(), "inProgress" | "pendingManualApproval") {
        let top = children_of(&exec, None);
        match advance_sequence(state, &mut exec, &top, &mut ctx) {
            Progress::Done => {
                finish(&mut exec);
                ctx.changed = true;
            }
            Progress::Failed => {
                if exec.state != "failed" {
                    exec.state = "pausedByFailedStep".into();
                    push_event(
                        &mut exec,
                        "executionPaused",
                        None,
                        json!({
                            "description": "Execution paused because a step failed"
                        }),
                    );
                }
                ctx.changed = true;
            }
            Progress::Waiting => {
                let pending = exec.steps.iter().any(|s| s.status == "pendingApproval");
                let want = if pending {
                    "pendingManualApproval"
                } else {
                    "inProgress"
                };
                if exec.state != want {
                    exec.state = want.into();
                    if pending {
                        push_event(&mut exec, "executionPendingApproval", None, json!({}));
                    }
                    ctx.changed = true;
                }
            }
        }
    }
    let terminal = exec.is_terminal();
    for child in ctx.new_children.drain(..) {
        ctx.effects.push(Effect::Drive {
            execution_id: child.execution_id.clone(),
        });
        state.executions.insert(child.execution_id.clone(), child);
    }
    state.executions.insert(exec.execution_id.clone(), exec);
    Tick {
        effects: ctx.effects,
        changed: ctx.changed,
        terminal,
    }
}

fn advance_sequence(
    state: &mut ArcRegionSwitchState,
    exec: &mut ExecutionRecord,
    steps: &[usize],
    ctx: &mut Ctx,
) -> Progress {
    for &idx in steps {
        match advance_step(state, exec, idx, ctx) {
            Progress::Done => continue,
            other => return other,
        }
    }
    Progress::Done
}

fn advance_step(
    state: &mut ArcRegionSwitchState,
    exec: &mut ExecutionRecord,
    idx: usize,
    ctx: &mut Ctx,
) -> Progress {
    let status = exec.steps[idx].status.clone();
    if is_done(&status) {
        return Progress::Done;
    }
    match status.as_str() {
        "failed" => return Progress::Failed,
        "canceled" => return Progress::Waiting,
        "notStarted" => {
            start_step(state, exec, idx, ctx);
            ctx.changed = true;
        }
        _ => {}
    }
    let status = exec.steps[idx].status.clone();
    match status.as_str() {
        s if is_done(s) => Progress::Done,
        "failed" => Progress::Failed,
        "pendingApproval" => Progress::Waiting,
        "running" => match exec.steps[idx].block_type.as_str() {
            "Parallel" => {
                let kids = children_of(exec, Some(idx));
                let mut all_done = true;
                let mut failed = false;
                for k in kids {
                    match advance_step(state, exec, k, ctx) {
                        Progress::Done => {}
                        Progress::Waiting => all_done = false,
                        Progress::Failed => {
                            all_done = false;
                            failed = true;
                        }
                    }
                }
                if failed {
                    Progress::Failed
                } else if all_done {
                    complete_step(exec, idx, "completed", None);
                    ctx.changed = true;
                    Progress::Done
                } else {
                    Progress::Waiting
                }
            }
            "CustomActionLambda" => {
                let key = (exec.execution_id.clone(), idx);
                if !ctx.inflight.contains(&key)
                    && !ctx.effects.iter().any(|e| {
                        matches!(e, Effect::Lambda { execution_id, step, .. }
                            if *execution_id == key.0 && *step == idx)
                    })
                {
                    queue_lambda(exec, idx, ctx);
                }
                Progress::Waiting
            }
            "ARCRegionSwitchPlan" => child_progress(state, exec, idx, ctx),
            _ => Progress::Waiting,
        },
        _ => Progress::Waiting,
    }
}

fn ungraceful(exec: &ExecutionRecord, idx: usize) -> bool {
    exec.mode == "ungraceful" || exec.steps[idx].ungraceful
}

/// The `ungraceful.behavior` of a block that can be skipped in ungraceful
/// mode (`CustomActionLambda`, `LambdaEventSourceMapping`, `SSMSendCommand`).
fn skips_when_ungraceful(step: &StepRecord) -> bool {
    let cfg = match step.block_type.as_str() {
        "CustomActionLambda" => &step.config["customActionLambdaConfig"],
        "LambdaEventSourceMapping" => &step.config["lambdaEventSourceMappingConfig"],
        "SSMSendCommand" => &step.config["ssmSendCommandConfig"],
        _ => return false,
    };
    let ungraceful = &cfg["ungraceful"];
    if ungraceful.is_null() {
        return false;
    }
    ungraceful["behavior"].as_str().unwrap_or("skip") == "skip"
}

fn start_step(
    state: &mut ArcRegionSwitchState,
    exec: &mut ExecutionRecord,
    idx: usize,
    ctx: &mut Ctx,
) {
    let mode = if ungraceful(exec, idx) {
        "ungraceful"
    } else {
        "graceful"
    };
    {
        let s = &mut exec.steps[idx];
        s.status = "running".into();
        s.start_time = Some(now());
        s.end_time = None;
        s.error = None;
        s.step_mode = Some(mode.into());
    }
    let snapshot = exec.steps[idx].clone();
    push_event(exec, "stepStarted", Some(&snapshot), json!({}));

    if mode == "ungraceful" && skips_when_ungraceful(&snapshot) {
        complete_step(exec, idx, "skipped", None);
        return;
    }
    match snapshot.block_type.as_str() {
        "ManualApproval" => {
            exec.steps[idx].status = "pendingApproval".into();
            push_event(exec, "stepPendingApproval", Some(&snapshot), json!({}));
        }
        "Parallel" => {}
        "CustomActionLambda" => queue_lambda(exec, idx, ctx),
        "ARCRegionSwitchPlan" => start_child(state, exec, idx, ctx),
        "Route53HealthCheck" => {
            let resources = flip_health_checks(state, exec, &snapshot);
            complete_step(
                exec,
                idx,
                "completed",
                Some(json!({"resources": resources})),
            );
        }
        _ => complete_step(exec, idx, "completed", None),
    }
}

pub fn complete_step(exec: &mut ExecutionRecord, idx: usize, status: &str, extra: Option<Value>) {
    {
        let s = &mut exec.steps[idx];
        s.status = status.into();
        s.end_time = Some(now());
    }
    let snapshot = exec.steps[idx].clone();
    let kind = match status {
        "completed" => "stepSucceeded",
        "skipped" => "stepSkipped",
        "failed" => "stepFailed",
        "canceled" => "stepCanceled",
        _ => "stepUpdate",
    };
    let mut extra = extra.unwrap_or_else(|| json!({}));
    if let (Some(err), Some(o)) = (&snapshot.error, extra.as_object_mut()) {
        o.insert("error".into(), err.clone().into());
    }
    push_event(exec, kind, Some(&snapshot), extra);
}

pub fn fail_step(exec: &mut ExecutionRecord, idx: usize, error: &str) {
    exec.steps[idx].error = Some(error.to_string());
    complete_step(exec, idx, "failed", None);
}

/// Region a `CustomActionLambda` step targets, per its `regionToRun`.
fn region_to_run(exec: &ExecutionRecord, which: &str) -> String {
    let activating = exec
        .activate_region
        .clone()
        .unwrap_or_else(|| exec.target_region.clone());
    let deactivating = exec
        .deactivate_region
        .clone()
        .unwrap_or_else(|| exec.target_region.clone());
    match which {
        "deactivatingRegion" | "inactiveRegion" => deactivating,
        _ => activating,
    }
}

fn arn_region(arn: &str) -> Option<&str> {
    arn.split(':').nth(3).filter(|r| !r.is_empty())
}

fn queue_lambda(exec: &mut ExecutionRecord, idx: usize, ctx: &mut Ctx) {
    let cfg = exec.steps[idx].config["customActionLambdaConfig"].clone();
    let region = region_to_run(exec, cfg["regionToRun"].as_str().unwrap_or_default());
    let lambdas: Vec<Value> = cfg["lambdas"].as_array().cloned().unwrap_or_default();
    let chosen = lambdas
        .iter()
        .find(|l| l["arn"].as_str().and_then(arn_region) == Some(region.as_str()))
        .or_else(|| lambdas.first())
        .cloned()
        .unwrap_or(Value::Null);
    let Some(function_arn) = chosen["arn"].as_str().map(String::from) else {
        fail_step(exec, idx, "No Lambda function is configured for this step");
        return;
    };
    let payload = match chosen["payload"].as_str() {
        Some(p) => p.to_string(),
        None => json!({
            "planArn": exec.plan_arn,
            "executionId": exec.execution_id,
            "executionAction": exec.action,
            "executionMode": exec.mode,
            "targetRegion": exec.target_region,
            "regionToRun": region,
            "stepName": exec.steps[idx].name,
        })
        .to_string(),
    };
    ctx.effects.push(Effect::Lambda {
        execution_id: exec.execution_id.clone(),
        step: idx,
        function_arn,
        payload,
    });
}

/// Record the outcome of a Lambda invocation for a still-running step.
pub fn lambda_finished(
    state: &mut ArcRegionSwitchState,
    execution_id: &str,
    idx: usize,
    function_arn: &str,
    outcome: Result<(), String>,
) -> bool {
    let Some(exec) = state.executions.get_mut(execution_id) else {
        return false;
    };
    if exec.steps.get(idx).map(|s| s.status.as_str()) != Some("running") {
        return false;
    }
    match outcome {
        Ok(()) => complete_step(
            exec,
            idx,
            "completed",
            Some(json!({"resources": [function_arn]})),
        ),
        Err(e) => {
            exec.steps[idx].error = Some(e);
            complete_step(
                exec,
                idx,
                "failed",
                Some(json!({"resources": [function_arn]})),
            );
        }
    }
    true
}

fn start_child(
    state: &mut ArcRegionSwitchState,
    exec: &mut ExecutionRecord,
    idx: usize,
    ctx: &mut Ctx,
) {
    let child_arn = exec.steps[idx].config["regionSwitchPlanConfig"]["arn"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let Some(child_plan) = state.plans.get(&child_arn) else {
        fail_step(exec, idx, &format!("Child plan {child_arn} was not found"));
        return;
    };
    let busy = state
        .executions
        .values()
        .any(|e| e.plan_arn == child_arn && !e.is_terminal())
        || ctx.new_children.iter().any(|e| e.plan_arn == child_arn);
    if busy {
        fail_step(
            exec,
            idx,
            &format!("Child plan {child_arn} already has an active execution"),
        );
        return;
    }
    let plan = child_plan.plan.clone();
    match build_execution(
        &plan,
        &exec.target_region,
        &exec.action,
        &exec.mode,
        exec.comment.clone(),
        &exec.execution_region,
        None,
        None,
    ) {
        Ok(mut child) => {
            child.parent_execution_id = Some(exec.execution_id.clone());
            exec.steps[idx].child_execution_id = Some(child.execution_id.clone());
            let snapshot = exec.steps[idx].clone();
            push_event(
                exec,
                "stepUpdate",
                Some(&snapshot),
                json!({
                    "resources": [child_arn],
                    "description": format!("Started child plan execution {}", child.execution_id),
                }),
            );
            ctx.new_children.push(child);
        }
        Err(e) => fail_step(exec, idx, &e),
    }
}

fn child_progress(
    state: &mut ArcRegionSwitchState,
    exec: &mut ExecutionRecord,
    idx: usize,
    ctx: &mut Ctx,
) -> Progress {
    let Some(child_id) = exec.steps[idx].child_execution_id.clone() else {
        start_child(state, exec, idx, ctx);
        ctx.changed = true;
        return match exec.steps[idx].status.as_str() {
            "failed" => Progress::Failed,
            _ => Progress::Waiting,
        };
    };
    let child_state = state
        .executions
        .get(&child_id)
        .map(|c| c.state.clone())
        .or_else(|| {
            ctx.new_children
                .iter()
                .find(|c| c.execution_id == child_id)
                .map(|c| c.state.clone())
        });
    match child_state.as_deref() {
        Some("completed" | "completedWithExceptions") => {
            complete_step(exec, idx, "completed", None);
            ctx.changed = true;
            Progress::Done
        }
        Some("failed" | "canceled" | "planExecutionTimedOut") | None => {
            let msg = format!(
                "Child plan execution {child_id} ended in state {}",
                child_state.as_deref().unwrap_or("unknown")
            );
            fail_step(exec, idx, &msg);
            ctx.changed = true;
            Progress::Failed
        }
        Some("pendingManualApproval") => {
            if !exec.events.iter().any(|e| {
                e["type"] == "executionPendingChildPlanManualApproval"
                    && e["stepName"] == exec.steps[idx].name.as_str()
            }) {
                let snapshot = exec.steps[idx].clone();
                push_event(
                    exec,
                    "executionPendingChildPlanManualApproval",
                    Some(&snapshot),
                    json!({}),
                );
                ctx.changed = true;
            }
            Progress::Waiting
        }
        _ => Progress::Waiting,
    }
}

/// Point the plan's managed health checks for this step's record at the
/// Region being activated.
fn flip_health_checks(
    state: &mut ArcRegionSwitchState,
    exec: &ExecutionRecord,
    step: &StepRecord,
) -> Vec<String> {
    let cfg = &step.config["route53HealthCheckConfig"];
    let zone = cfg["hostedZoneId"].as_str().unwrap_or_default();
    let record = cfg["recordName"].as_str().unwrap_or_default();
    let active_passive = exec.plan["recoveryApproach"] == "activePassive";
    let Some(plan) = state.plans.get_mut(&exec.plan_arn) else {
        return Vec::new();
    };
    let mut touched = Vec::new();
    for hc in plan
        .health_checks
        .iter_mut()
        .filter(|h| h.hosted_zone_id == zone && h.record_name == record)
    {
        let is_target = hc.region == exec.target_region;
        let new = match exec.action.as_str() {
            "activate" if is_target => Some("healthy"),
            "activate" if active_passive => Some("unhealthy"),
            "deactivate" if is_target => Some("unhealthy"),
            "deactivate" if active_passive => Some("healthy"),
            _ => None,
        };
        if let Some(new) = new {
            hc.status = new.into();
            touched.push(hc.health_check_id.clone());
        }
    }
    touched
}

fn finish(exec: &mut ExecutionRecord) {
    let end = now();
    let skipped = exec.steps.iter().any(|s| s.status == "skipped");
    exec.state = if skipped {
        "completedWithExceptions"
    } else {
        "completed"
    }
    .into();
    exec.end_time = Some(end);
    if exec.action == "activate" {
        let secs = (end - exec.start_time).max(0.0).round() as u64;
        exec.actual_recovery_time = Some(iso_duration(secs));
    }
    push_event(exec, "executionSucceeded", None, json!({}));
}

/// Seconds as an ISO 8601 duration (`PT1H2M3S`, `PT0S`).
pub fn iso_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let mut out = String::from("PT");
    if h > 0 {
        out.push_str(&format!("{h}H"));
    }
    if m > 0 {
        out.push_str(&format!("{m}M"));
    }
    if s > 0 || (h == 0 && m == 0) {
        out.push_str(&format!("{s}S"));
    }
    out
}

/// The Regions an execution activates and deactivates.
pub fn regions_for(plan: &Value, target: &str, action: &str) -> (Option<String>, Option<String>) {
    let active_passive = plan["recoveryApproach"] == "activePassive";
    let other = plan["regions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|r| *r != target)
        .map(String::from);
    match (action, active_passive) {
        ("activate", true) => (Some(target.into()), other),
        ("activate", false) => (Some(target.into()), None),
        ("deactivate", true) => (other, Some(target.into())),
        ("deactivate", false) => (None, Some(target.into())),
        _ => (None, None),
    }
}

/// The workflow `action` runs when targeting `target`: a workflow for that
/// Region wins over a Region-less one.
pub fn select_workflow<'a>(plan: &'a Value, target: &str, action: &str) -> Option<&'a Value> {
    let wfs = plan["workflows"].as_array()?;
    let matching = |w: &&Value| w["workflowTargetAction"] == action;
    wfs.iter()
        .filter(matching)
        .find(|w| w["workflowTargetRegion"] == target)
        .or_else(|| {
            wfs.iter()
                .filter(matching)
                .find(|w| w["workflowTargetRegion"].is_null())
        })
}

/// Build (but do not store) a new execution of `plan`. `Err` carries the
/// `IllegalArgumentException` message.
#[allow(clippy::too_many_arguments)]
pub fn build_execution(
    plan: &Value,
    target: &str,
    action: &str,
    mode: &str,
    comment: Option<String>,
    execution_region: &str,
    recovery_execution_id: Option<String>,
    client_token: Option<String>,
) -> Result<ExecutionRecord, String> {
    let plan_arn = plan["arn"].as_str().unwrap_or_default().to_string();
    let in_plan = plan["regions"]
        .as_array()
        .is_some_and(|r| r.iter().any(|x| x == target));
    if !in_plan {
        return Err(format!(
            "Target Region {target} is not one of the Regions of plan {plan_arn}"
        ));
    }
    let Some(workflow) = select_workflow(plan, target, action) else {
        return Err(format!(
            "Plan {plan_arn} has no {action} workflow for Region {target}"
        ));
    };
    let (activate, deactivate) = regions_for(plan, target, action);
    let start = now();
    let mut exec = ExecutionRecord {
        plan_arn,
        execution_id: new_execution_id(),
        plan: plan.clone(),
        version: plan["version"].as_str().unwrap_or("1").to_string(),
        comment,
        start_time: start,
        end_time: None,
        updated_at: start,
        mode: mode.to_string(),
        state: "inProgress".into(),
        action: action.to_string(),
        execution_region: execution_region.to_string(),
        target_region: target.to_string(),
        activate_region: activate,
        deactivate_region: deactivate,
        recovery_execution_id,
        actual_recovery_time: None,
        client_token,
        parent_execution_id: None,
        steps: flatten_steps(&workflow["steps"]),
        events: Vec::new(),
    };
    push_event(&mut exec, "executionPending", None, json!({}));
    push_event(&mut exec, "executionStarted", None, json!({}));
    Ok(exec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PlanRecord;

    fn step(name: &str, kind: &str, cfg: Value) -> Value {
        json!({"name": name, "executionBlockType": kind, "executionBlockConfiguration": cfg})
    }

    fn approval(name: &str) -> Value {
        step(
            name,
            "ManualApproval",
            json!({"executionApprovalConfig": {"approvalRole": "arn:aws:iam::123456789012:role/a"}}),
        )
    }

    fn noop(name: &str) -> Value {
        step(
            name,
            "EC2AutoScaling",
            json!({"ec2AsgCapacityIncreaseConfig": {"asgs": []}}),
        )
    }

    fn lambda(name: &str, ungraceful: bool) -> Value {
        let mut cfg = json!({
            "lambdas": [
                {"arn": "arn:aws:lambda:us-east-1:123456789012:function:east"},
                {"arn": "arn:aws:lambda:us-west-2:123456789012:function:west"}
            ],
            "retryIntervalMinutes": 1.0,
            "regionToRun": "activatingRegion"
        });
        if ungraceful {
            cfg["ungraceful"] = json!({"behavior": "skip"});
        }
        step(
            name,
            "CustomActionLambda",
            json!({"customActionLambdaConfig": cfg}),
        )
    }

    fn plan_with(arn: &str, steps: Vec<Value>) -> Value {
        json!({
            "arn": arn,
            "name": "p",
            "version": "1",
            "regions": ["us-east-1", "us-west-2"],
            "recoveryApproach": "activePassive",
            "primaryRegion": "us-east-1",
            "workflows": [{"workflowTargetAction": "activate", "steps": steps}]
        })
    }

    const ARN: &str = "arn:aws:arc-region-switch::123456789012:plan/p:abcdef";

    fn start(state: &mut ArcRegionSwitchState, plan: &Value, mode: &str) -> String {
        state.plans.insert(
            plan["arn"].as_str().unwrap().to_string(),
            PlanRecord {
                plan: plan.clone(),
                tags: Default::default(),
                health_checks: Vec::new(),
            },
        );
        let exec = build_execution(
            plan,
            "us-west-2",
            "activate",
            mode,
            None,
            "us-east-1",
            None,
            None,
        )
        .unwrap();
        let id = exec.execution_id.clone();
        state.executions.insert(id.clone(), exec);
        id
    }

    fn status(state: &ArcRegionSwitchState, id: &str, step: &str) -> String {
        state.executions[id]
            .steps
            .iter()
            .find(|s| s.name == step)
            .unwrap()
            .status
            .clone()
    }

    #[test]
    fn resource_steps_complete_in_one_tick() {
        let mut s = ArcRegionSwitchState::default();
        let id = start(
            &mut s,
            &plan_with(ARN, vec![noop("a"), noop("b")]),
            "graceful",
        );
        let t = tick(&mut s, &id, &InFlight::new());
        assert!(t.terminal && t.changed);
        let e = &s.executions[&id];
        assert_eq!(e.state, "completed");
        assert_eq!(e.actual_recovery_time.as_deref(), Some("PT0S"));
        assert_eq!(e.activate_region.as_deref(), Some("us-west-2"));
        assert_eq!(e.deactivate_region.as_deref(), Some("us-east-1"));
    }

    #[test]
    fn manual_approval_waits() {
        let mut s = ArcRegionSwitchState::default();
        let id = start(
            &mut s,
            &plan_with(ARN, vec![approval("ok"), noop("after")]),
            "graceful",
        );
        let t = tick(&mut s, &id, &InFlight::new());
        assert!(!t.terminal);
        assert_eq!(s.executions[&id].state, "pendingManualApproval");
        assert_eq!(status(&s, &id, "after"), "notStarted");
        let idx = 0;
        complete_step(s.executions.get_mut(&id).unwrap(), idx, "completed", None);
        tick(&mut s, &id, &InFlight::new());
        assert_eq!(s.executions[&id].state, "completed");
    }

    #[test]
    fn lambda_picks_activating_region_and_failure_pauses() {
        let mut s = ArcRegionSwitchState::default();
        let id = start(
            &mut s,
            &plan_with(ARN, vec![lambda("l", false)]),
            "graceful",
        );
        let t = tick(&mut s, &id, &InFlight::new());
        let Effect::Lambda {
            function_arn, step, ..
        } = &t.effects[0]
        else {
            panic!("{:?}", t.effects)
        };
        assert!(function_arn.ends_with("function:west"));
        // In flight: no second invocation queued.
        let mut inflight = InFlight::new();
        inflight.insert((id.clone(), *step));
        assert!(tick(&mut s, &id, &inflight).effects.is_empty());
        lambda_finished(&mut s, &id, *step, function_arn, Err("boom".into()));
        tick(&mut s, &id, &InFlight::new());
        assert_eq!(s.executions[&id].state, "pausedByFailedStep");
    }

    #[test]
    fn ungraceful_skips_lambda_and_completes_with_exceptions() {
        let mut s = ArcRegionSwitchState::default();
        let id = start(
            &mut s,
            &plan_with(ARN, vec![lambda("l", true)]),
            "ungraceful",
        );
        let t = tick(&mut s, &id, &InFlight::new());
        assert!(t.effects.is_empty());
        assert_eq!(status(&s, &id, "l"), "skipped");
        assert_eq!(s.executions[&id].state, "completedWithExceptions");
    }

    #[test]
    fn parallel_runs_children_together() {
        let mut s = ArcRegionSwitchState::default();
        let par = step(
            "par",
            "Parallel",
            json!({"parallelConfig": {"steps": [approval("x"), noop("y")]}}),
        );
        let id = start(&mut s, &plan_with(ARN, vec![par, noop("z")]), "graceful");
        tick(&mut s, &id, &InFlight::new());
        assert_eq!(status(&s, &id, "y"), "completed");
        assert_eq!(status(&s, &id, "x"), "pendingApproval");
        assert_eq!(status(&s, &id, "par"), "running");
        assert_eq!(status(&s, &id, "z"), "notStarted");
        complete_step(s.executions.get_mut(&id).unwrap(), 1, "completed", None);
        tick(&mut s, &id, &InFlight::new());
        assert_eq!(s.executions[&id].state, "completed");
    }

    #[test]
    fn child_plan_runs_and_parent_waits() {
        let mut s = ArcRegionSwitchState::default();
        let child_arn = "arn:aws:arc-region-switch::123456789012:plan/c:zzzzzz";
        let child = plan_with(child_arn, vec![approval("child-ok")]);
        s.plans.insert(
            child_arn.into(),
            PlanRecord {
                plan: child,
                tags: Default::default(),
                health_checks: Vec::new(),
            },
        );
        let parent = plan_with(
            ARN,
            vec![step(
                "run-child",
                "ARCRegionSwitchPlan",
                json!({"regionSwitchPlanConfig": {"arn": child_arn}}),
            )],
        );
        let id = start(&mut s, &parent, "graceful");
        let t = tick(&mut s, &id, &InFlight::new());
        let Effect::Drive { execution_id } = &t.effects[0] else {
            panic!()
        };
        let child_id = execution_id.clone();
        tick(&mut s, &child_id, &InFlight::new());
        assert_eq!(s.executions[&child_id].state, "pendingManualApproval");
        tick(&mut s, &id, &InFlight::new());
        assert!(s.executions[&id]
            .events
            .iter()
            .any(|e| e["type"] == "executionPendingChildPlanManualApproval"));
        complete_step(
            s.executions.get_mut(&child_id).unwrap(),
            0,
            "completed",
            None,
        );
        tick(&mut s, &child_id, &InFlight::new());
        tick(&mut s, &id, &InFlight::new());
        assert_eq!(s.executions[&id].state, "completed");
    }

    #[test]
    fn missing_child_plan_fails_step() {
        let mut s = ArcRegionSwitchState::default();
        let parent = plan_with(
            ARN,
            vec![step(
                "run-child",
                "ARCRegionSwitchPlan",
                json!({"regionSwitchPlanConfig": {"arn": "arn:aws:arc-region-switch::123456789012:plan/x:aaaaaa"}}),
            )],
        );
        let id = start(&mut s, &parent, "graceful");
        tick(&mut s, &id, &InFlight::new());
        assert_eq!(s.executions[&id].state, "pausedByFailedStep");
    }

    #[test]
    fn workflow_selection_prefers_region_specific() {
        let plan = json!({
            "workflows": [
                {"workflowTargetAction": "activate", "steps": [noop("generic")]},
                {"workflowTargetAction": "activate", "workflowTargetRegion": "us-west-2", "steps": [noop("west")]}
            ]
        });
        let wf = select_workflow(&plan, "us-west-2", "activate").unwrap();
        assert_eq!(wf["steps"][0]["name"], "west");
        let wf = select_workflow(&plan, "us-east-1", "activate").unwrap();
        assert_eq!(wf["steps"][0]["name"], "generic");
        assert!(select_workflow(&plan, "us-east-1", "deactivate").is_none());
    }

    #[test]
    fn durations_render_as_iso() {
        assert_eq!(iso_duration(0), "PT0S");
        assert_eq!(iso_duration(61), "PT1M1S");
        assert_eq!(iso_duration(3600), "PT1H");
    }

    #[test]
    fn events_are_chained() {
        let mut s = ArcRegionSwitchState::default();
        let id = start(&mut s, &plan_with(ARN, vec![noop("a")]), "graceful");
        tick(&mut s, &id, &InFlight::new());
        let ev = &s.executions[&id].events;
        for w in ev.windows(2) {
            assert_eq!(w[1]["previousEventId"], w[0]["eventId"]);
        }
    }
}
