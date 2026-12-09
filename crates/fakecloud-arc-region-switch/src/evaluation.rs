//! Plan evaluation: the checks behind `GetPlanEvaluationStatus`.
//!
//! Region switch evaluates a plan after each change and reports warnings for
//! problems that would make an execution fail. fakecloud checks what it can
//! see without reaching into other services' state: every Region has the
//! workflows the recovery approach needs, child plans referenced by
//! `ARCRegionSwitchPlan` steps exist, triggers name alarms the plan
//! associates, and step names are unique within a workflow.

use std::collections::HashSet;

use serde_json::{json, Value};

use crate::engine::all_plan_steps;
use crate::state::{string_list, ArcRegionSwitchState};

pub fn evaluate(state: &ArcRegionSwitchState, plan: &Value) -> (String, Vec<Value>) {
    let version = plan["version"].as_str().unwrap_or("1").to_string();
    let updated = plan["updatedAt"].as_f64().unwrap_or_default();
    let mut warnings = Vec::new();
    let mut warn = |workflow: Option<(&str, Option<&str>)>,
                    step: Option<&str>,
                    resource: Option<&str>,
                    message: String| {
        let mut w = json!({
            "version": version,
            "warningStatus": "active",
            "warningUpdatedTime": updated,
            "warningMessage": message,
        });
        let o = w.as_object_mut().expect("object");
        if let Some((action, name)) = workflow {
            let mut wf = json!({"action": action});
            if let Some(n) = name {
                wf["name"] = n.into();
            }
            o.insert("workflow".into(), wf);
        }
        if let Some(s) = step {
            o.insert("stepName".into(), s.into());
        }
        if let Some(r) = resource {
            o.insert("resourceArn".into(), r.into());
        }
        warnings.push(w);
    };

    let regions = string_list(&plan["regions"]);
    let workflows: Vec<Value> = plan["workflows"].as_array().cloned().unwrap_or_default();
    let has_workflow = |action: &str, region: &str| {
        workflows.iter().any(|w| {
            w["workflowTargetAction"] == action
                && (w["workflowTargetRegion"].is_null() || w["workflowTargetRegion"] == region)
        })
    };
    let mut needed = vec!["activate"];
    if plan["recoveryApproach"] == "activeActive" {
        needed.push("deactivate");
    }
    for action in needed {
        for region in &regions {
            if !has_workflow(action, region) {
                warn(
                    Some((action, None)),
                    None,
                    None,
                    format!("The plan has no {action} workflow for Region {region}"),
                );
            }
        }
    }

    for wf in &workflows {
        let action = wf["workflowTargetAction"].as_str().unwrap_or_default();
        let region = wf["workflowTargetRegion"].as_str();
        let mut seen = HashSet::new();
        let single = json!({"workflows": [wf]});
        for step in all_plan_steps(&single) {
            let name = step["name"].as_str().unwrap_or_default().to_string();
            if !seen.insert(name.clone()) {
                warn(
                    Some((action, region)),
                    Some(&name),
                    None,
                    format!("Step name {name} is used more than once in this workflow"),
                );
            }
            if step["executionBlockType"] == "ARCRegionSwitchPlan" {
                let child = step
                    .pointer("/executionBlockConfiguration/regionSwitchPlanConfig/arn")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if child == plan["arn"] {
                    warn(
                        Some((action, region)),
                        Some(&name),
                        Some(child),
                        "A plan can't run itself as a child plan".to_string(),
                    );
                } else if !state.plans.contains_key(child) {
                    warn(
                        Some((action, region)),
                        Some(&name),
                        Some(child),
                        format!("Child plan {child} was not found"),
                    );
                }
            }
        }
    }

    let alarms: HashSet<String> = plan["associatedAlarms"]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    for trigger in plan["triggers"].as_array().into_iter().flatten() {
        for cond in trigger["conditions"].as_array().into_iter().flatten() {
            let alarm = cond["associatedAlarmName"].as_str().unwrap_or_default();
            if !alarms.contains(alarm) {
                warn(
                    None,
                    None,
                    None,
                    format!("Trigger condition refers to alarm {alarm}, which the plan doesn't associate"),
                );
            }
        }
    }

    let status = if warnings.is_empty() {
        "passed"
    } else {
        "actionRequired"
    };
    (status.to_string(), warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(workflows: Value) -> Value {
        json!({
            "arn": "arn:aws:arc-region-switch::123456789012:plan/p:abcdef",
            "version": "1",
            "regions": ["us-east-1", "us-west-2"],
            "recoveryApproach": "activePassive",
            "workflows": workflows,
        })
    }

    #[test]
    fn regionless_activate_workflow_passes() {
        let p = plan(json!([{"workflowTargetAction": "activate", "steps": []}]));
        let (status, w) = evaluate(&ArcRegionSwitchState::default(), &p);
        assert_eq!(status, "passed", "{w:?}");
    }

    #[test]
    fn missing_region_workflow_and_child_plan_are_flagged() {
        let p = plan(json!([{
            "workflowTargetAction": "activate",
            "workflowTargetRegion": "us-east-1",
            "steps": [{
                "name": "child",
                "executionBlockType": "ARCRegionSwitchPlan",
                "executionBlockConfiguration": {"regionSwitchPlanConfig": {
                    "arn": "arn:aws:arc-region-switch::123456789012:plan/missing:aaaaaa"
                }}
            }]
        }]));
        let (status, w) = evaluate(&ArcRegionSwitchState::default(), &p);
        assert_eq!(status, "actionRequired");
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w.iter().any(|x| x["stepName"] == "child"));
    }

    #[test]
    fn active_active_needs_deactivate() {
        let mut p = plan(json!([{"workflowTargetAction": "activate", "steps": []}]));
        p["recoveryApproach"] = json!("activeActive");
        let (_, w) = evaluate(&ArcRegionSwitchState::default(), &p);
        assert_eq!(w.len(), 2);
    }
}
