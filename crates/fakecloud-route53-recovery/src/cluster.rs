//! Route 53 ARC cluster data plane (`route53-recovery-cluster`, awsJson1_0,
//! target prefix `ToggleCustomerAPI`): read and switch routing control states.
//!
//! Real clients call one of a cluster's five regional endpoints (with a `/v1`
//! path); every cluster here advertises the fakecloud endpoint, so the request
//! path is ignored and dispatch keys off `X-Amz-Target`. Every state change is
//! checked against the control panel's safety rules (see [`crate::rules`]); a
//! change that would violate one is rejected with `ConflictException` naming
//! the rule, unless the caller lists it in `SafetyRulesToOverride`.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use fakecloud_core::service::{AwsRequest, AwsResponse, AwsService, AwsServiceError};

use crate::common::{
    cluster_conflict, cluster_not_found, is_mutating, ok, page_params, paginate, parse_body,
    validation, Core,
};
use crate::rules::check_update;
use crate::validate::cluster_model;

/// Every operation in the `route53-recovery-cluster` model (4).
pub const CLUSTER_ACTIONS: &[&str] = &[
    "GetRoutingControlState",
    "ListRoutingControls",
    "UpdateRoutingControlState",
    "UpdateRoutingControlStates",
];

/// The `route53-recovery-cluster` awsJson1_0 service.
pub struct Route53RecoveryClusterService {
    core: Arc<Core>,
}

impl Route53RecoveryClusterService {
    pub(crate) fn from_core(core: Arc<Core>) -> Self {
        Self { core }
    }
}

#[async_trait]
impl AwsService for Route53RecoveryClusterService {
    fn service_name(&self) -> &str {
        "route53-recovery-cluster"
    }

    async fn handle(&self, req: AwsRequest) -> Result<AwsResponse, AwsServiceError> {
        let action = req.action.clone();
        let settled = self.core.reconcile(&req.account_id);
        let result = self.dispatch(&action, &req);
        let success = matches!(result.as_ref(), Ok(r) if r.status.is_success());
        if settled || (is_mutating(&action) && success) {
            self.core.save().await;
        }
        result
    }

    fn supported_actions(&self) -> &[&str] {
        CLUSTER_ACTIONS
    }
}

impl Route53RecoveryClusterService {
    fn dispatch(&self, action: &str, req: &AwsRequest) -> Result<AwsResponse, AwsServiceError> {
        if !CLUSTER_ACTIONS.contains(&action) {
            return Err(AwsServiceError::action_not_implemented(
                "route53-recovery-cluster",
                action,
            ));
        }
        let body = parse_body(req)?;
        cluster_model()
            .validate(action, &body)
            .map_err(|m| validation(&m))?;
        let account = req.account_id.as_str();
        match action {
            "GetRoutingControlState" => self.get_state(account, &body),
            "ListRoutingControls" => self.list_routing_controls(account, &body),
            "UpdateRoutingControlState" => {
                let arn = str_field(&body, "RoutingControlArn");
                let state = str_field(&body, "RoutingControlState");
                self.update_states(account, vec![(arn, state)], &body)
            }
            _ => {
                let changes = body["UpdateRoutingControlStateEntries"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|e| {
                        (
                            str_field(e, "RoutingControlArn"),
                            str_field(e, "RoutingControlState"),
                        )
                    })
                    .collect();
                self.update_states(account, changes, &body)
            }
        }
    }

    fn get_state(&self, account: &str, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = str_field(body, "RoutingControlArn");
        let guard = self.core.state.read();
        let data = guard.get(account);
        let rc = data
            .and_then(|d| d.routing_controls.get(&arn))
            .ok_or_else(|| routing_control_missing(&arn))?;
        let state = data.map_or("Off", |d| d.routing_control_state(&arn));
        ok(json!({
            "RoutingControlArn": arn,
            "RoutingControlState": state,
            "RoutingControlName": rc.get("Name").cloned().unwrap_or(Value::Null),
        }))
    }

    fn list_routing_controls(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let max = body.get("MaxResults").map(Value::to_string);
        let (max, token) = page_params(
            max.as_deref(),
            body.get("NextToken").and_then(Value::as_str),
            None,
        )?;
        let cp_filter = body.get("ControlPanelArn").and_then(Value::as_str);
        let guard = self.core.state.read();
        let data = guard.get(account);
        if let Some(cp) = cp_filter {
            if !data.is_some_and(|d| d.control_panels.contains_key(cp)) {
                return Err(cluster_not_found(
                    &format!("Control panel {cp} was not found."),
                    cp,
                    "ControlPanel",
                ));
            }
        }
        let items: Vec<Value> = data
            .map(|d| {
                d.routing_controls
                    .iter()
                    .filter(|(_, rc)| {
                        cp_filter.is_none_or(|cp| {
                            rc.get("ControlPanelArn").and_then(Value::as_str) == Some(cp)
                        })
                    })
                    .map(|(arn, rc)| {
                        let cp_arn = rc
                            .get("ControlPanelArn")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let cp_name = d
                            .control_panels
                            .get(cp_arn)
                            .and_then(|cp| cp.get("Name"))
                            .cloned()
                            .unwrap_or(Value::Null);
                        json!({
                            "ControlPanelArn": cp_arn,
                            "ControlPanelName": cp_name,
                            "RoutingControlArn": arn,
                            "RoutingControlName": rc.get("Name").cloned().unwrap_or(Value::Null),
                            "RoutingControlState": d.routing_control_state(arn),
                            "Owner": rc.get("Owner").cloned().unwrap_or(Value::Null),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (page, next) = paginate(&items, max, token.as_deref())?;
        let mut out = json!({ "RoutingControls": page });
        if let Some(t) = next {
            out["NextToken"] = json!(t);
        }
        ok(out)
    }

    /// Apply a batch of state changes atomically: every routing control must
    /// exist and the batch as a whole must satisfy every safety rule that is
    /// not overridden.
    fn update_states(
        &self,
        account: &str,
        changes: Vec<(String, String)>,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let overrides: Vec<String> = body
            .get("SafetyRulesToOverride")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        for (arn, _) in &changes {
            if !data.routing_controls.contains_key(arn) {
                return Err(routing_control_missing(arn));
            }
        }
        if let Err(rule) = check_update(data, &changes, &overrides) {
            return Err(cluster_conflict(
                &format!(
                    "The routing control state change was rejected because it would violate safety rule {rule}. To make the change anyway, include the rule in SafetyRulesToOverride."
                ),
                &rule,
                "SafetyRule",
            ));
        }
        for (arn, state) in changes {
            data.routing_control_states.insert(arn, state);
        }
        ok(json!({}))
    }
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn routing_control_missing(arn: &str) -> AwsServiceError {
    cluster_not_found(
        &format!("Routing control {arn} was not found."),
        arn,
        "RoutingControl",
    )
}
