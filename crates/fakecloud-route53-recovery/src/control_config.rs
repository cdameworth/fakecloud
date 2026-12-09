//! Route 53 ARC recovery control configuration API
//! (`route53-recovery-control-config`, restJson1): clusters, control panels,
//! routing controls, safety rules, resource policies and tags.
//!
//! Requests are routed by HTTP method + `@http` URI path. ARN path labels are
//! normally percent-encoded by SDKs (so an ARN is one path segment), but an ARN
//! sent with raw `/` separators is also accepted by joining the segments back
//! together.

use std::sync::Arc;

use async_trait::async_trait;
use http::{Method, StatusCode};
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};

use fakecloud_core::service::{AwsRequest, AwsResponse, AwsService, AwsServiceError};

use crate::common::{
    conflict, is_mutating, not_found, ok, page_params, paginate, parse_body, parse_query,
    query_all, query_one, validation, Core,
};
use crate::shared::{self, ResourceKind};
use crate::state::{rule_body, Route53RecoveryData};
use crate::validate::control_config_model;

/// Every operation in the `route53-recovery-control-config` model (25).
pub const CONTROL_CONFIG_ACTIONS: &[&str] = &[
    "CreateCluster",
    "CreateControlPanel",
    "CreateRoutingControl",
    "CreateSafetyRule",
    "DeleteCluster",
    "DeleteControlPanel",
    "DeleteRoutingControl",
    "DeleteSafetyRule",
    "DescribeCluster",
    "DescribeControlPanel",
    "DescribeRoutingControl",
    "DescribeSafetyRule",
    "GetResourcePolicy",
    "ListAssociatedRoute53HealthChecks",
    "ListClusters",
    "ListControlPanels",
    "ListRoutingControls",
    "ListSafetyRules",
    "ListTagsForResource",
    "TagResource",
    "UntagResource",
    "UpdateCluster",
    "UpdateControlPanel",
    "UpdateRoutingControl",
    "UpdateSafetyRule",
];

/// The regions a cluster's five redundant endpoints are spread across.
const CLUSTER_ENDPOINT_REGIONS: &[&str] = &[
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "ap-southeast-2",
    "ap-northeast-1",
];

/// The `route53-recovery-control-config` restJson1 service.
pub struct Route53RecoveryControlConfigService {
    core: Arc<Core>,
}

impl Route53RecoveryControlConfigService {
    pub(crate) fn from_core(core: Arc<Core>) -> Self {
        Self { core }
    }

    /// Persist hook for the CloudFormation provisioner; `None` in memory mode.
    pub fn snapshot_hook(&self) -> Option<fakecloud_persistence::SnapshotHook> {
        let store = self.core.snapshot_store.clone()?;
        let state = self.core.state.clone();
        let lock = self.core.snapshot_lock.clone();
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

/// Route a request to an operation + its (single, optional) ARN path label.
fn resolve_action(req: &AwsRequest) -> Option<(&'static str, String)> {
    let raw = req.raw_path.split('?').next().unwrap_or(&req.raw_path);
    let segs: Vec<String> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned())
        .collect();
    let m = &req.method;
    let (get, post, put, del) = (
        m == Method::GET,
        m == Method::POST,
        m == Method::PUT,
        m == Method::DELETE,
    );
    let first = segs.first().map(String::as_str)?;
    let rest = &segs[1..];
    // `/{prefix}/{Arn}/{suffix}` with the ARN possibly spanning segments.
    let with_suffix = |suffix: &str| -> Option<String> {
        (rest.len() >= 2 && rest.last().map(String::as_str) == Some(suffix))
            .then(|| rest[..rest.len() - 1].join("/"))
    };
    let label = rest.join("/");
    let action: &'static str = match first {
        "cluster" if rest.is_empty() && post => "CreateCluster",
        "cluster" if rest.is_empty() && get => "ListClusters",
        "cluster" if rest.is_empty() && put => "UpdateCluster",
        "cluster" if get => "DescribeCluster",
        "cluster" if del => "DeleteCluster",
        "controlpanels" if rest.is_empty() && get => "ListControlPanels",
        "controlpanel" if rest.is_empty() && post => "CreateControlPanel",
        "controlpanel" if rest.is_empty() && put => "UpdateControlPanel",
        "controlpanel" if get => {
            if let Some(arn) = with_suffix("routingcontrols") {
                return Some(("ListRoutingControls", arn));
            }
            if let Some(arn) = with_suffix("safetyrules") {
                return Some(("ListSafetyRules", arn));
            }
            "DescribeControlPanel"
        }
        "controlpanel" if del => "DeleteControlPanel",
        "routingcontrol" if rest.is_empty() && post => "CreateRoutingControl",
        "routingcontrol" if rest.is_empty() && put => "UpdateRoutingControl",
        "routingcontrol" if get => {
            if let Some(arn) = with_suffix("associatedRoute53HealthChecks") {
                return Some(("ListAssociatedRoute53HealthChecks", arn));
            }
            "DescribeRoutingControl"
        }
        "routingcontrol" if del => "DeleteRoutingControl",
        "safetyrule" if rest.is_empty() && post => "CreateSafetyRule",
        "safetyrule" if rest.is_empty() && put => "UpdateSafetyRule",
        "safetyrule" if get => "DescribeSafetyRule",
        "safetyrule" if del => "DeleteSafetyRule",
        "resourcePolicy" if get && !rest.is_empty() => "GetResourcePolicy",
        "tags" if get && !rest.is_empty() => "ListTagsForResource",
        "tags" if post && !rest.is_empty() => "TagResource",
        "tags" if del && !rest.is_empty() => "UntagResource",
        _ => return None,
    };
    Some((action, label))
}

#[async_trait]
impl AwsService for Route53RecoveryControlConfigService {
    fn service_name(&self) -> &str {
        "route53-recovery-control-config"
    }

    async fn handle(&self, req: AwsRequest) -> Result<AwsResponse, AwsServiceError> {
        let Some((action, label)) = resolve_action(&req) else {
            return Err(AwsServiceError::aws_error(
                StatusCode::NOT_FOUND,
                "UnknownOperationException",
                format!("Unknown operation: {} {}", req.method, req.raw_path),
            ));
        };
        let settled = self.core.reconcile(&req.account_id);
        let result = self.dispatch(action, &label, &req);
        let success = matches!(result.as_ref(), Ok(r) if r.status.is_success());
        if settled || (is_mutating(action) && success) {
            self.core.save().await;
        }
        result
    }

    fn supported_actions(&self) -> &[&str] {
        CONTROL_CONFIG_ACTIONS
    }
}

impl Route53RecoveryControlConfigService {
    fn dispatch(
        &self,
        action: &str,
        label: &str,
        req: &AwsRequest,
    ) -> Result<AwsResponse, AwsServiceError> {
        let body = parse_body(req)?;
        control_config_model()
            .validate(action, &body)
            .map_err(|m| validation(&m))?;
        let q = parse_query(&req.raw_query);
        let account = req.account_id.as_str();
        match action {
            "CreateCluster" => self.create_cluster(account, &body),
            "DescribeCluster" => self.describe_cluster(account, label),
            "UpdateCluster" => self.update_cluster(account, &body),
            "DeleteCluster" => self.delete_cluster(account, label),
            "ListClusters" => self.list_clusters(account, &q),
            "CreateControlPanel" => self.create_control_panel(account, &body),
            "DescribeControlPanel" => self.describe_control_panel(account, label),
            "UpdateControlPanel" => self.update_control_panel(account, &body),
            "DeleteControlPanel" => self.delete_control_panel(account, label),
            "ListControlPanels" => self.list_control_panels(account, &q),
            "CreateRoutingControl" => self.create_routing_control(account, &body),
            "DescribeRoutingControl" => self.describe_routing_control(account, label),
            "UpdateRoutingControl" => self.update_routing_control(account, &body),
            "DeleteRoutingControl" => self.delete_routing_control(account, label),
            "ListRoutingControls" => self.list_routing_controls(account, label, &q),
            "ListAssociatedRoute53HealthChecks" => {
                self.list_associated_health_checks(account, label, &q)
            }
            "CreateSafetyRule" => self.create_safety_rule(account, &body),
            "DescribeSafetyRule" => self.describe_safety_rule(account, label),
            "UpdateSafetyRule" => self.update_safety_rule(account, &body),
            "DeleteSafetyRule" => self.delete_safety_rule(account, label),
            "ListSafetyRules" => self.list_safety_rules(account, label, &q),
            "GetResourcePolicy" => self.get_resource_policy(account, label),
            "ListTagsForResource" => self.list_tags(account, label),
            "TagResource" => self.tag_resource(account, label, &body),
            "UntagResource" => self.untag_resource(account, label, &q),
            _ => Err(AwsServiceError::action_not_implemented(
                "route53-recovery-control-config",
                action,
            )),
        }
    }

    // ---------------------------------------------------------------- clusters

    fn create_cluster(&self, account: &str, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if let Some(arn) = idempotent(data, "CreateCluster", body) {
            if let Some(c) = data.clusters.get(&arn) {
                return ok(json!({ "Cluster": c }));
            }
        }
        let name = str_field(body, "ClusterName");
        let arn = shared::cluster_arn(account);
        let endpoints: Vec<Value> = CLUSTER_ENDPOINT_REGIONS
            .iter()
            .map(|region| {
                json!({
                    "Endpoint": format!("{}/v1", self.core.endpoint.trim_end_matches('/')),
                    "Region": region,
                })
            })
            .collect();
        let cluster = json!({
            "ClusterArn": arn,
            "ClusterEndpoints": endpoints,
            "Name": name,
            "Status": "PENDING",
            "Owner": account,
            "NetworkType": body.get("NetworkType").and_then(Value::as_str).unwrap_or("IPV4"),
        });
        data.clusters.insert(arn.clone(), cluster.clone());
        // Every cluster gets a default control panel, where routing controls
        // land when no control panel is named.
        let cp_arn = shared::control_panel_arn(account);
        data.control_panels.insert(
            cp_arn.clone(),
            json!({
                "ClusterArn": arn,
                "ControlPanelArn": cp_arn,
                "DefaultControlPanel": true,
                "Name": "DefaultControlPanel",
                "RoutingControlCount": 0,
                "Status": "PENDING",
                "Owner": account,
            }),
        );
        set_tags(data, &arn, body.get("Tags"));
        remember_token(data, "CreateCluster", body, &arn);
        ok(json!({ "Cluster": cluster }))
    }

    fn describe_cluster(&self, account: &str, arn: &str) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ClusterArn")?;
        let guard = self.core.state.read();
        let cluster = guard
            .get(account)
            .and_then(|d| d.clusters.get(arn))
            .ok_or_else(|| missing("Cluster", arn))?;
        ok(json!({ "Cluster": cluster }))
    }

    fn update_cluster(&self, account: &str, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = str_field(body, "ClusterArn");
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        let cluster = data
            .clusters
            .get_mut(&arn)
            .ok_or_else(|| missing("Cluster", &arn))?;
        cluster["NetworkType"] = body["NetworkType"].clone();
        ok(json!({ "Cluster": cluster }))
    }

    fn delete_cluster(&self, account: &str, arn: &str) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ClusterArn")?;
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if !data.clusters.contains_key(arn) {
            return Err(missing("Cluster", arn));
        }
        let panels: Vec<(String, bool)> = data
            .control_panels
            .iter()
            .filter(|(_, cp)| cp.get("ClusterArn").and_then(Value::as_str) == Some(arn))
            .map(|(k, cp)| {
                let default = cp.get("DefaultControlPanel").and_then(Value::as_bool) == Some(true);
                (k.clone(), default)
            })
            .collect();
        if panels.iter().any(|(_, default)| !default) {
            return Err(conflict(
                "The cluster still has control panels. Delete them before deleting the cluster.",
            ));
        }
        if panels
            .iter()
            .any(|(cp, _)| data.routing_control_count(cp) > 0)
        {
            return Err(conflict(
                "The cluster's default control panel still has routing controls. Delete them before deleting the cluster.",
            ));
        }
        for (cp, _) in &panels {
            remove_control_panel(data, cp);
        }
        data.clusters.remove(arn);
        data.tags.remove(arn);
        ok(json!({}))
    }

    fn list_clusters(
        &self,
        account: &str,
        q: &[(String, String)],
    ) -> Result<AwsResponse, AwsServiceError> {
        let (max, token) = page_params(
            query_one(q, "MaxResults"),
            query_one(q, "NextToken"),
            Some(1000),
        )?;
        let guard = self.core.state.read();
        let items: Vec<Value> = guard
            .get(account)
            .map(|d| d.clusters.values().cloned().collect())
            .unwrap_or_default();
        let (page, next) = paginate(&items, max, token.as_deref())?;
        ok(with_token(json!({ "Clusters": page }), next))
    }

    // ---------------------------------------------------------- control panels

    fn create_control_panel(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if let Some(arn) = idempotent(data, "CreateControlPanel", body) {
            if data.control_panels.contains_key(&arn) {
                return ok(json!({ "ControlPanel": control_panel_view(data, &arn) }));
            }
        }
        let cluster_arn = str_field(body, "ClusterArn");
        if !data.clusters.contains_key(&cluster_arn) {
            return Err(missing("Cluster", &cluster_arn));
        }
        let arn = shared::control_panel_arn(account);
        data.control_panels.insert(
            arn.clone(),
            json!({
                "ClusterArn": cluster_arn,
                "ControlPanelArn": arn,
                "DefaultControlPanel": false,
                "Name": str_field(body, "ControlPanelName"),
                "RoutingControlCount": 0,
                "Status": "PENDING",
                "Owner": account,
            }),
        );
        set_tags(data, &arn, body.get("Tags"));
        remember_token(data, "CreateControlPanel", body, &arn);
        ok(json!({ "ControlPanel": control_panel_view(data, &arn) }))
    }

    fn describe_control_panel(
        &self,
        account: &str,
        arn: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ControlPanelArn")?;
        let guard = self.core.state.read();
        let data = guard
            .get(account)
            .filter(|d| d.control_panels.contains_key(arn))
            .ok_or_else(|| missing("Control panel", arn))?;
        ok(json!({ "ControlPanel": control_panel_view(data, arn) }))
    }

    fn update_control_panel(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let arn = str_field(body, "ControlPanelArn");
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        let cp = data
            .control_panels
            .get_mut(&arn)
            .ok_or_else(|| missing("Control panel", &arn))?;
        cp["Name"] = body["ControlPanelName"].clone();
        ok(json!({ "ControlPanel": control_panel_view(data, &arn) }))
    }

    fn delete_control_panel(
        &self,
        account: &str,
        arn: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ControlPanelArn")?;
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        let cp = data
            .control_panels
            .get(arn)
            .ok_or_else(|| missing("Control panel", arn))?;
        if cp.get("DefaultControlPanel").and_then(Value::as_bool) == Some(true) {
            return Err(conflict(
                "A cluster's default control panel is deleted with the cluster and cannot be deleted on its own.",
            ));
        }
        if data.routing_control_count(arn) > 0 {
            return Err(conflict(
                "The control panel still has routing controls. Delete them before deleting the control panel.",
            ));
        }
        remove_control_panel(data, arn);
        ok(json!({}))
    }

    fn list_control_panels(
        &self,
        account: &str,
        q: &[(String, String)],
    ) -> Result<AwsResponse, AwsServiceError> {
        let (max, token) = page_params(
            query_one(q, "MaxResults"),
            query_one(q, "NextToken"),
            Some(1000),
        )?;
        let cluster = query_one(q, "ClusterArn").filter(|c| !c.is_empty());
        let guard = self.core.state.read();
        let items: Vec<Value> = match guard.get(account) {
            Some(d) => {
                if let Some(c) = cluster {
                    if !d.clusters.contains_key(c) {
                        return Err(missing("Cluster", c));
                    }
                }
                d.control_panels
                    .iter()
                    .filter(|(_, cp)| {
                        cluster
                            .is_none_or(|c| cp.get("ClusterArn").and_then(Value::as_str) == Some(c))
                    })
                    .map(|(arn, _)| control_panel_view(d, arn))
                    .collect()
            }
            None => match cluster {
                Some(c) => return Err(missing("Cluster", c)),
                None => Vec::new(),
            },
        };
        let (page, next) = paginate(&items, max, token.as_deref())?;
        ok(with_token(json!({ "ControlPanels": page }), next))
    }

    // -------------------------------------------------------- routing controls

    fn create_routing_control(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if let Some(arn) = idempotent(data, "CreateRoutingControl", body) {
            if let Some(rc) = data.routing_controls.get(&arn) {
                return ok(json!({ "RoutingControl": rc }));
            }
        }
        let cluster_arn = str_field(body, "ClusterArn");
        if !data.clusters.contains_key(&cluster_arn) {
            return Err(missing("Cluster", &cluster_arn));
        }
        let cp_arn = match body.get("ControlPanelArn").and_then(Value::as_str) {
            Some(cp) => {
                let panel = data
                    .control_panels
                    .get(cp)
                    .ok_or_else(|| missing("Control panel", cp))?;
                if panel.get("ClusterArn").and_then(Value::as_str) != Some(cluster_arn.as_str()) {
                    return Err(validation(
                        "The control panel does not belong to the specified cluster.",
                    ));
                }
                cp.to_string()
            }
            None => data
                .default_control_panel(&cluster_arn)
                .map(String::from)
                .ok_or_else(|| missing("Default control panel for cluster", &cluster_arn))?,
        };
        let arn = shared::routing_control_arn(&cp_arn);
        let rc = json!({
            "ControlPanelArn": cp_arn,
            "Name": str_field(body, "RoutingControlName"),
            "RoutingControlArn": arn,
            "Status": "PENDING",
            "Owner": account,
        });
        data.routing_controls.insert(arn.clone(), rc.clone());
        remember_token(data, "CreateRoutingControl", body, &arn);
        ok(json!({ "RoutingControl": rc }))
    }

    fn describe_routing_control(
        &self,
        account: &str,
        arn: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "RoutingControlArn")?;
        let guard = self.core.state.read();
        let rc = guard
            .get(account)
            .and_then(|d| d.routing_controls.get(arn))
            .ok_or_else(|| missing("Routing control", arn))?;
        ok(json!({ "RoutingControl": rc }))
    }

    fn update_routing_control(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let arn = str_field(body, "RoutingControlArn");
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        let rc = data
            .routing_controls
            .get_mut(&arn)
            .ok_or_else(|| missing("Routing control", &arn))?;
        rc["Name"] = body["RoutingControlName"].clone();
        ok(json!({ "RoutingControl": rc }))
    }

    fn delete_routing_control(
        &self,
        account: &str,
        arn: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "RoutingControlArn")?;
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if !data.routing_controls.contains_key(arn) {
            return Err(missing("Routing control", arn));
        }
        if let Some(rule) = data
            .safety_rules
            .iter()
            .find(|(_, r)| rule_references(r, arn))
            .map(|(k, _)| k.clone())
        {
            return Err(conflict(&format!(
                "The routing control is used by safety rule {rule}. Delete the safety rule first."
            )));
        }
        data.routing_controls.remove(arn);
        data.routing_control_states.remove(arn);
        data.tags.remove(arn);
        ok(json!({}))
    }

    fn list_routing_controls(
        &self,
        account: &str,
        cp_arn: &str,
        q: &[(String, String)],
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(cp_arn, "ControlPanelArn")?;
        let (max, token) = page_params(
            query_one(q, "MaxResults"),
            query_one(q, "NextToken"),
            Some(1000),
        )?;
        let guard = self.core.state.read();
        let data = guard
            .get(account)
            .filter(|d| d.control_panels.contains_key(cp_arn))
            .ok_or_else(|| missing("Control panel", cp_arn))?;
        let items: Vec<Value> = data
            .routing_controls
            .values()
            .filter(|rc| rc.get("ControlPanelArn").and_then(Value::as_str) == Some(cp_arn))
            .cloned()
            .collect();
        let (page, next) = paginate(&items, max, token.as_deref())?;
        ok(with_token(json!({ "RoutingControls": page }), next))
    }

    fn list_associated_health_checks(
        &self,
        account: &str,
        arn: &str,
        q: &[(String, String)],
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "RoutingControlArn")?;
        let (max, token) = page_params(
            query_one(q, "MaxResults"),
            query_one(q, "NextToken"),
            Some(1000),
        )?;
        let exists = self
            .core
            .state
            .read()
            .get(account)
            .is_some_and(|d| d.routing_controls.contains_key(arn));
        if !exists {
            return Err(missing("Routing control", arn));
        }
        let ids: Vec<Value> = self
            .core
            .health_checks
            .as_ref()
            .map(|lookup| lookup(account, arn))
            .unwrap_or_default()
            .into_iter()
            .map(Value::String)
            .collect();
        let (page, next) = paginate(&ids, max, token.as_deref())?;
        ok(with_token(json!({ "HealthCheckIds": page }), next))
    }

    // ------------------------------------------------------------ safety rules

    fn create_safety_rule(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let (kind, new_rule) = match (body.get("AssertionRule"), body.get("GatingRule")) {
            (Some(a), None) => ("ASSERTION", a),
            (None, Some(g)) => ("GATING", g),
            _ => {
                return Err(validation(
                    "Specify exactly one of AssertionRule or GatingRule.",
                ))
            }
        };
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if let Some(arn) = idempotent(data, "CreateSafetyRule", body) {
            if let Some(rule) = data.safety_rules.get(&arn) {
                return ok(rule_response(rule));
            }
        }
        let cp_arn = str_field(new_rule, "ControlPanelArn");
        if !data.control_panels.contains_key(&cp_arn) {
            return Err(validation(&format!(
                "Control panel {cp_arn} does not exist."
            )));
        }
        let control_keys: &[&str] = if kind == "ASSERTION" {
            &["AssertedControls"]
        } else {
            &["GatingControls", "TargetControls"]
        };
        for key in control_keys {
            let controls = new_rule[*key].as_array().cloned().unwrap_or_default();
            if controls.is_empty() {
                return Err(validation(&format!(
                    "{key} must name at least one routing control."
                )));
            }
            for c in controls.iter().filter_map(Value::as_str) {
                match data.routing_controls.get(c) {
                    None => {
                        return Err(validation(&format!(
                            "Routing control {c} in {key} does not exist."
                        )))
                    }
                    Some(rc)
                        if rc.get("ControlPanelArn").and_then(Value::as_str)
                            != Some(cp_arn.as_str()) =>
                    {
                        return Err(validation(&format!(
                            "Routing control {c} in {key} is not in control panel {cp_arn}."
                        )))
                    }
                    Some(_) => {}
                }
            }
        }
        let config = &new_rule["RuleConfig"];
        if config.get("Type").and_then(Value::as_str) == Some("ATLEAST") {
            let threshold = config.get("Threshold").and_then(Value::as_i64).unwrap_or(0);
            let pool = if kind == "ASSERTION" {
                "AssertedControls"
            } else {
                "GatingControls"
            };
            let n = new_rule[pool].as_array().map_or(0, Vec::len) as i64;
            if threshold < 1 || threshold > n {
                return Err(validation(&format!(
                    "An ATLEAST rule's Threshold must be between 1 and the number of {pool} ({n})."
                )));
            }
        }
        if new_rule
            .get("WaitPeriodMs")
            .and_then(Value::as_i64)
            .is_some_and(|w| w < 0)
        {
            return Err(validation("WaitPeriodMs must not be negative."));
        }
        let arn = shared::safety_rule_arn(&cp_arn);
        let mut stored: Map<String, Value> = new_rule.as_object().cloned().unwrap_or_default();
        stored.insert("SafetyRuleArn".into(), json!(arn));
        stored.insert("Status".into(), json!("PENDING"));
        stored.insert("Owner".into(), json!(account));
        let rule = json!({ kind: Value::Object(stored) });
        data.safety_rules.insert(arn.clone(), rule.clone());
        set_tags(data, &arn, body.get("Tags"));
        remember_token(data, "CreateSafetyRule", body, &arn);
        ok(rule_response(&rule))
    }

    fn describe_safety_rule(
        &self,
        account: &str,
        arn: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "SafetyRuleArn")?;
        let guard = self.core.state.read();
        let rule = guard
            .get(account)
            .and_then(|d| d.safety_rules.get(arn))
            .ok_or_else(|| missing("Safety rule", arn))?;
        ok(rule_response(rule))
    }

    fn update_safety_rule(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let (kind, update) = match (
            body.get("AssertionRuleUpdate"),
            body.get("GatingRuleUpdate"),
        ) {
            (Some(a), None) => ("ASSERTION", a),
            (None, Some(g)) => ("GATING", g),
            _ => {
                return Err(validation(
                    "Specify exactly one of AssertionRuleUpdate or GatingRuleUpdate.",
                ))
            }
        };
        if update
            .get("WaitPeriodMs")
            .and_then(Value::as_i64)
            .is_some_and(|w| w < 0)
        {
            return Err(validation("WaitPeriodMs must not be negative."));
        }
        let arn = str_field(update, "SafetyRuleArn");
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        let rule = data
            .safety_rules
            .get_mut(&arn)
            .ok_or_else(|| missing("Safety rule", &arn))?;
        let Some(inner) = rule.get_mut(kind) else {
            return Err(validation(&format!(
                "Safety rule {arn} is not a {} rule.",
                kind.to_lowercase()
            )));
        };
        inner["Name"] = update["Name"].clone();
        inner["WaitPeriodMs"] = update["WaitPeriodMs"].clone();
        ok(rule_response(rule))
    }

    fn delete_safety_rule(&self, account: &str, arn: &str) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "SafetyRuleArn")?;
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if data.safety_rules.remove(arn).is_none() {
            return Err(missing("Safety rule", arn));
        }
        data.tags.remove(arn);
        ok(json!({}))
    }

    fn list_safety_rules(
        &self,
        account: &str,
        cp_arn: &str,
        q: &[(String, String)],
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(cp_arn, "ControlPanelArn")?;
        let (max, token) = page_params(
            query_one(q, "MaxResults"),
            query_one(q, "NextToken"),
            Some(1000),
        )?;
        let guard = self.core.state.read();
        let data = guard
            .get(account)
            .filter(|d| d.control_panels.contains_key(cp_arn))
            .ok_or_else(|| missing("Control panel", cp_arn))?;
        let items: Vec<Value> = data
            .safety_rules_in(cp_arn)
            .into_iter()
            .map(|(_, r)| r.clone())
            .collect();
        let (page, next) = paginate(&items, max, token.as_deref())?;
        ok(with_token(json!({ "SafetyRules": page }), next))
    }

    // ------------------------------------------------- resource policy + tags

    fn get_resource_policy(
        &self,
        account: &str,
        arn: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ResourceArn")?;
        let guard = self.core.state.read();
        if !guard.get(account).is_some_and(|d| resource_exists(d, arn)) {
            return Err(missing("Resource", arn));
        }
        // Resource policies only exist on control panels shared through AWS
        // RAM; resources owned and used by this account carry none.
        ok(json!({}))
    }

    fn list_tags(&self, account: &str, arn: &str) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ResourceArn")?;
        let guard = self.core.state.read();
        let data = guard
            .get(account)
            .filter(|d| resource_exists(d, arn))
            .ok_or_else(|| missing("Resource", arn))?;
        let tags = data.tags.get(arn).cloned().unwrap_or_default();
        ok(json!({ "Tags": tags }))
    }

    fn tag_resource(
        &self,
        account: &str,
        arn: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ResourceArn")?;
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if !resource_exists(data, arn) {
            return Err(missing("Resource", arn));
        }
        set_tags(data, arn, body.get("Tags"));
        ok(json!({}))
    }

    fn untag_resource(
        &self,
        account: &str,
        arn: &str,
        q: &[(String, String)],
    ) -> Result<AwsResponse, AwsServiceError> {
        check_arn_label(arn, "ResourceArn")?;
        let keys = query_all(q, "TagKeys");
        if !q.iter().any(|(k, _)| k == "TagKeys") {
            return Err(validation(
                "1 validation error detected: Value null at 'TagKeys' failed to satisfy constraint: Member must not be null",
            ));
        }
        let mut guard = self.core.state.write();
        let data = guard.get_or_create(account);
        if !resource_exists(data, arn) {
            return Err(missing("Resource", arn));
        }
        if let Some(tags) = data.tags.get_mut(arn) {
            for k in &keys {
                tags.remove(k);
            }
            if tags.is_empty() {
                data.tags.remove(arn);
            }
        }
        ok(json!({}))
    }
}

// ===================================================================== helpers

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn missing(what: &str, arn: &str) -> AwsServiceError {
    not_found(&format!("{what} {arn} was not found."))
}

/// Validate an ARN bound to the URI path against the model's ARN constraint.
fn check_arn_label(arn: &str, member: &str) -> Result<(), AwsServiceError> {
    if shared::is_valid_arn_shape(arn) {
        Ok(())
    } else {
        Err(validation(&format!(
            "1 validation error detected: Value '{arn}' at '{member}' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[A-Za-z0-9:\\/_-]*$ with length between 1 and 256"
        )))
    }
}

fn with_token(mut v: Value, next: Option<String>) -> Value {
    if let Some(t) = next {
        v["NextToken"] = json!(t);
    }
    v
}

/// The `ControlPanel` wire object with its live `RoutingControlCount`.
fn control_panel_view(data: &Route53RecoveryData, arn: &str) -> Value {
    let mut cp = data.control_panels.get(arn).cloned().unwrap_or(Value::Null);
    if cp.is_object() {
        cp["RoutingControlCount"] = json!(data.routing_control_count(arn));
    }
    cp
}

/// Remove a control panel and everything scoped to it (its safety rules and
/// their tags). Callers have already checked it holds no routing controls.
fn remove_control_panel(data: &mut Route53RecoveryData, arn: &str) {
    let rules: Vec<String> = data
        .safety_rules_in(arn)
        .into_iter()
        .map(|(k, _)| k.clone())
        .collect();
    for r in rules {
        data.safety_rules.remove(&r);
        data.tags.remove(&r);
    }
    data.control_panels.remove(arn);
    data.tags.remove(arn);
}

/// `{"AssertionRule": ...}` or `{"GatingRule": ...}` for a stored `Rule`.
fn rule_response(rule: &Value) -> Value {
    match rule_body(rule) {
        Some(("ASSERTION", body)) => json!({ "AssertionRule": body }),
        Some(("GATING", body)) => json!({ "GatingRule": body }),
        _ => json!({}),
    }
}

/// Whether a stored rule names a routing control in any of its control lists.
fn rule_references(rule: &Value, arn: &str) -> bool {
    let Some((_, body)) = rule_body(rule) else {
        return false;
    };
    ["AssertedControls", "GatingControls", "TargetControls"]
        .iter()
        .filter_map(|k| body.get(*k).and_then(Value::as_array))
        .flatten()
        .any(|v| v.as_str() == Some(arn))
}

fn resource_exists(data: &Route53RecoveryData, arn: &str) -> bool {
    match shared::resource_kind(arn) {
        Some(ResourceKind::Cluster) => data.clusters.contains_key(arn),
        Some(ResourceKind::ControlPanel) => data.control_panels.contains_key(arn),
        Some(ResourceKind::RoutingControl) => data.routing_controls.contains_key(arn),
        Some(ResourceKind::SafetyRule) => data.safety_rules.contains_key(arn),
        None => false,
    }
}

fn set_tags(data: &mut Route53RecoveryData, arn: &str, tags: Option<&Value>) {
    let Some(map) = tags.and_then(Value::as_object) else {
        return;
    };
    if map.is_empty() {
        return;
    }
    let entry = data.tags.entry(arn.to_string()).or_default();
    for (k, v) in map {
        entry.insert(k.clone(), v.as_str().unwrap_or_default().to_string());
    }
}

fn token_key(op: &str, body: &Value) -> Option<String> {
    body.get("ClientToken")
        .and_then(Value::as_str)
        .map(|t| format!("{op}:{t}"))
}

/// The ARN a previous call with the same `ClientToken` created, if any.
fn idempotent(data: &Route53RecoveryData, op: &str, body: &Value) -> Option<String> {
    token_key(op, body).and_then(|k| data.client_tokens.get(&k).cloned())
}

fn remember_token(data: &mut Route53RecoveryData, op: &str, body: &Value, arn: &str) {
    if let Some(k) = token_key(op, body) {
        data.client_tokens.insert(k, arn.to_string());
    }
}
