//! Account-partitioned, serializable state for Route 53 Application Recovery
//! Controller's routing-control feature: clusters, control panels, routing
//! controls, safety rules, the On/Off state of every routing control, and
//! ARN-keyed tags.
//!
//! The control plane (`route53-recovery-control-config`) and the cluster data
//! plane (`route53-recovery-cluster`) share this one state, so a routing control
//! created through the control plane is immediately readable and switchable
//! through the data plane, and a deleted one disappears from both.
//!
//! Each resource is stored as its already-output-valid wire JSON object
//! (PascalCase members, matching the restJson1 model which declares no
//! `jsonName` overrides) keyed by ARN, so `Describe*` / `List*` echo exactly what
//! was persisted. Safety rules are stored as the `Rule` union wire shape
//! (`{"ASSERTION": {...}}` or `{"GATING": {...}}`). All map keys are plain
//! `String`s so the snapshot never depends on a tuple-key serde adapter.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use fakecloud_core::multi_account::{AccountState, MultiAccountState};

pub const ROUTE53_RECOVERY_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// A routing control's state when it has never been switched.
pub const DEFAULT_ROUTING_CONTROL_STATE: &str = "Off";

/// Per-account Route 53 ARC routing-control state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Route53RecoveryData {
    /// Clusters keyed by ARN, stored as the `Cluster` wire object.
    #[serde(default)]
    pub clusters: BTreeMap<String, Value>,
    /// Control panels keyed by ARN, stored as the `ControlPanel` wire object.
    /// `RoutingControlCount` is recomputed on every read.
    #[serde(default)]
    pub control_panels: BTreeMap<String, Value>,
    /// Routing controls keyed by ARN, stored as the `RoutingControl` wire object.
    #[serde(default)]
    pub routing_controls: BTreeMap<String, Value>,
    /// Safety rules keyed by ARN, stored as the `Rule` union wire object.
    #[serde(default)]
    pub safety_rules: BTreeMap<String, Value>,
    /// The `On` / `Off` state of each routing control, keyed by routing control
    /// ARN. A routing control absent here is `Off`.
    #[serde(default)]
    pub routing_control_states: BTreeMap<String, String>,
    /// Tags keyed by resource ARN.
    #[serde(default)]
    pub tags: BTreeMap<String, BTreeMap<String, String>>,
    /// Idempotency: `{operation}:{ClientToken}` -> the ARN that call created.
    #[serde(default)]
    pub client_tokens: BTreeMap<String, String>,
}

impl Route53RecoveryData {
    /// Settle every resource still `PENDING` to `DEPLOYED`. Creation is
    /// asynchronous in AWS; here it completes deterministically on the next
    /// request (and on restart). Returns `true` if anything changed.
    pub fn reconcile(&mut self) -> bool {
        let mut changed = false;
        for v in self
            .clusters
            .values_mut()
            .chain(self.control_panels.values_mut())
            .chain(self.routing_controls.values_mut())
        {
            changed |= deploy(v);
        }
        for rule in self.safety_rules.values_mut() {
            if let Some(obj) = rule.as_object_mut() {
                for inner in obj.values_mut() {
                    changed |= deploy(inner);
                }
            }
        }
        changed
    }

    /// The current `On` / `Off` state of a routing control.
    pub fn routing_control_state(&self, arn: &str) -> &str {
        self.routing_control_states
            .get(arn)
            .map(String::as_str)
            .unwrap_or(DEFAULT_ROUTING_CONTROL_STATE)
    }

    /// Number of routing controls in a control panel.
    pub fn routing_control_count(&self, control_panel_arn: &str) -> usize {
        self.routing_controls
            .values()
            .filter(|rc| {
                rc.get("ControlPanelArn").and_then(Value::as_str) == Some(control_panel_arn)
            })
            .count()
    }

    /// The default control panel of a cluster, if it still exists.
    pub fn default_control_panel(&self, cluster_arn: &str) -> Option<&str> {
        self.control_panels
            .iter()
            .find(|(_, cp)| {
                cp.get("ClusterArn").and_then(Value::as_str) == Some(cluster_arn)
                    && cp.get("DefaultControlPanel").and_then(Value::as_bool) == Some(true)
            })
            .map(|(arn, _)| arn.as_str())
    }

    /// Every safety rule in a control panel, as its `(arn, Rule)` pair.
    pub fn safety_rules_in(&self, control_panel_arn: &str) -> Vec<(&String, &Value)> {
        self.safety_rules
            .iter()
            .filter(|(_, rule)| rule_control_panel(rule) == Some(control_panel_arn))
            .collect()
    }
}

/// The control panel a stored `Rule` union belongs to.
pub fn rule_control_panel(rule: &Value) -> Option<&str> {
    rule_body(rule).and_then(|(_, body)| body.get("ControlPanelArn").and_then(Value::as_str))
}

/// The variant (`ASSERTION` / `GATING`) and body of a stored `Rule` union.
pub fn rule_body(rule: &Value) -> Option<(&str, &Value)> {
    let obj = rule.as_object()?;
    obj.iter().next().map(|(k, v)| (k.as_str(), v))
}

fn deploy(v: &mut Value) -> bool {
    match v.get("Status").and_then(Value::as_str) {
        Some("PENDING") => {
            v["Status"] = Value::String("DEPLOYED".to_string());
            true
        }
        _ => false,
    }
}

impl AccountState for Route53RecoveryData {
    fn new_for_account(_account_id: &str, _region: &str, _endpoint: &str) -> Self {
        Self::default()
    }
}

pub type SharedRoute53RecoveryState = Arc<RwLock<MultiAccountState<Route53RecoveryData>>>;

#[derive(Debug, Serialize, Deserialize)]
pub struct Route53RecoverySnapshot {
    pub schema_version: u32,
    pub accounts: MultiAccountState<Route53RecoveryData>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reconcile_deploys_pending_resources_and_rules() {
        let mut d = Route53RecoveryData::default();
        d.clusters.insert(
            "c".into(),
            json!({ "ClusterArn": "c", "Status": "PENDING" }),
        );
        d.safety_rules.insert(
            "r".into(),
            json!({ "ASSERTION": { "SafetyRuleArn": "r", "Status": "PENDING" } }),
        );
        assert!(d.reconcile());
        assert_eq!(d.clusters["c"]["Status"], "DEPLOYED");
        assert_eq!(d.safety_rules["r"]["ASSERTION"]["Status"], "DEPLOYED");
        assert!(!d.reconcile());
    }

    #[test]
    fn routing_control_defaults_off() {
        let mut d = Route53RecoveryData::default();
        assert_eq!(d.routing_control_state("x"), "Off");
        d.routing_control_states.insert("x".into(), "On".into());
        assert_eq!(d.routing_control_state("x"), "On");
    }
}
