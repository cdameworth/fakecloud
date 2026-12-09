//! Account-partitioned, serializable state for ARC Region switch.
//!
//! Plans are kept as their `Plan` shape document (round-trip fidelity: a read
//! returns exactly what was written, and never a member the model lacks),
//! alongside their tags and the Route 53 health checks Region switch manages
//! for their `Route53HealthCheck` steps. Executions keep a snapshot of the
//! plan version they run, a flattened step tree, and their event log.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use fakecloud_core::multi_account::{AccountState, MultiAccountState};

pub const ARC_REGION_SWITCH_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// The Region switch state of one AWS account. Plans are global resources;
/// executions are keyed by execution id.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArcRegionSwitchState {
    #[serde(default)]
    pub plans: BTreeMap<String, PlanRecord>,
    #[serde(default)]
    pub executions: BTreeMap<String, ExecutionRecord>,
}

impl AccountState for ArcRegionSwitchState {
    fn new_for_account(_account_id: &str, _region: &str, _endpoint: &str) -> Self {
        Self::default()
    }
}

pub type SharedArcRegionSwitchState = Arc<RwLock<MultiAccountState<ArcRegionSwitchState>>>;

#[derive(Debug, Serialize, Deserialize)]
pub struct ArcRegionSwitchSnapshot {
    pub schema_version: u32,
    pub accounts: MultiAccountState<ArcRegionSwitchState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRecord {
    /// The `Plan` shape document (includes arn, owner, version, updatedAt).
    pub plan: Value,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub health_checks: Vec<HealthCheck>,
}

impl PlanRecord {
    pub fn arn(&self) -> &str {
        self.plan["arn"].as_str().unwrap_or_default()
    }

    pub fn regions(&self) -> Vec<String> {
        string_list(&self.plan["regions"])
    }

    pub fn version(&self) -> String {
        self.plan["version"].as_str().unwrap_or("1").to_string()
    }
}

/// A Route 53 health check Region switch manages for a plan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthCheck {
    pub hosted_zone_id: String,
    pub record_name: String,
    pub region: String,
    pub health_check_id: String,
    pub status: String,
}

impl HealthCheck {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "hostedZoneId": self.hosted_zone_id,
            "recordName": self.record_name,
            "healthCheckId": self.health_check_id,
            "status": self.status,
            "region": self.region,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionRecord {
    pub plan_arn: String,
    pub execution_id: String,
    /// The `Plan` document as it was when the execution started.
    pub plan: Value,
    pub version: String,
    pub comment: Option<String>,
    pub start_time: f64,
    pub end_time: Option<f64>,
    pub updated_at: f64,
    pub mode: String,
    pub state: String,
    pub action: String,
    pub execution_region: String,
    pub target_region: String,
    pub activate_region: Option<String>,
    pub deactivate_region: Option<String>,
    pub recovery_execution_id: Option<String>,
    pub actual_recovery_time: Option<String>,
    pub client_token: Option<String>,
    /// For a child execution started by an `ARCRegionSwitchPlan` step: the
    /// parent execution id.
    pub parent_execution_id: Option<String>,
    pub steps: Vec<StepRecord>,
    pub events: Vec<Value>,
}

/// One step of an execution, flattened in pre-order. Children of a
/// `Parallel` step carry the parent's index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    pub name: String,
    pub block_type: String,
    /// The step's `executionBlockConfiguration` union document.
    pub config: Value,
    pub parent: Option<usize>,
    pub status: String,
    pub start_time: Option<f64>,
    pub end_time: Option<f64>,
    pub step_mode: Option<String>,
    /// Forced ungraceful by `UpdatePlanExecutionStep`.
    #[serde(default)]
    pub ungraceful: bool,
    pub error: Option<String>,
    pub child_execution_id: Option<String>,
}

pub(crate) const TERMINAL_STATES: &[&str] = &[
    "completed",
    "completedWithExceptions",
    "canceled",
    "failed",
    "planExecutionTimedOut",
];

impl ExecutionRecord {
    pub fn is_terminal(&self) -> bool {
        TERMINAL_STATES.contains(&self.state.as_str())
    }

    pub fn abbreviated(&self) -> Value {
        let mut v = serde_json::json!({
            "planArn": self.plan_arn,
            "executionId": self.execution_id,
            "version": self.version,
            "updatedAt": self.updated_at,
            "startTime": self.start_time,
            "mode": self.mode,
            "executionState": self.state,
            "executionAction": self.action,
            "executionRegion": self.execution_region,
        });
        let o = v.as_object_mut().expect("object");
        if let Some(c) = &self.comment {
            o.insert("comment".into(), c.clone().into());
        }
        if let Some(t) = self.end_time {
            o.insert("endTime".into(), t.into());
        }
        if let Some(r) = &self.recovery_execution_id {
            o.insert("recoveryExecutionId".into(), r.clone().into());
        }
        if let Some(r) = &self.actual_recovery_time {
            o.insert("actualRecoveryTime".into(), r.clone().into());
        }
        v
    }

    pub fn step_state(&self, step: &StepRecord) -> Value {
        let mut v = serde_json::json!({"name": step.name, "status": step.status});
        let o = v.as_object_mut().expect("object");
        if let Some(t) = step.start_time {
            o.insert("startTime".into(), t.into());
        }
        if let Some(t) = step.end_time {
            o.insert("endTime".into(), t.into());
        }
        if let Some(m) = &step.step_mode {
            o.insert("stepMode".into(), m.clone().into());
        }
        v
    }
}

pub(crate) fn string_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}
