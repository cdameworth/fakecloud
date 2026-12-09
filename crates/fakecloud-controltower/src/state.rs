//! Account-partitioned, serializable state for AWS Control Tower.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use fakecloud_core::multi_account::{AccountState, MultiAccountState};

pub const CONTROLTOWER_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Landing zone versions `CreateLandingZone` / `UpdateLandingZone` accept.
pub const LANDING_ZONE_VERSIONS: &[&str] = &["3.0", "3.1", "3.2", "3.3", "4.0"];

/// The newest landing zone version, surfaced as `latestAvailableVersion`.
pub const LATEST_LANDING_ZONE_VERSION: &str = "4.0";

/// A landing zone. An account (the organization's management account) owns at
/// most one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LandingZone {
    pub arn: String,
    /// The Region the landing zone was created in (its home Region).
    pub home_region: String,
    pub version: String,
    #[serde(default)]
    pub manifest: Option<Value>,
    #[serde(default)]
    pub remediation_types: Vec<String>,
    /// ACTIVE | PROCESSING | FAILED.
    pub status: String,
    /// DRIFTED | IN_SYNC.
    pub drift_status: String,
    pub created_at: DateTime<Utc>,
}

impl LandingZone {
    /// The landing zone id: the last path segment of its ARN.
    pub fn id(&self) -> &str {
        self.arn.rsplit('/').next().unwrap_or(&self.arn)
    }
}

/// One asynchronous operation record. Landing zone, baseline and control
/// operations share this shape; the fields a kind does not report stay `None`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub operation_identifier: String,
    pub operation_type: String,
    /// SUCCEEDED | FAILED | IN_PROGRESS.
    pub status: String,
    pub start_time: DateTime<Utc>,
    #[serde(default)]
    pub end_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub status_message: Option<String>,
    /// Control operations: the control, target and enabled control they act on.
    #[serde(default)]
    pub control_identifier: Option<String>,
    #[serde(default)]
    pub target_identifier: Option<String>,
    #[serde(default)]
    pub enabled_control_identifier: Option<String>,
}

/// A baseline enabled on a target (an organizational unit, or for the
/// landing-zone-managed system baselines, an account).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnabledBaseline {
    pub arn: String,
    pub baseline_identifier: String,
    /// The version the caller enabled. Landing-zone-managed baselines report
    /// none.
    #[serde(default)]
    pub baseline_version: Option<String>,
    pub target_identifier: String,
    #[serde(default)]
    pub parameters: Vec<Value>,
    /// SUCCEEDED | FAILED | UNDER_CHANGE.
    pub status: String,
    pub last_operation_identifier: String,
    /// Baselines the landing zone itself enables (log archive, audit, ...)
    /// are removed with the landing zone and cannot be disabled directly.
    #[serde(default)]
    pub managed_by_landing_zone: bool,
}

/// A control enabled on an organizational unit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnabledControl {
    pub arn: String,
    pub control_identifier: String,
    pub target_identifier: String,
    #[serde(default)]
    pub parameters: Vec<Value>,
    #[serde(default)]
    pub target_regions: Vec<String>,
    /// SUCCEEDED | FAILED | UNDER_CHANGE.
    pub status: String,
    pub last_operation_identifier: String,
}

/// Per-account Control Tower state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlTowerData {
    /// Keyed by landing zone ARN (at most one entry).
    #[serde(default)]
    pub landing_zones: BTreeMap<String, LandingZone>,
    /// Keyed by enabled baseline ARN.
    #[serde(default)]
    pub enabled_baselines: BTreeMap<String, EnabledBaseline>,
    /// Keyed by enabled control ARN.
    #[serde(default)]
    pub enabled_controls: BTreeMap<String, EnabledControl>,
    /// Landing zone operations, oldest first.
    #[serde(default)]
    pub landing_zone_operations: Vec<Operation>,
    /// Baseline operations, oldest first.
    #[serde(default)]
    pub baseline_operations: Vec<Operation>,
    /// Control operations, oldest first.
    #[serde(default)]
    pub control_operations: Vec<Operation>,
    /// Resource tags keyed by resource ARN.
    #[serde(default)]
    pub tags: BTreeMap<String, BTreeMap<String, String>>,
}

impl ControlTowerData {
    /// The account's landing zone, if one exists.
    pub fn landing_zone(&self) -> Option<&LandingZone> {
        self.landing_zones.values().next()
    }
}

impl AccountState for ControlTowerData {
    fn new_for_account(_account_id: &str, _region: &str, _endpoint: &str) -> Self {
        Self::default()
    }
}

pub type SharedControlTowerState = Arc<RwLock<MultiAccountState<ControlTowerData>>>;

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlTowerSnapshot {
    pub schema_version: u32,
    pub accounts: MultiAccountState<ControlTowerData>,
}
