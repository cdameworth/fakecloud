//! Account-partitioned, serializable state for the AgentCore control plane.
//!
//! Every resource is kept as a JSON record in its kind's table, keyed by its
//! identifier (a child resource's key is `<parent key>/<own key>`). Records
//! hold the resource's fields under their wire names plus a few internal
//! `__`-prefixed fields; responses are projected from the record onto the
//! operation's output shape, so a read returns what was written.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use fakecloud_core::multi_account::{AccountState, MultiAccountState};

pub const AGENTCORE_CONTROL_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// The resources of one account in one region.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegionState {
    /// Records by kind, then by key.
    #[serde(default)]
    pub resources: BTreeMap<String, BTreeMap<String, Value>>,
    /// Tags by resource ARN.
    #[serde(default)]
    pub tags: BTreeMap<String, BTreeMap<String, String>>,
    /// Resource-based policies by resource ARN.
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
    /// `clientToken` idempotency: `<operation>/<token>` -> the key it created.
    #[serde(default)]
    pub tokens: BTreeMap<String, String>,
    /// Monotonic counter used to order records by creation.
    #[serde(default)]
    pub seq: u64,
}

impl RegionState {
    pub fn table(&self, kind: &str) -> Option<&BTreeMap<String, Value>> {
        self.resources.get(kind)
    }

    pub fn table_mut(&mut self, kind: &str) -> &mut BTreeMap<String, Value> {
        self.resources.entry(kind.to_string()).or_default()
    }

    pub fn get(&self, kind: &str, key: &str) -> Option<&Value> {
        self.resources.get(kind).and_then(|t| t.get(key))
    }

    pub fn get_mut(&mut self, kind: &str, key: &str) -> Option<&mut Value> {
        self.resources.get_mut(kind).and_then(|t| t.get_mut(key))
    }

    pub fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }
}

/// The AgentCore control-plane state for one AWS account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentCoreControlState {
    #[serde(default)]
    pub regions: BTreeMap<String, RegionState>,
}

impl AgentCoreControlState {
    pub fn region(&mut self, region: &str) -> &mut RegionState {
        self.regions.entry(region.to_string()).or_default()
    }

    pub fn region_ref(&self, region: &str) -> Option<&RegionState> {
        self.regions.get(region)
    }
}

impl AccountState for AgentCoreControlState {
    fn new_for_account(_account_id: &str, _region: &str, _endpoint: &str) -> Self {
        Self::default()
    }
}

pub type SharedAgentCoreControlState = Arc<RwLock<MultiAccountState<AgentCoreControlState>>>;

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentCoreControlSnapshot {
    pub schema_version: u32,
    pub accounts: MultiAccountState<AgentCoreControlState>,
}
