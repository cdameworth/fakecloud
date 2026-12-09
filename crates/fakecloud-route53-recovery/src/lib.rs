//! Amazon Route 53 Application Recovery Controller (ARC) routing control for
//! fakecloud.
//!
//! Two AWS APIs share one account-partitioned, persisted state:
//!
//! * **Recovery control configuration** (`route53-recovery-control-config`,
//!   restJson1, 25 operations): clusters (each with five regional endpoints and
//!   a default control panel), control panels, routing controls, assertion and
//!   gating safety rules, resource policies and tags. Resources are created
//!   `PENDING` and settle to `DEPLOYED` on the next request, as AWS deploys them
//!   asynchronously.
//! * **Cluster data plane** (`route53-recovery-cluster`, awsJson1_0, target
//!   prefix `ToggleCustomerAPI`, 4 operations): get, list and switch routing
//!   control states `On` / `Off`, singly or in an atomic batch. Every change is
//!   evaluated against the control panel's safety rules and rejected with
//!   `ConflictException` when it would violate one, unless the rule is listed in
//!   `SafetyRulesToOverride`.
//!
//! Route 53 integration: a Route 53 health check of type `RECOVERY_CONTROL`
//! reports healthy while its routing control is `On`, which is how flipping a
//! routing control fails DNS over. That wiring lives in the server, which hands
//! Route 53 a lookup into this state and hands this crate a lookup of the health
//! checks that reference a routing control (for
//! `ListAssociatedRoute53HealthChecks`).

pub mod cluster;
mod common;
pub mod control_config;
pub mod persistence;
pub mod rules;
pub mod shared;
pub mod state;
mod validate;

use std::sync::Arc;

use tokio::sync::Mutex as AsyncMutex;

use fakecloud_persistence::SnapshotStore;

pub use cluster::{Route53RecoveryClusterService, CLUSTER_ACTIONS};
pub use common::HealthCheckLookup;
pub use control_config::{Route53RecoveryControlConfigService, CONTROL_CONFIG_ACTIONS};
pub use state::{
    Route53RecoveryData, Route53RecoverySnapshot, SharedRoute53RecoveryState,
    ROUTE53_RECOVERY_SNAPSHOT_SCHEMA_VERSION,
};

/// Builds the two Route 53 ARC services over one shared state, snapshot store
/// and snapshot lock.
pub struct Route53Recovery {
    state: SharedRoute53RecoveryState,
    snapshot_store: Option<Arc<dyn SnapshotStore>>,
    endpoint: String,
    health_checks: Option<HealthCheckLookup>,
}

impl Route53Recovery {
    pub fn new(state: SharedRoute53RecoveryState) -> Self {
        Self {
            state,
            snapshot_store: None,
            endpoint: "http://localhost:4566".to_string(),
            health_checks: None,
        }
    }

    pub fn with_snapshot_store(mut self, store: Arc<dyn SnapshotStore>) -> Self {
        self.snapshot_store = Some(store);
        self
    }

    /// The base URL each cluster advertises as its regional endpoints (a
    /// `/v1` path is appended, as AWS's cluster endpoints carry one).
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Wire the lookup of Route 53 health checks that reference a routing
    /// control, used by `ListAssociatedRoute53HealthChecks`.
    pub fn with_health_check_lookup(mut self, lookup: HealthCheckLookup) -> Self {
        self.health_checks = Some(lookup);
        self
    }

    /// The control-plane and data-plane services, sharing one core.
    pub fn build(
        self,
    ) -> (
        Route53RecoveryControlConfigService,
        Route53RecoveryClusterService,
    ) {
        let core = Arc::new(common::Core {
            state: self.state,
            snapshot_store: self.snapshot_store,
            snapshot_lock: Arc::new(AsyncMutex::new(())),
            endpoint: self.endpoint,
            health_checks: self.health_checks,
        });
        (
            Route53RecoveryControlConfigService::from_core(core.clone()),
            Route53RecoveryClusterService::from_core(core),
        )
    }
}

/// The current `On` / `Off` state of a routing control, for the Route 53
/// `RECOVERY_CONTROL` health check wiring. `None` when the routing control does
/// not exist.
pub fn routing_control_is_on(
    state: &SharedRoute53RecoveryState,
    account: &str,
    routing_control_arn: &str,
) -> Option<bool> {
    let guard = state.read();
    let data = guard.get(account)?;
    data.routing_controls
        .contains_key(routing_control_arn)
        .then(|| data.routing_control_state(routing_control_arn) == "On")
}

#[cfg(test)]
mod tests;
