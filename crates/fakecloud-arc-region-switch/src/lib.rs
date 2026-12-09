//! AWS ARC Region switch (`arc-region-switch`) for fakecloud.
//!
//! Region switch plans orchestrate a cross-Region failover: workflows of
//! steps (manual approvals, Lambda hooks, child plans, Route 53 health check
//! flips, capacity and database blocks) that run when a Region is activated
//! or deactivated. This crate serves the full control and data plane over
//! awsJson1_0 and rpcv2Cbor: plan CRUD with versions, evaluation and tags,
//! plan executions that really run in the background (approvals wait for
//! `ApprovePlanExecutionStep`, Lambda steps invoke the function through
//! fakecloud's Lambda service, child plans start their own executions,
//! failed steps pause the execution until it is resumed or the step is
//! skipped), the managed Route 53 health checks, and execution events. State
//! is account-partitioned and persisted.
//!
//! Blocks that act on other AWS resources (EC2 Auto Scaling, ECS, EKS,
//! Aurora, DocumentDB, Neptune, RDS, routing controls, event source
//! mappings, SSM commands) complete without changing those resources.

pub(crate) mod engine;
pub(crate) mod evaluation;
pub(crate) mod model;
pub mod persistence;
pub(crate) mod service;
pub(crate) mod state;
pub(crate) mod validate;
pub(crate) mod wire;

pub use service::{plan_arn, ArcRegionSwitchService, ARC_REGION_SWITCH_ACTIONS};
pub use state::{
    ArcRegionSwitchSnapshot, ArcRegionSwitchState, SharedArcRegionSwitchState,
    ARC_REGION_SWITCH_SNAPSHOT_SCHEMA_VERSION,
};
