//! Amazon Bedrock AgentCore control plane (`bedrock-agentcore-control`) for
//! fakecloud.
//!
//! Implements every operation of the AgentCore control plane API (agent
//! runtimes and their endpoints and versions, browsers, browser profiles,
//! code interpreters, capacity providers, configuration bundles, datasets,
//! evaluators and online evaluation configs, gateways with their targets,
//! rules and rate limits, harnesses, memories, identity resources
//! (credential providers, workload identities, consent portals, the token
//! vault), payment managers and connectors, policy engines, policies and
//! policy generations, registries and registry records, agent insight
//! stores, tags and resource policies).
//!
//! The service is driven by the vendored Smithy model: requests are routed
//! from its `@http` traits, validated against its input shapes and answered
//! with its output shapes. Resources are real, account- and
//! region-partitioned, and persisted. Resources settle in their steady state
//! at once (`READY`/`ACTIVE`); create, update and delete responses carry the
//! transitional status AWS returns.
//!
//! Gaps: the data plane (`bedrock-agentcore`: invoking runtimes, browser and
//! code-interpreter sessions, memory events) is not part of this crate;
//! secrets are named by Secrets Manager ARNs but not written to fakecloud's
//! Secrets Manager; dataset examples load from `inlineExamples` only; Cedar
//! policy statements are stored, not evaluated.

pub(crate) mod engine;
pub(crate) mod hooks;
pub(crate) mod kinds;
pub(crate) mod model;
pub mod persistence;
pub(crate) mod project;
pub(crate) mod service;
pub(crate) mod special;
pub(crate) mod state;
pub(crate) mod validate;

pub use service::{actions, AgentCoreControlService, SERVICE_NAME};
pub use state::{
    AgentCoreControlSnapshot, AgentCoreControlState, SharedAgentCoreControlState,
    AGENTCORE_CONTROL_SNAPSHOT_SCHEMA_VERSION,
};

#[cfg(test)]
mod tests;
