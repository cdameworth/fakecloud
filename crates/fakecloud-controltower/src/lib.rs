//! AWS Control Tower (`controltower`) restJson1 service for fakecloud.
//!
//! The full 28-operation Control Tower API from the AWS Smithy model:
//!
//! * **Landing zones** (`Create/Get/Update/Reset/DeleteLandingZone`,
//!   `ListLandingZones`, `Get/ListLandingZoneOperations`). Manifests are
//!   validated per landing zone version (3.0-3.3 and 4.0).
//! * **Baselines** (`ListBaselines`, `GetBaseline`) from the AWS-managed
//!   catalog, and **enabled baselines** (`Enable/Disable/Update/Reset/
//!   GetEnabledBaseline`, `ListEnabledBaselines`, `GetBaselineOperation`).
//! * **Controls** (`Enable/Disable/Update/Reset/GetEnabledControl`,
//!   `ListEnabledControls`, `Get/ListControlOperations`).
//! * **Tags** on landing zones, enabled baselines and enabled controls.
//!
//! When wired to the Organizations service, Control Tower acts on the
//! caller's organization the way AWS does: a landing zone can only be set up
//! from the management account of an all-features organization, the shared
//! log archive and audit accounts must be members, version 3.x landing zones
//! create the Security (and optional Sandbox) OU and move the shared accounts
//! into it, trusted access is enabled for `controltower.amazonaws.com`,
//! baselines and controls must target organizational units of that
//! organization, and the accounts and nested OUs under a target are reported
//! as inherited ("child") enabled baselines and controls.
//!
//! Every operation completes synchronously: the returned operation already
//! reports `SUCCEEDED`, so clients polling `Get*Operation` finish at once.

pub mod catalog;
pub mod persistence;
pub mod service;
pub mod state;
pub mod validate;

pub use service::{ControlTowerService, CONTROLTOWER_ACTIONS};
pub use state::{ControlTowerData, SharedControlTowerState, CONTROLTOWER_SNAPSHOT_SCHEMA_VERSION};
