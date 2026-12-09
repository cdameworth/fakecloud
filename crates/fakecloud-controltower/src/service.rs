//! Control Tower restJson1 dispatch + operation handlers.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use http::{Method, StatusCode};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use tokio::sync::Mutex as AsyncMutex;

use fakecloud_core::service::{AwsRequest, AwsResponse, AwsService, AwsServiceError};
use fakecloud_organizations::{SharedOrganizationsState, FEATURE_SET_ALL};
use fakecloud_persistence::{SnapshotHook, SnapshotStore};

use crate::catalog::{self, BASELINES};
use crate::persistence::save_snapshot;
use crate::state::{
    ControlTowerData, EnabledBaseline, EnabledControl, LandingZone, Operation,
    SharedControlTowerState, LATEST_LANDING_ZONE_VERSION,
};
use crate::validate::{
    access_denied, check_arn, check_baseline_arn, check_baseline_version,
    check_landing_zone_version, check_operation_identifier, check_tag_key, conflict, filter_list,
    max_results, not_found, paginate, parse_parameters, parse_remediation_types, parse_tags,
    plan_manifest, validation, version_lt, ManifestPlan,
};

/// Every operation name in the AWS Control Tower Smithy model.
pub const CONTROLTOWER_ACTIONS: &[&str] = &[
    "CreateLandingZone",
    "DeleteLandingZone",
    "DisableBaseline",
    "DisableControl",
    "EnableBaseline",
    "EnableControl",
    "GetBaseline",
    "GetBaselineOperation",
    "GetControlOperation",
    "GetEnabledBaseline",
    "GetEnabledControl",
    "GetLandingZone",
    "GetLandingZoneOperation",
    "ListBaselines",
    "ListControlOperations",
    "ListEnabledBaselines",
    "ListEnabledControls",
    "ListLandingZoneOperations",
    "ListLandingZones",
    "ListTagsForResource",
    "ResetEnabledBaseline",
    "ResetEnabledControl",
    "ResetLandingZone",
    "TagResource",
    "UntagResource",
    "UpdateEnabledBaseline",
    "UpdateEnabledControl",
    "UpdateLandingZone",
];

/// The service principal a landing zone enables trusted access for.
pub const CONTROLTOWER_PRINCIPAL: &str = "controltower.amazonaws.com";

const CONTROL_OPERATION_SUCCEEDED: &str = "Operation was successful.";

/// A resolved route. Every operation is a distinct `POST /<verb>` path except
/// the three tag operations, which share `/tags/{resourceArn}`.
enum Route {
    CreateLandingZone,
    DeleteLandingZone,
    DisableBaseline,
    DisableControl,
    EnableBaseline,
    EnableControl,
    GetBaseline,
    GetBaselineOperation,
    GetControlOperation,
    GetEnabledBaseline,
    GetEnabledControl,
    GetLandingZone,
    GetLandingZoneOperation,
    ListBaselines,
    ListControlOperations,
    ListEnabledBaselines,
    ListEnabledControls,
    ListLandingZoneOperations,
    ListLandingZones,
    ListTagsForResource(String),
    ResetEnabledBaseline,
    ResetEnabledControl,
    ResetLandingZone,
    TagResource(String),
    UntagResource(String),
    UpdateEnabledBaseline,
    UpdateEnabledControl,
    UpdateLandingZone,
}

impl Route {
    fn mutates(&self) -> bool {
        matches!(
            self,
            Route::CreateLandingZone
                | Route::DeleteLandingZone
                | Route::DisableBaseline
                | Route::DisableControl
                | Route::EnableBaseline
                | Route::EnableControl
                | Route::ResetEnabledBaseline
                | Route::ResetEnabledControl
                | Route::ResetLandingZone
                | Route::TagResource(_)
                | Route::UntagResource(_)
                | Route::UpdateEnabledBaseline
                | Route::UpdateEnabledControl
                | Route::UpdateLandingZone
        )
    }

    /// Whether the op may change the caller's organization (OUs, account
    /// placement, trusted access).
    fn touches_organizations(&self) -> bool {
        matches!(
            self,
            Route::CreateLandingZone | Route::UpdateLandingZone | Route::ResetLandingZone
        )
    }
}

pub struct ControlTowerService {
    state: SharedControlTowerState,
    snapshot_store: Option<Arc<dyn SnapshotStore>>,
    snapshot_lock: Arc<AsyncMutex<()>>,
    organizations: Option<SharedOrganizationsState>,
    organizations_changed: Option<SnapshotHook>,
}

impl ControlTowerService {
    pub fn new(state: SharedControlTowerState) -> Self {
        Self {
            state,
            snapshot_store: None,
            snapshot_lock: Arc::new(AsyncMutex::new(())),
            organizations: None,
            organizations_changed: None,
        }
    }

    pub fn with_snapshot_store(mut self, store: Arc<dyn SnapshotStore>) -> Self {
        self.snapshot_store = Some(store);
        self
    }

    /// Act on the caller's AWS Organizations organization: landing zones
    /// require one, and set up its OUs and trusted access; baselines and
    /// controls target its OUs. `on_change` runs after Control Tower changes
    /// the organization (persist it, notify membership observers).
    pub fn with_organizations(
        mut self,
        organizations: SharedOrganizationsState,
        on_change: Option<SnapshotHook>,
    ) -> Self {
        self.organizations = Some(organizations);
        self.organizations_changed = on_change;
        self
    }

    /// Persist hook for callers that change this service's state from outside
    /// (the reset endpoints): writes the current snapshot. `None` in memory
    /// mode.
    pub fn snapshot_hook(&self) -> Option<SnapshotHook> {
        let store = self.snapshot_store.clone()?;
        Some(fakecloud_persistence::snapshot_hook(
            self.state.clone(),
            store,
            self.snapshot_lock.clone(),
            |state, store, lock| async move {
                save_snapshot(&state, Some(store), &lock).await;
            },
        ))
    }

    async fn persist(&self) {
        save_snapshot(
            &self.state,
            self.snapshot_store.clone(),
            &self.snapshot_lock,
        )
        .await;
    }

    fn resolve_route(req: &AwsRequest) -> Option<Route> {
        let segs: Vec<String> = req
            .raw_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned())
            .collect();
        let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let m = &req.method;
        Some(match (m, segs.as_slice()) {
            (&Method::GET, ["tags", arn]) => Route::ListTagsForResource(arn.to_string()),
            (&Method::POST, ["tags", arn]) => Route::TagResource(arn.to_string()),
            (&Method::DELETE, ["tags", arn]) => Route::UntagResource(arn.to_string()),
            (&Method::POST, [verb]) => match *verb {
                "create-landingzone" => Route::CreateLandingZone,
                "delete-landingzone" => Route::DeleteLandingZone,
                "disable-baseline" => Route::DisableBaseline,
                "disable-control" => Route::DisableControl,
                "enable-baseline" => Route::EnableBaseline,
                "enable-control" => Route::EnableControl,
                "get-baseline" => Route::GetBaseline,
                "get-baseline-operation" => Route::GetBaselineOperation,
                "get-control-operation" => Route::GetControlOperation,
                "get-enabled-baseline" => Route::GetEnabledBaseline,
                "get-enabled-control" => Route::GetEnabledControl,
                "get-landingzone" => Route::GetLandingZone,
                "get-landingzone-operation" => Route::GetLandingZoneOperation,
                "list-baselines" => Route::ListBaselines,
                "list-control-operations" => Route::ListControlOperations,
                "list-enabled-baselines" => Route::ListEnabledBaselines,
                "list-enabled-controls" => Route::ListEnabledControls,
                "list-landingzone-operations" => Route::ListLandingZoneOperations,
                "list-landingzones" => Route::ListLandingZones,
                "reset-enabled-baseline" => Route::ResetEnabledBaseline,
                "reset-enabled-control" => Route::ResetEnabledControl,
                "reset-landingzone" => Route::ResetLandingZone,
                "update-enabled-baseline" => Route::UpdateEnabledBaseline,
                "update-enabled-control" => Route::UpdateEnabledControl,
                "update-landingzone" => Route::UpdateLandingZone,
                _ => return None,
            },
            _ => return None,
        })
    }
}

#[async_trait]
impl AwsService for ControlTowerService {
    fn service_name(&self) -> &str {
        "controltower"
    }

    fn supported_actions(&self) -> &[&str] {
        CONTROLTOWER_ACTIONS
    }

    async fn handle(&self, req: AwsRequest) -> Result<AwsResponse, AwsServiceError> {
        let Some(route) = Self::resolve_route(&req) else {
            return Err(AwsServiceError::aws_error(
                StatusCode::NOT_FOUND,
                "UnknownOperationException",
                format!("Unknown operation: {} {}", req.method, req.raw_path),
            ));
        };
        let mutates = route.mutates();
        let touches_orgs = route.touches_organizations();
        let body = parse_json(&req.body)?;
        let ctx = Ctx {
            account: req.account_id.clone(),
            region: req.region.clone(),
        };
        let result = match route {
            Route::CreateLandingZone => self.create_landing_zone(&ctx, &body),
            Route::DeleteLandingZone => self.delete_landing_zone(&ctx, &body),
            Route::DisableBaseline => self.disable_baseline(&ctx, &body),
            Route::DisableControl => self.disable_control(&ctx, &body),
            Route::EnableBaseline => self.enable_baseline(&ctx, &body),
            Route::EnableControl => self.enable_control(&ctx, &body),
            Route::GetBaseline => self.get_baseline(&ctx, &body),
            Route::GetBaselineOperation => self.get_baseline_operation(&ctx, &body),
            Route::GetControlOperation => self.get_control_operation(&ctx, &body),
            Route::GetEnabledBaseline => self.get_enabled_baseline(&ctx, &body),
            Route::GetEnabledControl => self.get_enabled_control(&ctx, &body),
            Route::GetLandingZone => self.get_landing_zone(&ctx, &body),
            Route::GetLandingZoneOperation => self.get_landing_zone_operation(&ctx, &body),
            Route::ListBaselines => self.list_baselines(&ctx, &body),
            Route::ListControlOperations => self.list_control_operations(&ctx, &body),
            Route::ListEnabledBaselines => self.list_enabled_baselines(&ctx, &body),
            Route::ListEnabledControls => self.list_enabled_controls(&ctx, &body),
            Route::ListLandingZoneOperations => self.list_landing_zone_operations(&ctx, &body),
            Route::ListLandingZones => self.list_landing_zones(&ctx, &body),
            Route::ListTagsForResource(arn) => self.list_tags_for_resource(&ctx, &arn),
            Route::ResetEnabledBaseline => self.reset_enabled_baseline(&ctx, &body),
            Route::ResetEnabledControl => self.reset_enabled_control(&ctx, &body),
            Route::ResetLandingZone => self.reset_landing_zone(&ctx, &body),
            Route::TagResource(arn) => self.tag_resource(&ctx, &arn, &body),
            Route::UntagResource(arn) => self.untag_resource(&ctx, &arn, &req.raw_query),
            Route::UpdateEnabledBaseline => self.update_enabled_baseline(&ctx, &body),
            Route::UpdateEnabledControl => self.update_enabled_control(&ctx, &body),
            Route::UpdateLandingZone => self.update_landing_zone(&ctx, &body),
        };
        if mutates && result.is_ok() {
            self.persist().await;
            if touches_orgs {
                if let Some(hook) = &self.organizations_changed {
                    hook().await;
                }
            }
        }
        result
    }
}

/// The caller of one request.
struct Ctx {
    account: String,
    region: String,
}

// ---------------------------------------------------------------------------
// Organizations view
// ---------------------------------------------------------------------------

/// A copy of the parts of the caller's organization Control Tower reads, so
/// no Organizations lock is held while Control Tower state is locked.
#[derive(Debug, Clone)]
struct OrgView {
    org_id: String,
    management_account_id: String,
    feature_set: String,
    /// OU id -> (ARN, parent id).
    ous: BTreeMap<String, (String, String)>,
    /// Account id -> (ARN, parent id, status).
    accounts: BTreeMap<String, (String, String, String)>,
}

impl OrgView {
    /// Resolve an OU ARN of this organization to its OU id.
    fn ou_of_arn(&self, arn: &str) -> Option<String> {
        let rest = arn.strip_prefix("arn:aws:organizations::")?;
        let (_, path) = rest.split_once(':')?;
        let mut parts = path.split('/');
        if parts.next()? != "ou" || parts.next()? != self.org_id {
            return None;
        }
        let ou = parts.next()?;
        if parts.next().is_some() || !self.ous.contains_key(ou) {
            return None;
        }
        Some(ou.to_string())
    }

    fn accounts_in(&self, ou_id: &str) -> Vec<(String, String)> {
        self.accounts
            .iter()
            .filter(|(_, (_, parent, _))| parent == ou_id)
            .map(|(id, (arn, _, _))| (id.clone(), arn.clone()))
            .collect()
    }

    /// Every OU nested (at any depth) under `ou_id`, parents first.
    fn descendant_ous(&self, ou_id: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut frontier = vec![ou_id.to_string()];
        while let Some(parent) = frontier.pop() {
            for (id, (arn, p)) in &self.ous {
                if *p == parent {
                    out.push((id.clone(), arn.clone()));
                    frontier.push(id.clone());
                }
            }
        }
        out
    }
}

enum OrgLookup {
    /// Control Tower runs without the Organizations service.
    NotWired,
    /// The caller belongs to no organization.
    NoOrganization,
    Org(Box<OrgView>),
}

impl ControlTowerService {
    fn org_lookup(&self, account: &str) -> OrgLookup {
        let Some(orgs) = &self.organizations else {
            return OrgLookup::NotWired;
        };
        let guard = orgs.read();
        let Some(org) = guard.org_of_account(account) else {
            return OrgLookup::NoOrganization;
        };
        OrgLookup::Org(Box::new(OrgView {
            org_id: org.org_id.clone(),
            management_account_id: org.management_account_id.clone(),
            feature_set: org.feature_set.clone(),
            ous: org
                .ous
                .values()
                .map(|ou| (ou.id.clone(), (ou.arn.clone(), ou.parent_id.clone())))
                .collect(),
            accounts: org
                .accounts
                .values()
                .map(|a| {
                    (
                        a.id.clone(),
                        (a.arn.clone(), a.parent_id.clone(), a.status.clone()),
                    )
                })
                .collect(),
        }))
    }

    fn org_view(&self, account: &str) -> Option<OrgView> {
        match self.org_lookup(account) {
            OrgLookup::Org(v) => Some(*v),
            _ => None,
        }
    }

    /// Check a baseline / control target: an OU ARN, and when Organizations is
    /// wired, an OU of the caller's organization.
    fn check_ou_target(&self, ctx: &Ctx, target: &str) -> Result<(), AwsServiceError> {
        if !is_ou_arn(target) {
            return Err(validation(&format!(
                "Target {target} is not an organizational unit ARN."
            )));
        }
        if let OrgLookup::Org(org) = self.org_lookup(&ctx.account) {
            if org.ou_of_arn(target).is_none() {
                return Err(not_found(&format!(
                    "Target {target} was not found in the organization."
                )));
            }
        }
        Ok(())
    }

    /// Validate that the organization can host the landing zone the manifest
    /// describes, then set it up: create the version 3.x Security / Sandbox
    /// OUs, move the shared accounts into the Security OU and enable trusted
    /// access for Control Tower. Returns the organization's account ARNs for
    /// the shared accounts (or synthesized ones when Organizations is not
    /// wired).
    fn prepare_organization(
        &self,
        ctx: &Ctx,
        plan: &ManifestPlan,
    ) -> Result<BTreeMap<String, String>, AwsServiceError> {
        let fallback = |id: &str| format!("arn:aws:organizations::{}:account/{id}", ctx.account);
        let view = match self.org_lookup(&ctx.account) {
            OrgLookup::NotWired => {
                let mut arns: BTreeMap<String, String> = plan
                    .shared_accounts()
                    .into_iter()
                    .map(|id| (id.to_string(), fallback(id)))
                    .collect();
                arns.insert(ctx.account.clone(), fallback(&ctx.account));
                return Ok(arns);
            }
            OrgLookup::NoOrganization => {
                return Err(validation(
                    "AWS Control Tower requires an AWS Organizations organization with all features enabled. Create one before you set up a landing zone.",
                ))
            }
            OrgLookup::Org(v) => v,
        };
        if view.management_account_id != ctx.account {
            return Err(access_denied(
                "A landing zone can only be set up from the organization's management account.",
            ));
        }
        if view.feature_set != FEATURE_SET_ALL {
            return Err(validation(
                "AWS Control Tower requires an organization with all features enabled.",
            ));
        }
        for id in plan.shared_accounts() {
            if id == view.management_account_id {
                return Err(validation(&format!(
                    "Account {id} is the management account and cannot be a shared account of the landing zone."
                )));
            }
            match view.accounts.get(id) {
                Some((_, _, status)) if status == "ACTIVE" => {}
                _ => {
                    return Err(validation(&format!(
                        "Account {id} is not an active member of organization {}.",
                        view.org_id
                    )))
                }
            }
        }

        let orgs = self
            .organizations
            .as_ref()
            .expect("organizations wired when an org view exists");
        let mut guard = orgs.write();
        let org = guard
            .org_of_account_mut(&ctx.account)
            .ok_or_else(|| validation("The organization no longer exists."))?;
        let root = org.root_id.clone();
        let ensure_ou = |org: &mut fakecloud_organizations::OrganizationState,
                         name: &str|
         -> Result<String, AwsServiceError> {
            if let Some(ou) = org
                .ous
                .values()
                .find(|ou| ou.parent_id == root && ou.name == name)
            {
                return Ok(ou.id.clone());
            }
            org.create_ou(&root, name)
                .map(|ou| ou.id)
                .map_err(|e| validation(&format!("Could not create OU {name}: {e:?}")))
        };
        if let Some(name) = &plan.security_ou_name {
            let security = ensure_ou(org, name)?;
            for id in [&plan.log_archive_account, &plan.audit_account]
                .into_iter()
                .flatten()
            {
                let current = org
                    .accounts
                    .get(id.as_str())
                    .map(|a| a.parent_id.clone())
                    .unwrap_or_default();
                if current != security {
                    org.move_account(id, &current, &security)
                        .map_err(|e| validation(&format!("Could not move account {id}: {e:?}")))?;
                }
            }
        }
        if let Some(name) = &plan.sandbox_ou_name {
            ensure_ou(org, name)?;
        }
        org.enable_aws_service_access(CONTROLTOWER_PRINCIPAL);
        let mut arns: BTreeMap<String, String> = plan
            .shared_accounts()
            .into_iter()
            .map(|id| (id.to_string(), org.account_arn(id)))
            .collect();
        arns.insert(ctx.account.clone(), org.account_arn(&ctx.account));
        Ok(arns)
    }
}

fn is_ou_arn(arn: &str) -> bool {
    arn.strip_prefix("arn:aws:organizations::")
        .and_then(|r| r.split_once(':'))
        .map(|(_, path)| path.starts_with("ou/") && path.split('/').count() == 3)
        .unwrap_or(false)
}

/// Whether `id` is a control identifier Control Tower recognises:
/// `arn:aws:controlcatalog:::control/<id>` or
/// `arn:aws:controltower:<region>::control/<ID>`.
fn is_control_identifier(id: &str) -> bool {
    if let Some(rest) = id.strip_prefix("arn:aws:controlcatalog:::control/") {
        return !rest.is_empty() && !rest.contains('/');
    }
    id.strip_prefix("arn:aws:controltower:")
        .and_then(|r| r.split_once("::control/"))
        .map(|(region, rest)| !region.is_empty() && !rest.is_empty() && !rest.contains('/'))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Landing zones
// ---------------------------------------------------------------------------

/// The baselines a landing zone enables on its own accounts:
/// `(baseline name, target account id)`.
fn system_baselines(plan: &ManifestPlan, management: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(a) = &plan.log_archive_account {
        out.push((catalog::LOG_ARCHIVE_BASELINE, a.clone()));
    }
    if let Some(a) = &plan.audit_account {
        out.push((catalog::AUDIT_BASELINE, a.clone()));
    }
    if plan.access_management {
        out.push((catalog::IDENTITY_CENTER_BASELINE, management.to_string()));
    }
    if let Some(a) = &plan.central_backup_account {
        out.push((catalog::BACKUP_CENTRAL_VAULT_BASELINE, a.clone()));
    }
    if let Some(a) = &plan.backup_admin_account {
        out.push((catalog::BACKUP_ADMIN_BASELINE, a.clone()));
    }
    out
}

impl ControlTowerService {
    /// Bring the landing-zone-managed enabled baselines in line with `plan`:
    /// keep the ones still wanted, add new ones, drop the rest.
    fn sync_system_baselines(
        ctx: &Ctx,
        data: &mut ControlTowerData,
        home_region: &str,
        plan: &ManifestPlan,
        account_arns: &BTreeMap<String, String>,
    ) {
        let wanted: Vec<(String, String)> = system_baselines(plan, &ctx.account)
            .into_iter()
            .filter_map(|(name, account)| {
                let b = catalog::by_name(name)?;
                let target = account_arns.get(&account)?.clone();
                Some((catalog::baseline_arn(home_region, b.id), target))
            })
            .collect();
        let stale: Vec<String> = data
            .enabled_baselines
            .values()
            .filter(|eb| {
                eb.managed_by_landing_zone
                    && !wanted
                        .iter()
                        .any(|(b, t)| *b == eb.baseline_identifier && *t == eb.target_identifier)
            })
            .map(|eb| eb.arn.clone())
            .collect();
        for arn in stale {
            data.enabled_baselines.remove(&arn);
            data.tags.remove(&arn);
            let op = operation("DISABLE_BASELINE", None);
            data.baseline_operations.push(op);
        }
        for (baseline, target) in wanted {
            let exists = data
                .enabled_baselines
                .values()
                .any(|eb| eb.baseline_identifier == baseline && eb.target_identifier == target);
            if exists {
                continue;
            }
            let op = operation("ENABLE_BASELINE", None);
            let arn = format!(
                "arn:aws:controltower:{home_region}:{}:enabledbaseline/X{}",
                ctx.account,
                random_id(16)
            );
            data.enabled_baselines.insert(
                arn.clone(),
                EnabledBaseline {
                    arn,
                    baseline_identifier: baseline,
                    baseline_version: None,
                    target_identifier: target,
                    parameters: Vec::new(),
                    status: "SUCCEEDED".to_string(),
                    last_operation_identifier: op.operation_identifier.clone(),
                    managed_by_landing_zone: true,
                },
            );
            data.baseline_operations.push(op);
        }
    }

    fn create_landing_zone(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let version = require_str(body, "version")?;
        check_landing_zone_version(version)?;
        let remediation = parse_remediation_types(body.get("remediationTypes"))?;
        let tags = parse_tags(body.get("tags"), "tags")?;
        let manifest = body.get("manifest").filter(|m| !m.is_null()).cloned();
        let plan = plan_manifest(version, manifest.as_ref())?;
        if let Some(existing) = self
            .state
            .read()
            .get(&ctx.account)
            .and_then(|d| d.landing_zone())
        {
            return Err(conflict(&format!(
                "A landing zone already exists in this account: {}.",
                existing.arn
            )));
        }
        let account_arns = self.prepare_organization(ctx, &plan)?;

        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        if data.landing_zone().is_some() {
            return Err(conflict("A landing zone already exists in this account."));
        }
        let arn = format!(
            "arn:aws:controltower:{}:{}:landingzone/{}",
            ctx.region,
            ctx.account,
            random_id(16)
        );
        let op = operation("CREATE", None);
        let op_id = op.operation_identifier.clone();
        data.landing_zones.insert(
            arn.clone(),
            LandingZone {
                arn: arn.clone(),
                home_region: ctx.region.clone(),
                version: version.to_string(),
                manifest,
                remediation_types: remediation.unwrap_or_default(),
                status: "ACTIVE".to_string(),
                drift_status: "IN_SYNC".to_string(),
                created_at: Utc::now(),
            },
        );
        data.landing_zone_operations.push(op);
        if !tags.is_empty() {
            data.tags.insert(arn.clone(), tags);
        }
        Self::sync_system_baselines(ctx, data, &ctx.region, &plan, &account_arns);
        Ok(ok(json!({ "arn": arn, "operationIdentifier": op_id })))
    }

    /// Resolve a `landingZoneIdentifier` (ARN or id) to the caller's landing
    /// zone ARN.
    fn landing_zone_arn(&self, ctx: &Ctx, body: &Value) -> Result<String, AwsServiceError> {
        let id = require_str(body, "landingZoneIdentifier")?;
        let guard = self.state.read();
        guard
            .get(&ctx.account)
            .and_then(|d| d.landing_zone())
            .filter(|lz| lz.arn == id || lz.id() == id)
            .map(|lz| lz.arn.clone())
            .ok_or_else(|| not_found(&format!("Landing zone {id} was not found.")))
    }

    fn get_landing_zone(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = self.landing_zone_arn(ctx, body)?;
        let guard = self.state.read();
        let lz = guard
            .get(&ctx.account)
            .and_then(|d| d.landing_zones.get(&arn))
            .ok_or_else(|| not_found("Landing zone was not found."))?;
        let mut out = json!({
            "version": lz.version,
            "arn": lz.arn,
            "status": lz.status,
            "latestAvailableVersion": LATEST_LANDING_ZONE_VERSION,
            "driftStatus": { "status": lz.drift_status },
            "manifest": lz.manifest.clone().unwrap_or_else(|| json!({})),
        });
        if !lz.remediation_types.is_empty() {
            out["remediationTypes"] = json!(lz.remediation_types);
        }
        Ok(ok(json!({ "landingZone": out })))
    }

    fn update_landing_zone(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let version = require_str(body, "version")?;
        check_landing_zone_version(version)?;
        let remediation = parse_remediation_types(body.get("remediationTypes"))?;
        let arn = self.landing_zone_arn(ctx, body)?;
        let (current_version, current_manifest) = {
            let guard = self.state.read();
            let lz = guard
                .get(&ctx.account)
                .and_then(|d| d.landing_zones.get(&arn))
                .ok_or_else(|| not_found("Landing zone was not found."))?;
            (lz.version.clone(), lz.manifest.clone())
        };
        if version_lt(version, &current_version) {
            return Err(validation(&format!(
                "The landing zone is at version {current_version} and cannot be downgraded to {version}."
            )));
        }
        let manifest = match body.get("manifest").filter(|m| !m.is_null()) {
            Some(m) => Some(m.clone()),
            None if !version_lt(version, "4.0") && version_lt(&current_version, "4.0") => None,
            None => current_manifest,
        };
        let plan = plan_manifest(version, manifest.as_ref())?;
        let account_arns = self.prepare_organization(ctx, &plan)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let home_region = {
            let lz = data
                .landing_zones
                .get_mut(&arn)
                .ok_or_else(|| not_found("Landing zone was not found."))?;
            lz.version = version.to_string();
            lz.manifest = manifest;
            if let Some(r) = remediation {
                lz.remediation_types = r;
            }
            lz.status = "ACTIVE".to_string();
            lz.drift_status = "IN_SYNC".to_string();
            lz.home_region.clone()
        };
        let op = operation("UPDATE", None);
        let op_id = op.operation_identifier.clone();
        data.landing_zone_operations.push(op);
        Self::sync_system_baselines(ctx, data, &home_region, &plan, &account_arns);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn reset_landing_zone(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = self.landing_zone_arn(ctx, body)?;
        let (version, manifest) = {
            let guard = self.state.read();
            let lz = guard
                .get(&ctx.account)
                .and_then(|d| d.landing_zones.get(&arn))
                .ok_or_else(|| not_found("Landing zone was not found."))?;
            (lz.version.clone(), lz.manifest.clone())
        };
        let plan = plan_manifest(&version, manifest.as_ref())?;
        let account_arns = self.prepare_organization(ctx, &plan)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let home_region = {
            let lz = data
                .landing_zones
                .get_mut(&arn)
                .ok_or_else(|| not_found("Landing zone was not found."))?;
            lz.status = "ACTIVE".to_string();
            lz.drift_status = "IN_SYNC".to_string();
            lz.home_region.clone()
        };
        let op = operation("RESET", None);
        let op_id = op.operation_identifier.clone();
        data.landing_zone_operations.push(op);
        Self::sync_system_baselines(ctx, data, &home_region, &plan, &account_arns);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn delete_landing_zone(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = self.landing_zone_arn(ctx, body)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        data.landing_zones.remove(&arn);
        data.tags.remove(&arn);
        // Decommissioning removes everything Control Tower governs.
        let baselines: Vec<String> = data.enabled_baselines.keys().cloned().collect();
        for eb in baselines {
            data.enabled_baselines.remove(&eb);
            data.tags.remove(&eb);
        }
        let controls: Vec<String> = data.enabled_controls.keys().cloned().collect();
        for ec in controls {
            data.enabled_controls.remove(&ec);
            data.tags.remove(&ec);
        }
        let op = operation("DELETE", None);
        let op_id = op.operation_identifier.clone();
        data.landing_zone_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn list_landing_zones(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let max = max_results(body, 1, 1)?;
        let arns: Vec<Value> = self
            .state
            .read()
            .get(&ctx.account)
            .map(|d| {
                d.landing_zones
                    .keys()
                    .map(|a| json!({ "arn": a }))
                    .collect()
            })
            .unwrap_or_default();
        let (page, next) = paginate(arns, body, max)?;
        Ok(ok(with_token(json!({ "landingZones": page }), next)))
    }

    fn get_landing_zone_operation(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let id = require_str(body, "operationIdentifier")?;
        check_operation_identifier(id)?;
        let guard = self.state.read();
        let op = guard
            .get(&ctx.account)
            .and_then(|d| {
                d.landing_zone_operations
                    .iter()
                    .find(|o| o.operation_identifier == id)
            })
            .ok_or_else(|| not_found(&format!("Landing zone operation {id} was not found.")))?;
        Ok(ok(json!({ "operationDetails": operation_details(op) })))
    }

    fn list_landing_zone_operations(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let max = max_results(body, 1, 100)?;
        let filter = body.get("filter").filter(|f| !f.is_null());
        let types = filter_list(
            filter,
            "types",
            1,
            Some(&["DELETE", "CREATE", "UPDATE", "RESET"]),
        )?;
        let statuses = filter_list(
            filter,
            "statuses",
            1,
            Some(&["SUCCEEDED", "FAILED", "IN_PROGRESS"]),
        )?;
        let ops: Vec<Value> = self
            .state
            .read()
            .get(&ctx.account)
            .map(|d| {
                d.landing_zone_operations
                    .iter()
                    .rev()
                    .filter(|o| matches_any(&types, &o.operation_type))
                    .filter(|o| matches_any(&statuses, &o.status))
                    .map(|o| {
                        json!({
                            "operationType": o.operation_type,
                            "operationIdentifier": o.operation_identifier,
                            "status": o.status,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (page, next) = paginate(ops, body, max)?;
        Ok(ok(with_token(
            json!({ "landingZoneOperations": page }),
            next,
        )))
    }

    /// The caller's landing zone, required before baselines and controls can
    /// be enabled.
    fn require_landing_zone(&self, ctx: &Ctx) -> Result<LandingZone, AwsServiceError> {
        self.state
            .read()
            .get(&ctx.account)
            .and_then(|d| d.landing_zone().cloned())
            .ok_or_else(|| {
                validation(
                    "AWS Control Tower is not set up in this account. Create a landing zone first.",
                )
            })
    }
}

// ---------------------------------------------------------------------------
// Baselines
// ---------------------------------------------------------------------------

/// An enabled baseline as reported: one the caller enabled, or a child an
/// account inherits from the baseline enabled on its OU.
struct BaselineView {
    arn: String,
    baseline_identifier: String,
    baseline_version: Option<String>,
    target_identifier: String,
    parent_identifier: Option<String>,
    parameters: Vec<Value>,
    status: String,
    last_operation_identifier: String,
}

impl BaselineView {
    fn summary(&self) -> Value {
        let mut v = json!({
            "arn": self.arn,
            "baselineIdentifier": self.baseline_identifier,
            "targetIdentifier": self.target_identifier,
            "statusSummary": {
                "status": self.status,
                "lastOperationIdentifier": self.last_operation_identifier,
            },
            "driftStatusSummary": {
                "types": {
                    "inheritance": { "status": "IN_SYNC" },
                    "source": { "status": "IN_SYNC" },
                }
            },
        });
        if let Some(ver) = &self.baseline_version {
            v["baselineVersion"] = json!(ver);
        }
        if let Some(p) = &self.parent_identifier {
            v["parentIdentifier"] = json!(p);
        }
        v
    }

    fn details(&self) -> Value {
        let mut v = self.summary();
        v["parameters"] = json!(self.parameters);
        v
    }
}

fn baseline_views(
    data: &ControlTowerData,
    org: Option<&OrgView>,
    include_children: bool,
) -> Vec<BaselineView> {
    let mut out = Vec::new();
    for eb in data.enabled_baselines.values() {
        out.push(BaselineView {
            arn: eb.arn.clone(),
            baseline_identifier: eb.baseline_identifier.clone(),
            baseline_version: eb.baseline_version.clone(),
            target_identifier: eb.target_identifier.clone(),
            parent_identifier: None,
            parameters: eb.parameters.clone(),
            status: eb.status.clone(),
            last_operation_identifier: eb.last_operation_identifier.clone(),
        });
        if !include_children || eb.managed_by_landing_zone {
            continue;
        }
        let Some(org) = org else { continue };
        let Some(ou) = org.ou_of_arn(&eb.target_identifier) else {
            continue;
        };
        for (account, account_arn) in org.accounts_in(&ou) {
            out.push(BaselineView {
                arn: child_arn(&eb.arn, &account),
                baseline_identifier: eb.baseline_identifier.clone(),
                baseline_version: eb.baseline_version.clone(),
                target_identifier: account_arn,
                parent_identifier: Some(eb.arn.clone()),
                parameters: eb.parameters.clone(),
                status: eb.status.clone(),
                last_operation_identifier: eb.last_operation_identifier.clone(),
            });
        }
    }
    out
}

impl ControlTowerService {
    fn list_baselines(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let max = max_results(body, 4, 100)?;
        let items: Vec<Value> = BASELINES
            .iter()
            .map(|b| {
                json!({
                    "arn": catalog::baseline_arn(&ctx.region, b.id),
                    "name": b.name,
                    "description": b.description,
                })
            })
            .collect();
        let (page, next) = paginate(items, body, max)?;
        Ok(ok(with_token(json!({ "baselines": page }), next)))
    }

    fn get_baseline(&self, _ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let id = require_str(body, "baselineIdentifier")?;
        check_baseline_arn(id)?;
        let b = catalog::by_arn(id)
            .ok_or_else(|| not_found(&format!("Baseline {id} was not found.")))?;
        Ok(ok(json!({
            "arn": id,
            "name": b.name,
            "description": b.description,
        })))
    }

    /// Look up an enabled baseline the caller may change (not a child, not
    /// one the landing zone manages).
    fn owned_enabled_baseline(
        &self,
        ctx: &Ctx,
        arn: &str,
    ) -> Result<EnabledBaseline, AwsServiceError> {
        check_arn(arn, "enabledBaselineIdentifier")?;
        let found = self
            .state
            .read()
            .get(&ctx.account)
            .and_then(|d| d.enabled_baselines.get(arn).cloned());
        match found {
            Some(eb) if eb.managed_by_landing_zone => Err(validation(&format!(
                "Enabled baseline {arn} is managed by the landing zone. Update the landing zone instead."
            ))),
            Some(eb) => Ok(eb),
            None if self.find_baseline_view(ctx, arn).is_some() => Err(validation(&format!(
                "Enabled baseline {arn} is inherited from its parent and cannot be changed directly."
            ))),
            None => Err(not_found(&format!("Enabled baseline {arn} was not found."))),
        }
    }

    fn find_baseline_view(&self, ctx: &Ctx, arn: &str) -> Option<BaselineView> {
        let org = self.org_view(&ctx.account);
        let guard = self.state.read();
        let data = guard.get(&ctx.account)?;
        baseline_views(data, org.as_ref(), true)
            .into_iter()
            .find(|v| v.arn == arn)
    }

    fn enable_baseline(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let version = require_str(body, "baselineVersion")?;
        check_baseline_version(version)?;
        let baseline = require_str(body, "baselineIdentifier")?;
        check_arn(baseline, "baselineIdentifier")?;
        let target = require_str(body, "targetIdentifier")?;
        check_arn(target, "targetIdentifier")?;
        let parameters = parse_parameters(body.get("parameters"))?;
        let tags = parse_tags(body.get("tags"), "tags")?;
        let lz = self.require_landing_zone(ctx)?;
        let entry = catalog::by_arn(baseline)
            .ok_or_else(|| not_found(&format!("Baseline {baseline} was not found.")))?;
        if !entry.ou_enableable {
            return Err(validation(&format!(
                "Baseline {} cannot be enabled on an organizational unit.",
                entry.name
            )));
        }
        self.check_ou_target(ctx, target)?;

        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let on_target = |name: &str| {
            data.enabled_baselines.values().any(|eb| {
                eb.target_identifier == target
                    && catalog::by_arn(&eb.baseline_identifier).is_some_and(|b| b.name == name)
            })
        };
        if on_target(entry.name) {
            return Err(validation(&format!(
                "Baseline {} is already enabled on target {target}.",
                entry.name
            )));
        }
        if entry.name == catalog::BACKUP_BASELINE && !on_target(catalog::AWS_CONTROL_TOWER_BASELINE)
        {
            return Err(validation(&format!(
                "BackupBaseline requires AWSControlTowerBaseline to be enabled on target {target}."
            )));
        }
        if entry.name == catalog::AWS_CONTROL_TOWER_BASELINE {
            check_identity_center_parameter(data, &lz, &parameters)?;
        }
        let op = operation("ENABLE_BASELINE", None);
        let op_id = op.operation_identifier.clone();
        let arn = format!(
            "arn:aws:controltower:{}:{}:enabledbaseline/X{}",
            ctx.region,
            ctx.account,
            random_id(16)
        );
        data.enabled_baselines.insert(
            arn.clone(),
            EnabledBaseline {
                arn: arn.clone(),
                baseline_identifier: baseline.to_string(),
                baseline_version: Some(version.to_string()),
                target_identifier: target.to_string(),
                parameters,
                status: "SUCCEEDED".to_string(),
                last_operation_identifier: op_id.clone(),
                managed_by_landing_zone: false,
            },
        );
        data.baseline_operations.push(op);
        if !tags.is_empty() {
            data.tags.insert(arn.clone(), tags);
        }
        Ok(ok(json!({ "operationIdentifier": op_id, "arn": arn })))
    }

    fn disable_baseline(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = require_str(body, "enabledBaselineIdentifier")?;
        let eb = self.owned_enabled_baseline(ctx, arn)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let is_ct_baseline = catalog::by_arn(&eb.baseline_identifier)
            .is_some_and(|b| b.name == catalog::AWS_CONTROL_TOWER_BASELINE);
        if is_ct_baseline {
            let dependent = data.enabled_baselines.values().any(|other| {
                other.target_identifier == eb.target_identifier
                    && catalog::by_arn(&other.baseline_identifier)
                        .is_some_and(|b| b.name == catalog::BACKUP_BASELINE)
            });
            if dependent {
                return Err(validation(
                    "Disable BackupBaseline on this target before you disable AWSControlTowerBaseline.",
                ));
            }
        }
        data.enabled_baselines.remove(arn);
        data.tags.remove(arn);
        let op = operation("DISABLE_BASELINE", None);
        let op_id = op.operation_identifier.clone();
        data.baseline_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn update_enabled_baseline(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let version = require_str(body, "baselineVersion")?;
        check_baseline_version(version)?;
        let arn = require_str(body, "enabledBaselineIdentifier")?;
        let parameters = parse_parameters(body.get("parameters"))?;
        let eb = self.owned_enabled_baseline(ctx, arn)?;
        let lz = self.require_landing_zone(ctx)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        if catalog::by_arn(&eb.baseline_identifier)
            .is_some_and(|b| b.name == catalog::AWS_CONTROL_TOWER_BASELINE)
        {
            check_identity_center_parameter(data, &lz, &parameters)?;
        }
        let op = operation("UPDATE_ENABLED_BASELINE", None);
        let op_id = op.operation_identifier.clone();
        if let Some(stored) = data.enabled_baselines.get_mut(arn) {
            stored.baseline_version = Some(version.to_string());
            stored.parameters = parameters;
            stored.status = "SUCCEEDED".to_string();
            stored.last_operation_identifier = op_id.clone();
        }
        data.baseline_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn reset_enabled_baseline(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let arn = require_str(body, "enabledBaselineIdentifier")?;
        self.owned_enabled_baseline(ctx, arn)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let op = operation("RESET_ENABLED_BASELINE", None);
        let op_id = op.operation_identifier.clone();
        if let Some(stored) = data.enabled_baselines.get_mut(arn) {
            stored.status = "SUCCEEDED".to_string();
            stored.last_operation_identifier = op_id.clone();
        }
        data.baseline_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn get_enabled_baseline(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let arn = require_str(body, "enabledBaselineIdentifier")?;
        check_arn(arn, "enabledBaselineIdentifier")?;
        let view = self
            .find_baseline_view(ctx, arn)
            .ok_or_else(|| not_found(&format!("Enabled baseline {arn} was not found.")))?;
        Ok(ok(json!({ "enabledBaselineDetails": view.details() })))
    }

    fn list_enabled_baselines(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let max = max_results(body, 5, 100)?;
        let include_children = body
            .get("includeChildren")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let filter = body.get("filter").filter(|f| !f.is_null());
        let targets = filter_list(filter, "targetIdentifiers", 5, None)?;
        let baselines = filter_list(filter, "baselineIdentifiers", 5, None)?;
        let parents = filter_list(filter, "parentIdentifiers", 5, None)?;
        let statuses = filter_list(
            filter,
            "statuses",
            1,
            Some(&["SUCCEEDED", "FAILED", "UNDER_CHANGE"]),
        )?;
        let inheritance = filter_list(
            filter,
            "inheritanceDriftStatuses",
            1,
            Some(&["IN_SYNC", "DRIFTED"]),
        )?;
        let source = filter_list(
            filter,
            "sourceDriftStatuses",
            1,
            Some(&["IN_SYNC", "DRIFTED"]),
        )?;
        let org = self.org_view(&ctx.account);
        let guard = self.state.read();
        let items: Vec<Value> = guard
            .get(&ctx.account)
            .map(|d| baseline_views(d, org.as_ref(), include_children))
            .unwrap_or_default()
            .into_iter()
            .filter(|v| matches_any(&targets, &v.target_identifier))
            .filter(|v| matches_any(&baselines, &v.baseline_identifier))
            .filter(|v| match &parents {
                None => true,
                Some(p) => v.parent_identifier.as_ref().is_some_and(|x| p.contains(x)),
            })
            .filter(|v| matches_any(&statuses, &v.status))
            .filter(|_| matches_any(&inheritance, "IN_SYNC") && matches_any(&source, "IN_SYNC"))
            .map(|v| v.summary())
            .collect();
        let (page, next) = paginate(items, body, max)?;
        Ok(ok(with_token(json!({ "enabledBaselines": page }), next)))
    }

    fn get_baseline_operation(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let id = require_str(body, "operationIdentifier")?;
        check_operation_identifier(id)?;
        let guard = self.state.read();
        let op = guard
            .get(&ctx.account)
            .and_then(|d| {
                d.baseline_operations
                    .iter()
                    .find(|o| o.operation_identifier == id)
            })
            .ok_or_else(|| not_found(&format!("Baseline operation {id} was not found.")))?;
        Ok(ok(json!({ "baselineOperation": operation_details(op) })))
    }
}

/// When the landing zone manages IAM Identity Center, `AWSControlTowerBaseline`
/// must name the Identity Center enabled baseline in its
/// `IdentityCenterEnabledBaselineArn` parameter.
fn check_identity_center_parameter(
    data: &ControlTowerData,
    lz: &LandingZone,
    parameters: &[Value],
) -> Result<(), AwsServiceError> {
    let given = parameters
        .iter()
        .find(|p| p["key"] == catalog::IDENTITY_CENTER_PARAMETER)
        .map(|p| p["value"].as_str().unwrap_or_default().to_string());
    let identity_center = data
        .enabled_baselines
        .values()
        .find(|eb| {
            eb.managed_by_landing_zone
                && catalog::by_arn(&eb.baseline_identifier)
                    .is_some_and(|b| b.name == catalog::IDENTITY_CENTER_BASELINE)
        })
        .map(|eb| eb.arn.clone());
    let manages_identity = lz
        .manifest
        .as_ref()
        .and_then(|m| m.pointer("/accessManagement/enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match (given, identity_center) {
        (None, Some(arn)) if manages_identity => Err(validation(&format!(
            "The landing zone manages IAM Identity Center, so AWSControlTowerBaseline requires parameter {} with value {arn}.",
            catalog::IDENTITY_CENTER_PARAMETER
        ))),
        (Some(v), Some(arn)) if v != arn => Err(validation(&format!(
            "Parameter {} must be the Identity Center enabled baseline {arn}.",
            catalog::IDENTITY_CENTER_PARAMETER
        ))),
        (Some(v), None) => Err(validation(&format!(
            "Parameter {} names {v}, but the landing zone does not manage IAM Identity Center.",
            catalog::IDENTITY_CENTER_PARAMETER
        ))),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------

/// An enabled control as reported: one the caller enabled, or a child a nested
/// OU inherits from the control enabled on an OU above it.
struct ControlView {
    arn: String,
    control_identifier: String,
    target_identifier: String,
    parent_identifier: Option<String>,
    parameters: Vec<Value>,
    target_regions: Vec<String>,
    status: String,
    last_operation_identifier: String,
}

impl ControlView {
    fn summary(&self) -> Value {
        let mut v = json!({
            "arn": self.arn,
            "controlIdentifier": self.control_identifier,
            "targetIdentifier": self.target_identifier,
            "statusSummary": {
                "status": self.status,
                "lastOperationIdentifier": self.last_operation_identifier,
            },
            "driftStatusSummary": {
                "driftStatus": "IN_SYNC",
                "types": {
                    "inheritance": { "status": "IN_SYNC" },
                    "resource": { "status": "IN_SYNC" },
                }
            },
        });
        if let Some(p) = &self.parent_identifier {
            v["parentIdentifier"] = json!(p);
        }
        v
    }

    fn details(&self) -> Value {
        let mut v = self.summary();
        v["parameters"] = json!(self.parameters);
        v["targetRegions"] = json!(self
            .target_regions
            .iter()
            .map(|r| json!({ "name": r }))
            .collect::<Vec<_>>());
        v
    }
}

fn control_views(
    data: &ControlTowerData,
    org: Option<&OrgView>,
    include_children: bool,
) -> Vec<ControlView> {
    let mut out = Vec::new();
    for ec in data.enabled_controls.values() {
        out.push(ControlView {
            arn: ec.arn.clone(),
            control_identifier: ec.control_identifier.clone(),
            target_identifier: ec.target_identifier.clone(),
            parent_identifier: None,
            parameters: ec.parameters.clone(),
            target_regions: ec.target_regions.clone(),
            status: ec.status.clone(),
            last_operation_identifier: ec.last_operation_identifier.clone(),
        });
        if !include_children {
            continue;
        }
        let Some(org) = org else { continue };
        let Some(ou) = org.ou_of_arn(&ec.target_identifier) else {
            continue;
        };
        for (child, child_ou_arn) in org.descendant_ous(&ou) {
            out.push(ControlView {
                arn: child_arn(&ec.arn, &child),
                control_identifier: ec.control_identifier.clone(),
                target_identifier: child_ou_arn,
                parent_identifier: Some(ec.arn.clone()),
                parameters: ec.parameters.clone(),
                target_regions: ec.target_regions.clone(),
                status: ec.status.clone(),
                last_operation_identifier: ec.last_operation_identifier.clone(),
            });
        }
    }
    out
}

impl ControlTowerService {
    fn find_control_view(&self, ctx: &Ctx, arn: &str) -> Option<ControlView> {
        let org = self.org_view(&ctx.account);
        let guard = self.state.read();
        let data = guard.get(&ctx.account)?;
        control_views(data, org.as_ref(), true)
            .into_iter()
            .find(|v| v.arn == arn)
    }

    /// Look up an enabled control the caller may change (not an inherited
    /// child).
    fn owned_enabled_control(
        &self,
        ctx: &Ctx,
        arn: &str,
    ) -> Result<EnabledControl, AwsServiceError> {
        check_arn(arn, "enabledControlIdentifier")?;
        let found = self
            .state
            .read()
            .get(&ctx.account)
            .and_then(|d| d.enabled_controls.get(arn).cloned());
        match found {
            Some(ec) => Ok(ec),
            None if self.find_control_view(ctx, arn).is_some() => Err(validation(&format!(
                "Enabled control {arn} is inherited from its parent and cannot be changed directly."
            ))),
            None => Err(not_found(&format!("Enabled control {arn} was not found."))),
        }
    }

    fn enable_control(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let control = require_str(body, "controlIdentifier")?;
        check_arn(control, "controlIdentifier")?;
        let target = require_str(body, "targetIdentifier")?;
        check_arn(target, "targetIdentifier")?;
        let parameters = parse_parameters(body.get("parameters"))?;
        let tags = parse_tags(body.get("tags"), "tags")?;
        if !is_control_identifier(control) {
            return Err(validation(&format!(
                "Control identifier {control} is not a valid control ARN."
            )));
        }
        let lz = self.require_landing_zone(ctx)?;
        self.check_ou_target(ctx, target)?;
        let target_regions = governed_regions(&lz, &ctx.region);

        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        if data
            .enabled_controls
            .values()
            .any(|ec| ec.control_identifier == control && ec.target_identifier == target)
        {
            return Err(validation(&format!(
                "Control {control} is already enabled on target {target}."
            )));
        }
        let arn = format!(
            "arn:aws:controltower:{}:{}:enabledcontrol/{}",
            ctx.region,
            ctx.account,
            random_id(16)
        );
        let op = operation(
            "ENABLE_CONTROL",
            Some((control.to_string(), target.to_string(), arn.clone())),
        );
        let op_id = op.operation_identifier.clone();
        data.enabled_controls.insert(
            arn.clone(),
            EnabledControl {
                arn: arn.clone(),
                control_identifier: control.to_string(),
                target_identifier: target.to_string(),
                parameters,
                target_regions,
                status: "SUCCEEDED".to_string(),
                last_operation_identifier: op_id.clone(),
            },
        );
        data.control_operations.push(op);
        if !tags.is_empty() {
            data.tags.insert(arn.clone(), tags);
        }
        Ok(ok(json!({ "operationIdentifier": op_id, "arn": arn })))
    }

    fn disable_control(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let enabled = opt_str(body, "enabledControlIdentifier");
        let control = opt_str(body, "controlIdentifier");
        let target = opt_str(body, "targetIdentifier");
        let ec = match (enabled, control, target) {
            (Some(arn), _, _) => self.owned_enabled_control(ctx, arn)?,
            (None, Some(control), Some(target)) => {
                check_arn(control, "controlIdentifier")?;
                check_arn(target, "targetIdentifier")?;
                self.state
                    .read()
                    .get(&ctx.account)
                    .and_then(|d| {
                        d.enabled_controls
                            .values()
                            .find(|ec| {
                                ec.control_identifier == control && ec.target_identifier == target
                            })
                            .cloned()
                    })
                    .ok_or_else(|| {
                        not_found(&format!(
                            "Control {control} is not enabled on target {target}."
                        ))
                    })?
            }
            _ => return Err(validation(
                "Specify enabledControlIdentifier, or both controlIdentifier and targetIdentifier.",
            )),
        };
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        data.enabled_controls.remove(&ec.arn);
        data.tags.remove(&ec.arn);
        let op = operation(
            "DISABLE_CONTROL",
            Some((ec.control_identifier, ec.target_identifier, ec.arn)),
        );
        let op_id = op.operation_identifier.clone();
        data.control_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn update_enabled_control(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        if body.get("parameters").is_none_or(Value::is_null) {
            return Err(validation("parameters is required."));
        }
        let parameters = parse_parameters(body.get("parameters"))?;
        let arn = require_str(body, "enabledControlIdentifier")?;
        let ec = self.owned_enabled_control(ctx, arn)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let op = operation(
            "UPDATE_ENABLED_CONTROL",
            Some((ec.control_identifier, ec.target_identifier, ec.arn)),
        );
        let op_id = op.operation_identifier.clone();
        if let Some(stored) = data.enabled_controls.get_mut(arn) {
            stored.parameters = parameters;
            stored.status = "SUCCEEDED".to_string();
            stored.last_operation_identifier = op_id.clone();
        }
        data.control_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn reset_enabled_control(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let arn = require_str(body, "enabledControlIdentifier")?;
        let ec = self.owned_enabled_control(ctx, arn)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let op = operation(
            "RESET_ENABLED_CONTROL",
            Some((ec.control_identifier, ec.target_identifier, ec.arn)),
        );
        let op_id = op.operation_identifier.clone();
        if let Some(stored) = data.enabled_controls.get_mut(arn) {
            stored.status = "SUCCEEDED".to_string();
            stored.last_operation_identifier = op_id.clone();
        }
        data.control_operations.push(op);
        Ok(ok(json!({ "operationIdentifier": op_id })))
    }

    fn get_enabled_control(&self, ctx: &Ctx, body: &Value) -> Result<AwsResponse, AwsServiceError> {
        let arn = require_str(body, "enabledControlIdentifier")?;
        check_arn(arn, "enabledControlIdentifier")?;
        let view = self
            .find_control_view(ctx, arn)
            .ok_or_else(|| not_found(&format!("Enabled control {arn} was not found.")))?;
        Ok(ok(json!({ "enabledControlDetails": view.details() })))
    }

    fn list_enabled_controls(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let max = max_results(body, 1, 200)?;
        let include_children = body
            .get("includeChildren")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let target = opt_str(body, "targetIdentifier");
        if let Some(t) = target {
            check_arn(t, "targetIdentifier")?;
            if let OrgLookup::Org(org) = self.org_lookup(&ctx.account) {
                if org.ou_of_arn(t).is_none() {
                    return Err(not_found(&format!(
                        "Target {t} was not found in the organization."
                    )));
                }
            }
        }
        let filter = body.get("filter").filter(|f| !f.is_null());
        let controls = filter_list(filter, "controlIdentifiers", 1, None)?;
        let statuses = filter_list(
            filter,
            "statuses",
            1,
            Some(&["SUCCEEDED", "FAILED", "UNDER_CHANGE"]),
        )?;
        let drift = filter_list(
            filter,
            "driftStatuses",
            1,
            Some(&["DRIFTED", "IN_SYNC", "NOT_CHECKING", "UNKNOWN"]),
        )?;
        let parents = filter_list(filter, "parentIdentifiers", 1, None)?;
        let inheritance = filter_list(
            filter,
            "inheritanceDriftStatuses",
            1,
            Some(&["IN_SYNC", "DRIFTED"]),
        )?;
        let resource = filter_list(
            filter,
            "resourceDriftStatuses",
            1,
            Some(&["IN_SYNC", "DRIFTED"]),
        )?;
        let org = self.org_view(&ctx.account);
        let guard = self.state.read();
        let items: Vec<Value> = guard
            .get(&ctx.account)
            .map(|d| control_views(d, org.as_ref(), include_children))
            .unwrap_or_default()
            .into_iter()
            .filter(|v| target.is_none_or(|t| v.target_identifier == t))
            .filter(|v| matches_any(&controls, &v.control_identifier))
            .filter(|v| matches_any(&statuses, &v.status))
            .filter(|v| match &parents {
                None => true,
                Some(p) => v.parent_identifier.as_ref().is_some_and(|x| p.contains(x)),
            })
            .filter(|_| {
                matches_any(&drift, "IN_SYNC")
                    && matches_any(&inheritance, "IN_SYNC")
                    && matches_any(&resource, "IN_SYNC")
            })
            .map(|v| v.summary())
            .collect();
        let (page, next) = paginate(items, body, max)?;
        Ok(ok(with_token(json!({ "enabledControls": page }), next)))
    }

    fn get_control_operation(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let id = require_str(body, "operationIdentifier")?;
        check_operation_identifier(id)?;
        let guard = self.state.read();
        let op = guard
            .get(&ctx.account)
            .and_then(|d| {
                d.control_operations
                    .iter()
                    .find(|o| o.operation_identifier == id)
            })
            .ok_or_else(|| not_found(&format!("Control operation {id} was not found.")))?;
        Ok(ok(json!({ "controlOperation": operation_details(op) })))
    }

    fn list_control_operations(
        &self,
        ctx: &Ctx,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        let max = max_results(body, 1, 100)?;
        let filter = body.get("filter").filter(|f| !f.is_null());
        let controls = filter_list(filter, "controlIdentifiers", 1, None)?;
        let targets = filter_list(filter, "targetIdentifiers", 1, None)?;
        let enabled = filter_list(filter, "enabledControlIdentifiers", 1, None)?;
        let statuses = filter_list(
            filter,
            "statuses",
            1,
            Some(&["SUCCEEDED", "FAILED", "IN_PROGRESS"]),
        )?;
        let types = filter_list(
            filter,
            "controlOperationTypes",
            1,
            Some(&[
                "ENABLE_CONTROL",
                "DISABLE_CONTROL",
                "UPDATE_ENABLED_CONTROL",
                "RESET_ENABLED_CONTROL",
            ]),
        )?;
        let field =
            |o: &Operation, f: fn(&Operation) -> &Option<String>| f(o).clone().unwrap_or_default();
        let ops: Vec<Value> = self
            .state
            .read()
            .get(&ctx.account)
            .map(|d| {
                d.control_operations
                    .iter()
                    .rev()
                    .filter(|o| matches_any(&controls, &field(o, |o| &o.control_identifier)))
                    .filter(|o| matches_any(&targets, &field(o, |o| &o.target_identifier)))
                    .filter(|o| matches_any(&enabled, &field(o, |o| &o.enabled_control_identifier)))
                    .filter(|o| matches_any(&statuses, &o.status))
                    .filter(|o| matches_any(&types, &o.operation_type))
                    .map(operation_details)
                    .collect()
            })
            .unwrap_or_default();
        let (page, next) = paginate(ops, body, max)?;
        Ok(ok(with_token(json!({ "controlOperations": page }), next)))
    }
}

/// The Regions a newly enabled control applies in: the landing zone's governed
/// Regions, or the caller's Region when the manifest names none.
fn governed_regions(lz: &LandingZone, region: &str) -> Vec<String> {
    let regions: Vec<String> = lz
        .manifest
        .as_ref()
        .and_then(|m| m.get("governedRegions"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if regions.is_empty() {
        vec![region.to_string()]
    } else {
        regions
    }
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

impl ControlTowerService {
    /// The tagged resource must be the caller's landing zone, enabled baseline
    /// or enabled control.
    fn check_taggable(&self, ctx: &Ctx, arn: &str) -> Result<(), AwsServiceError> {
        check_arn(arn, "resourceArn")?;
        let guard = self.state.read();
        let exists = guard.get(&ctx.account).is_some_and(|d| {
            d.landing_zones.contains_key(arn)
                || d.enabled_baselines.contains_key(arn)
                || d.enabled_controls.contains_key(arn)
        });
        if exists {
            Ok(())
        } else {
            Err(not_found(&format!("Resource {arn} was not found.")))
        }
    }

    fn list_tags_for_resource(&self, ctx: &Ctx, arn: &str) -> Result<AwsResponse, AwsServiceError> {
        self.check_taggable(ctx, arn)?;
        let tags = self
            .state
            .read()
            .get(&ctx.account)
            .and_then(|d| d.tags.get(arn).cloned())
            .unwrap_or_default();
        Ok(ok(json!({ "tags": tags })))
    }

    fn tag_resource(
        &self,
        ctx: &Ctx,
        arn: &str,
        body: &Value,
    ) -> Result<AwsResponse, AwsServiceError> {
        if body.get("tags").is_none_or(Value::is_null) {
            return Err(validation("tags is required."));
        }
        let tags = parse_tags(body.get("tags"), "tags")?;
        self.check_taggable(ctx, arn)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        let entry = data.tags.entry(arn.to_string()).or_default();
        let mut merged = entry.clone();
        merged.extend(tags);
        if merged.len() > 200 {
            return Err(validation("A resource can have at most 200 tags."));
        }
        *entry = merged;
        Ok(ok(json!({})))
    }

    fn untag_resource(
        &self,
        ctx: &Ctx,
        arn: &str,
        raw_query: &str,
    ) -> Result<AwsResponse, AwsServiceError> {
        let keys: Vec<String> = raw_query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .filter(|(k, _)| *k == "tagKeys")
            .map(|(_, v)| {
                percent_decode_str(&v.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned()
            })
            .collect();
        if keys.is_empty() {
            return Err(validation("tagKeys is required."));
        }
        if keys.len() > 200 {
            return Err(validation(
                "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: Member must have length less than or equal to 200",
            ));
        }
        for k in &keys {
            check_tag_key(k, "tagKeys")?;
        }
        self.check_taggable(ctx, arn)?;
        let mut guard = self.state.write();
        let data = guard.get_or_create(&ctx.account);
        if let Some(tags) = data.tags.get_mut(arn) {
            for k in &keys {
                tags.remove(k);
            }
            if tags.is_empty() {
                data.tags.remove(arn);
            }
        }
        Ok(ok(json!({})))
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn ok(v: Value) -> AwsResponse {
    AwsResponse::json_value(StatusCode::OK, v)
}

fn with_token(mut v: Value, next: Option<String>) -> Value {
    if let Some(t) = next {
        v["nextToken"] = json!(t);
    }
    v
}

fn parse_json(body: &[u8]) -> Result<Value, AwsServiceError> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| validation(&format!("Invalid request body: {e}")))?;
    if v.is_object() {
        Ok(v)
    } else {
        Err(validation("The request body must be a JSON object."))
    }
}

fn opt_str<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(Value::as_str)
}

fn require_str<'a>(body: &'a Value, key: &str) -> Result<&'a str, AwsServiceError> {
    match body.get(key) {
        None | Some(Value::Null) => Err(validation(&format!(
            "1 validation error detected: Value null at '{key}' failed to satisfy constraint: Member must not be null"
        ))),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(validation(&format!("{key} must be a string."))),
    }
}

fn matches_any(filter: &Option<Vec<String>>, value: &str) -> bool {
    filter.as_ref().is_none_or(|f| f.iter().any(|x| x == value))
}

fn ts(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A completed operation. Control operations carry the control, target and
/// enabled control they acted on.
fn operation(kind: &str, control: Option<(String, String, String)>) -> Operation {
    let now = Utc::now();
    let is_control = control.is_some();
    let (control_identifier, target_identifier, enabled_control_identifier) = match control {
        Some((c, t, e)) => (Some(c), Some(t), Some(e)),
        None => (None, None, None),
    };
    Operation {
        operation_identifier: uuid::Uuid::new_v4().to_string(),
        operation_type: kind.to_string(),
        status: "SUCCEEDED".to_string(),
        start_time: now,
        end_time: Some(now),
        status_message: is_control.then(|| CONTROL_OPERATION_SUCCEEDED.to_string()),
        control_identifier,
        target_identifier,
        enabled_control_identifier,
    }
}

fn operation_details(op: &Operation) -> Value {
    let mut v = json!({
        "operationIdentifier": op.operation_identifier,
        "operationType": op.operation_type,
        "status": op.status,
        "startTime": ts(&op.start_time),
    });
    if let Some(end) = &op.end_time {
        v["endTime"] = json!(ts(end));
    }
    if let Some(m) = &op.status_message {
        v["statusMessage"] = json!(m);
    }
    for (key, val) in [
        ("controlIdentifier", &op.control_identifier),
        ("targetIdentifier", &op.target_identifier),
        ("enabledControlIdentifier", &op.enabled_control_identifier),
    ] {
        if let Some(x) = val {
            v[key] = json!(x);
        }
    }
    v
}

/// `n` random uppercase alphanumeric characters, the id shape Control Tower
/// uses for landing zones, enabled baselines and enabled controls.
fn random_id(n: usize) -> String {
    let mut out = String::new();
    while out.len() < n {
        out.push_str(&uuid::Uuid::new_v4().simple().to_string().to_uppercase());
    }
    out.truncate(n);
    out
}

/// The stable ARN of the child an account or nested OU inherits from
/// `parent_arn`: same prefix, an id derived from the parent and the member.
fn child_arn(parent_arn: &str, member: &str) -> String {
    let (prefix, parent_id) = parent_arn.rsplit_once('/').unwrap_or((parent_arn, ""));
    let digest = uuid::Uuid::new_v3(
        &uuid::Uuid::NAMESPACE_URL,
        format!("{parent_arn}#{member}").as_bytes(),
    )
    .simple()
    .to_string()
    .to_uppercase();
    let lead = if parent_id.starts_with('X') { "X" } else { "" };
    format!("{prefix}/{lead}{}", &digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use fakecloud_core::multi_account::MultiAccountState;
    use fakecloud_organizations::{OrganizationState, OrganizationsRegistry};
    use parking_lot::RwLock;

    const MGMT: &str = "111122223333";
    const LOG: &str = "222233334444";
    const AUDIT: &str = "333344445555";
    const MEMBER: &str = "444455556666";

    fn state() -> SharedControlTowerState {
        Arc::new(RwLock::new(MultiAccountState::new(MGMT, "us-east-1", "")))
    }

    fn svc() -> ControlTowerService {
        ControlTowerService::new(state())
    }

    /// A service wired to an organization holding the log archive, audit and
    /// one workload account.
    fn org_svc() -> (ControlTowerService, SharedOrganizationsState) {
        let mut org = OrganizationState::bootstrap_in("us-east-1", MGMT);
        for a in [LOG, AUDIT, MEMBER] {
            org.enroll_account_if_missing(a);
        }
        let mut reg = OrganizationsRegistry::default();
        reg.insert(org);
        let orgs: SharedOrganizationsState = Arc::new(RwLock::new(reg));
        (
            ControlTowerService::new(state()).with_organizations(orgs.clone(), None),
            orgs,
        )
    }

    fn req_as(account: &str, method: Method, path: &str, body: Value) -> AwsRequest {
        let (raw_path, raw_query) = path.split_once('?').unwrap_or((path, ""));
        AwsRequest {
            service: "controltower".to_string(),
            action: String::new(),
            region: "us-east-1".to_string(),
            account_id: account.to_string(),
            request_id: "rid".to_string(),
            headers: http::HeaderMap::new(),
            query_params: std::collections::HashMap::new(),
            body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
            body_stream: parking_lot::Mutex::new(None),
            path_segments: vec![],
            raw_path: raw_path.to_string(),
            raw_query: raw_query.to_string(),
            method,
            is_query_protocol: false,
            access_key_id: None,
            principal: None,
        }
    }

    async fn call(s: &ControlTowerService, path: &str, body: Value) -> Value {
        call_as(s, MGMT, Method::POST, path, body).await
    }

    async fn call_as(
        s: &ControlTowerService,
        account: &str,
        method: Method,
        path: &str,
        body: Value,
    ) -> Value {
        let resp = s
            .handle(req_as(account, method, path, body))
            .await
            .unwrap_or_else(|e| panic!("{path} failed: {e:?}"));
        serde_json::from_slice(resp.body.expect_bytes()).unwrap()
    }

    async fn err(s: &ControlTowerService, path: &str, body: Value) -> String {
        err_as(s, MGMT, Method::POST, path, body).await
    }

    async fn err_as(
        s: &ControlTowerService,
        account: &str,
        method: Method,
        path: &str,
        body: Value,
    ) -> String {
        let e = s
            .handle(req_as(account, method, path, body))
            .await
            .err()
            .unwrap_or_else(|| panic!("{path} unexpectedly succeeded"));
        format!("{e:?}")
    }

    fn v3_manifest(access: bool) -> Value {
        json!({
            "governedRegions": ["us-east-1", "us-west-2"],
            "organizationStructure": {
                "security": {"name": "Security"},
                "sandbox": {"name": "Sandbox"}
            },
            "centralizedLogging": {
                "accountId": LOG,
                "configurations": {"loggingBucket": {"retentionDays": 60}}
            },
            "securityRoles": {"accountId": AUDIT},
            "accessManagement": {"enabled": access}
        })
    }

    fn ou_arn(orgs: &SharedOrganizationsState, name: &str) -> (String, String) {
        let g = orgs.read();
        let org = g.org_of_account(MGMT).unwrap();
        let ou = org.ous.values().find(|o| o.name == name).unwrap();
        (ou.id.clone(), ou.arn.clone())
    }

    fn ct_baseline() -> String {
        catalog::baseline_arn("us-east-1", "17BSJV3IGJ2QSGA2")
    }

    #[tokio::test]
    async fn landing_zone_lifecycle_without_organizations() {
        let s = svc();
        let created = call(
            &s,
            "/create-landingzone",
            json!({"version": "3.3", "manifest": v3_manifest(false), "tags": {"env": "dev"}}),
        )
        .await;
        let arn = created["arn"].as_str().unwrap().to_string();
        assert!(arn.starts_with(&format!(
            "arn:aws:controltower:us-east-1:{MGMT}:landingzone/"
        )));
        let op = created["operationIdentifier"].as_str().unwrap();
        let details = call(
            &s,
            "/get-landingzone-operation",
            json!({"operationIdentifier": op}),
        )
        .await;
        assert_eq!(details["operationDetails"]["operationType"], "CREATE");
        assert_eq!(details["operationDetails"]["status"], "SUCCEEDED");

        let lz = call(
            &s,
            "/get-landingzone",
            json!({"landingZoneIdentifier": arn}),
        )
        .await;
        assert_eq!(lz["landingZone"]["version"], "3.3");
        assert_eq!(lz["landingZone"]["status"], "ACTIVE");
        assert_eq!(lz["landingZone"]["latestAvailableVersion"], "4.0");
        assert_eq!(lz["landingZone"]["driftStatus"]["status"], "IN_SYNC");
        assert_eq!(
            lz["landingZone"]["manifest"]["securityRoles"]["accountId"],
            AUDIT
        );

        // One landing zone per account.
        let e = err(&s, "/create-landingzone", json!({"version": "4.0"})).await;
        assert!(e.contains("ConflictException"), "{e}");

        let listed = call(&s, "/list-landingzones", json!({})).await;
        assert_eq!(listed["landingZones"][0]["arn"], arn.as_str());

        // Upgrade to 4.0 (organizationStructure no longer allowed), no downgrade.
        call(
            &s,
            "/update-landingzone",
            json!({"landingZoneIdentifier": arn, "version": "4.0", "manifest": {
                "centralizedLogging": {"enabled": true, "accountId": LOG},
                "securityRoles": {"enabled": true, "accountId": AUDIT}
            }}),
        )
        .await;
        let e = err(
            &s,
            "/update-landingzone",
            json!({"landingZoneIdentifier": arn, "version": "3.3", "manifest": v3_manifest(false)}),
        )
        .await;
        assert!(e.contains("downgraded"), "{e}");
        call(
            &s,
            "/reset-landingzone",
            json!({"landingZoneIdentifier": arn}),
        )
        .await;

        let ops = call(&s, "/list-landingzone-operations", json!({})).await;
        let kinds: Vec<&str> = ops["landingZoneOperations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["operationType"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["RESET", "UPDATE", "CREATE"]);
        let only_create = call(
            &s,
            "/list-landingzone-operations",
            json!({"filter": {"types": ["CREATE"]}}),
        )
        .await;
        assert_eq!(
            only_create["landingZoneOperations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let tags = call_as(
            &s,
            MGMT,
            Method::GET,
            &format!("/tags/{}", arn.replace('/', "%2F")),
            json!({}),
        )
        .await;
        assert_eq!(tags["tags"]["env"], "dev");

        call(
            &s,
            "/delete-landingzone",
            json!({"landingZoneIdentifier": arn}),
        )
        .await;
        let e = err(
            &s,
            "/get-landingzone",
            json!({"landingZoneIdentifier": arn}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");
        assert_eq!(
            call(&s, "/list-landingzones", json!({})).await["landingZones"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn landing_zone_input_validation() {
        let s = svc();
        for body in [
            json!({}),
            json!({"version": "2.9"}),
            json!({"version": "3.3"}),
            json!({"version": "4.0", "remediationTypes": ["NOPE"]}),
            json!({"version": "4.0", "manifest": {"unknown": true}}),
        ] {
            let e = err(&s, "/create-landingzone", body.clone()).await;
            assert!(e.contains("ValidationException"), "{body}: {e}");
        }
        let e = err(
            &s,
            "/get-landingzone",
            json!({"landingZoneIdentifier": "ABCDEFGHIJKLMNOP"}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");
        let e = err(
            &s,
            "/get-landingzone-operation",
            json!({"operationIdentifier": "nope"}),
        )
        .await;
        assert!(e.contains("ValidationException"), "{e}");
        let e = err(
            &s,
            "/get-landingzone-operation",
            json!({"operationIdentifier": "0123abcd-0123-4abc-8def-0123456789ab"}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");
        let e = err(&s, "/list-landingzones", json!({"maxResults": 2})).await;
        assert!(e.contains("ValidationException"), "{e}");
    }

    #[tokio::test]
    async fn landing_zone_sets_up_the_organization() {
        let (s, orgs) = org_svc();
        // Member accounts cannot set up a landing zone.
        let e = err_as(
            &s,
            MEMBER,
            Method::POST,
            "/create-landingzone",
            json!({"version": "3.3", "manifest": v3_manifest(true)}),
        )
        .await;
        assert!(e.contains("AccessDeniedException"), "{e}");
        // Shared accounts must be members.
        let mut outsider = v3_manifest(true);
        outsider["securityRoles"]["accountId"] = json!("999999999999");
        let e = err(
            &s,
            "/create-landingzone",
            json!({"version": "3.3", "manifest": outsider}),
        )
        .await;
        assert!(e.contains("not an active member"), "{e}");

        let created = call(
            &s,
            "/create-landingzone",
            json!({"version": "3.3", "manifest": v3_manifest(true)}),
        )
        .await;
        assert!(created["arn"].is_string());
        let (security_id, _) = ou_arn(&orgs, "Security");
        ou_arn(&orgs, "Sandbox");
        {
            let g = orgs.read();
            let org = g.org_of_account(MGMT).unwrap();
            assert_eq!(org.accounts[LOG].parent_id, security_id);
            assert_eq!(org.accounts[AUDIT].parent_id, security_id);
            assert_eq!(org.accounts[MEMBER].parent_id, org.root_id);
            assert!(org
                .list_trusted_services()
                .iter()
                .any(|(p, _)| p == CONTROLTOWER_PRINCIPAL));
        }

        // The landing zone enabled its own baselines on the shared accounts.
        let listed = call(&s, "/list-enabled-baselines", json!({})).await;
        let names: Vec<String> = listed["enabledBaselines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|eb| {
                catalog::by_arn(eb["baselineIdentifier"].as_str().unwrap())
                    .unwrap()
                    .name
                    .to_string()
            })
            .collect();
        for want in [
            "LogArchiveBaseline",
            "AuditBaseline",
            "IdentityCenterBaseline",
        ] {
            assert!(names.iter().any(|n| n == want), "{names:?}");
        }
        let managed = listed["enabledBaselines"][0]["arn"]
            .as_str()
            .unwrap()
            .to_string();
        let e = err(
            &s,
            "/disable-baseline",
            json!({"enabledBaselineIdentifier": managed}),
        )
        .await;
        assert!(e.contains("managed by the landing zone"), "{e}");
    }

    #[tokio::test]
    async fn baselines_and_children() {
        let (s, orgs) = org_svc();
        // No landing zone yet.
        let (workloads_id, workloads) = {
            let mut g = orgs.write();
            let org = g.org_of_account_mut(MGMT).unwrap();
            let root = org.root_id.clone();
            let ou = org.create_ou(&root, "Workloads").unwrap();
            org.move_account(MEMBER, &root, &ou.id).unwrap();
            (ou.id, ou.arn)
        };
        let e = err(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": ct_baseline(), "baselineVersion": "4.0", "targetIdentifier": workloads}),
        )
        .await;
        assert!(e.contains("Create a landing zone first"), "{e}");
        call(
            &s,
            "/create-landingzone",
            json!({"version": "3.3", "manifest": v3_manifest(true)}),
        )
        .await;

        let catalog = call(&s, "/list-baselines", json!({})).await;
        assert_eq!(
            catalog["baselines"].as_array().unwrap().len(),
            BASELINES.len()
        );
        let got = call(
            &s,
            "/get-baseline",
            json!({"baselineIdentifier": ct_baseline()}),
        )
        .await;
        assert_eq!(got["name"], "AWSControlTowerBaseline");
        let e = err(
            &s,
            "/get-baseline",
            json!({"baselineIdentifier": "arn:aws:controltower:us-east-1::baseline/AAAAAAAAAAAAAAAA"}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");

        // Identity Center is managed, so the parameter is required.
        let e = err(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": ct_baseline(), "baselineVersion": "4.0", "targetIdentifier": workloads}),
        )
        .await;
        assert!(e.contains("IdentityCenterEnabledBaselineArn"), "{e}");
        let idc = call(&s, "/list-enabled-baselines", json!({})).await["enabledBaselines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|eb| {
                catalog::by_arn(eb["baselineIdentifier"].as_str().unwrap())
                    .unwrap()
                    .name
                    == "IdentityCenterBaseline"
            })
            .unwrap()["arn"]
            .as_str()
            .unwrap()
            .to_string();

        // BackupBaseline needs AWSControlTowerBaseline on the OU first.
        let backup = catalog::baseline_arn("us-east-1", "APO9ATVPBKFRRGLK");
        let e = err(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": backup, "baselineVersion": "1.0", "targetIdentifier": workloads}),
        )
        .await;
        assert!(e.contains("requires AWSControlTowerBaseline"), "{e}");
        // Account-only baselines cannot target OUs; unknown OUs are not found.
        let audit = catalog::baseline_arn("us-east-1", "4T4HA1KMO10S6311");
        let e = err(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": audit, "baselineVersion": "4.0", "targetIdentifier": workloads}),
        )
        .await;
        assert!(
            e.contains("cannot be enabled on an organizational unit"),
            "{e}"
        );
        let bogus_ou = workloads.replace(&workloads_id, "ou-abcd-zzzzzzzz");
        let e = err(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": ct_baseline(), "baselineVersion": "4.0", "targetIdentifier": bogus_ou}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");

        let params = json!([{"key": "IdentityCenterEnabledBaselineArn", "value": idc}]);
        let enabled = call(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": ct_baseline(), "baselineVersion": "4.0",
                   "targetIdentifier": workloads, "parameters": params, "tags": {"team": "a"}}),
        )
        .await;
        let eb_arn = enabled["arn"].as_str().unwrap().to_string();
        let tail = eb_arn.rsplit('/').next().unwrap();
        assert!(tail.starts_with('X') && tail.len() == 17, "{eb_arn}");
        let op = call(
            &s,
            "/get-baseline-operation",
            json!({"operationIdentifier": enabled["operationIdentifier"]}),
        )
        .await;
        assert_eq!(op["baselineOperation"]["operationType"], "ENABLE_BASELINE");
        assert_eq!(op["baselineOperation"]["status"], "SUCCEEDED");

        let e = err(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": ct_baseline(), "baselineVersion": "4.0",
                   "targetIdentifier": workloads, "parameters": params}),
        )
        .await;
        assert!(e.contains("already enabled"), "{e}");

        // The member account in the OU inherits it.
        let with_children = call(
            &s,
            "/list-enabled-baselines",
            json!({"includeChildren": true, "filter": {"parentIdentifiers": [eb_arn]}}),
        )
        .await;
        let children = with_children["enabledBaselines"].as_array().unwrap();
        assert_eq!(children.len(), 1);
        assert!(children[0]["targetIdentifier"]
            .as_str()
            .unwrap()
            .ends_with(MEMBER));
        let child_arn = children[0]["arn"].as_str().unwrap().to_string();
        let child = call(
            &s,
            "/get-enabled-baseline",
            json!({"enabledBaselineIdentifier": child_arn}),
        )
        .await;
        assert_eq!(
            child["enabledBaselineDetails"]["parentIdentifier"],
            eb_arn.as_str()
        );
        let e = err(
            &s,
            "/disable-baseline",
            json!({"enabledBaselineIdentifier": child_arn}),
        )
        .await;
        assert!(e.contains("inherited"), "{e}");
        let without = call(
            &s,
            "/list-enabled-baselines",
            json!({"filter": {"targetIdentifiers": [workloads]}}),
        )
        .await;
        assert_eq!(without["enabledBaselines"].as_array().unwrap().len(), 1);

        // Backup now works; the core baseline cannot be disabled under it.
        let backup_eb = call(
            &s,
            "/enable-baseline",
            json!({"baselineIdentifier": backup, "baselineVersion": "1.0", "targetIdentifier": workloads}),
        )
        .await["arn"]
            .as_str()
            .unwrap()
            .to_string();
        let e = err(
            &s,
            "/disable-baseline",
            json!({"enabledBaselineIdentifier": eb_arn}),
        )
        .await;
        assert!(e.contains("Disable BackupBaseline"), "{e}");

        let updated = call(
            &s,
            "/update-enabled-baseline",
            json!({"enabledBaselineIdentifier": eb_arn, "baselineVersion": "4.1", "parameters": params}),
        )
        .await;
        call(
            &s,
            "/reset-enabled-baseline",
            json!({"enabledBaselineIdentifier": eb_arn}),
        )
        .await;
        let details = call(
            &s,
            "/get-enabled-baseline",
            json!({"enabledBaselineIdentifier": eb_arn}),
        )
        .await;
        assert_eq!(details["enabledBaselineDetails"]["baselineVersion"], "4.1");
        assert_eq!(
            details["enabledBaselineDetails"]["statusSummary"]["status"],
            "SUCCEEDED"
        );
        assert_eq!(
            details["enabledBaselineDetails"]["parameters"][0]["value"],
            idc.as_str()
        );
        assert!(updated["operationIdentifier"].is_string());

        call(
            &s,
            "/disable-baseline",
            json!({"enabledBaselineIdentifier": backup_eb}),
        )
        .await;
        call(
            &s,
            "/disable-baseline",
            json!({"enabledBaselineIdentifier": eb_arn}),
        )
        .await;
        let e = err(
            &s,
            "/get-enabled-baseline",
            json!({"enabledBaselineIdentifier": eb_arn}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");
    }

    #[tokio::test]
    async fn controls_lifecycle() {
        let (s, orgs) = org_svc();
        call(
            &s,
            "/create-landingzone",
            json!({"version": "3.3", "manifest": v3_manifest(false)}),
        )
        .await;
        let (security_id, security) = ou_arn(&orgs, "Security");
        let nested = {
            let mut g = orgs.write();
            let org = g.org_of_account_mut(MGMT).unwrap();
            org.create_ou(&security_id, "Nested").unwrap().arn
        };
        let control = "arn:aws:controlcatalog:::control/m7a5gbdf08wg2o0en010mkng";

        let e = err(
            &s,
            "/enable-control",
            json!({"controlIdentifier": "arn:aws:s3:::not-a-control", "targetIdentifier": security}),
        )
        .await;
        assert!(e.contains("not a valid control"), "{e}");
        let e = err(
            &s,
            "/enable-control",
            json!({"controlIdentifier": control, "targetIdentifier": format!("arn:aws:organizations::{MGMT}:account/o-x/{MEMBER}")}),
        )
        .await;
        assert!(e.contains("not an organizational unit"), "{e}");

        let enabled = call(
            &s,
            "/enable-control",
            json!({"controlIdentifier": control, "targetIdentifier": security,
                   "parameters": [{"key": "AllowedRegions", "value": ["us-east-1"]}]}),
        )
        .await;
        let ec_arn = enabled["arn"].as_str().unwrap().to_string();
        assert!(ec_arn.contains(":enabledcontrol/"));
        let op = call(
            &s,
            "/get-control-operation",
            json!({"operationIdentifier": enabled["operationIdentifier"]}),
        )
        .await;
        assert_eq!(op["controlOperation"]["operationType"], "ENABLE_CONTROL");
        assert_eq!(
            op["controlOperation"]["enabledControlIdentifier"],
            ec_arn.as_str()
        );
        assert_eq!(
            op["controlOperation"]["statusMessage"],
            "Operation was successful."
        );

        let details = call(
            &s,
            "/get-enabled-control",
            json!({"enabledControlIdentifier": ec_arn}),
        )
        .await;
        let d = &details["enabledControlDetails"];
        assert_eq!(d["controlIdentifier"], control);
        assert_eq!(
            d["targetRegions"],
            json!([{"name": "us-east-1"}, {"name": "us-west-2"}])
        );
        assert_eq!(d["parameters"][0]["key"], "AllowedRegions");

        let e = err(
            &s,
            "/enable-control",
            json!({"controlIdentifier": control, "targetIdentifier": security}),
        )
        .await;
        assert!(e.contains("already enabled"), "{e}");

        // The nested OU inherits the control.
        let listed = call(
            &s,
            "/list-enabled-controls",
            json!({"includeChildren": true, "targetIdentifier": nested}),
        )
        .await;
        let child = &listed["enabledControls"][0];
        assert_eq!(child["parentIdentifier"], ec_arn.as_str());
        let e = err(
            &s,
            "/reset-enabled-control",
            json!({"enabledControlIdentifier": child["arn"]}),
        )
        .await;
        assert!(e.contains("inherited"), "{e}");
        let direct = call(
            &s,
            "/list-enabled-controls",
            json!({"targetIdentifier": security}),
        )
        .await;
        assert_eq!(direct["enabledControls"].as_array().unwrap().len(), 1);

        call(
            &s,
            "/update-enabled-control",
            json!({"enabledControlIdentifier": ec_arn, "parameters": []}),
        )
        .await;
        call(
            &s,
            "/reset-enabled-control",
            json!({"enabledControlIdentifier": ec_arn}),
        )
        .await;
        let e = err(
            &s,
            "/update-enabled-control",
            json!({"enabledControlIdentifier": ec_arn}),
        )
        .await;
        assert!(e.contains("ValidationException"), "{e}");

        let e = err(&s, "/disable-control", json!({})).await;
        assert!(e.contains("ValidationException"), "{e}");
        call(
            &s,
            "/disable-control",
            json!({"controlIdentifier": control, "targetIdentifier": security}),
        )
        .await;
        let e = err(
            &s,
            "/get-enabled-control",
            json!({"enabledControlIdentifier": ec_arn}),
        )
        .await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");

        let ops = call(&s, "/list-control-operations", json!({})).await;
        let kinds: Vec<&str> = ops["controlOperations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["operationType"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            vec![
                "DISABLE_CONTROL",
                "RESET_ENABLED_CONTROL",
                "UPDATE_ENABLED_CONTROL",
                "ENABLE_CONTROL"
            ]
        );
        let filtered = call(
            &s,
            "/list-control-operations",
            json!({"filter": {"controlOperationTypes": ["ENABLE_CONTROL"]}, "maxResults": 1}),
        )
        .await;
        assert_eq!(filtered["controlOperations"].as_array().unwrap().len(), 1);
        assert!(filtered.get("nextToken").is_none());
    }

    #[tokio::test]
    async fn tags_and_pagination() {
        let s = svc();
        let lz = call(&s, "/create-landingzone", json!({"version": "4.0"})).await["arn"]
            .as_str()
            .unwrap()
            .to_string();
        let path = format!("/tags/{}", lz.replace('/', "%2F"));
        call_as(
            &s,
            MGMT,
            Method::POST,
            &path,
            json!({"tags": {"a": "1", "b": "2"}}),
        )
        .await;
        call_as(
            &s,
            MGMT,
            Method::DELETE,
            &format!("{path}?tagKeys=a"),
            json!({}),
        )
        .await;
        let tags = call_as(&s, MGMT, Method::GET, &path, json!({})).await;
        assert_eq!(tags["tags"], json!({"b": "2"}));
        let e = err_as(&s, MGMT, Method::DELETE, &path, json!({})).await;
        assert!(e.contains("ValidationException"), "{e}");
        let missing = format!(
            "/tags/{}",
            format!("arn:aws:controltower:us-east-1:{MGMT}:enabledcontrol/AAAAAAAAAAAAAAAA")
                .replace('/', "%2F")
        );
        let e = err_as(&s, MGMT, Method::GET, &missing, json!({})).await;
        assert!(e.contains("ResourceNotFoundException"), "{e}");

        let first = call(&s, "/list-baselines", json!({"maxResults": 4})).await;
        assert_eq!(first["baselines"].as_array().unwrap().len(), 4);
        let token = first["nextToken"].as_str().unwrap();
        let rest = call(
            &s,
            "/list-baselines",
            json!({"maxResults": 4, "nextToken": token}),
        )
        .await;
        assert_eq!(
            rest["baselines"].as_array().unwrap().len(),
            BASELINES.len() - 4
        );
        assert!(rest.get("nextToken").is_none());
        let e = err(&s, "/list-baselines", json!({"maxResults": 3})).await;
        assert!(e.contains("ValidationException"), "{e}");
        let e = err(&s, "/list-baselines", json!({"nextToken": "garbage"})).await;
        assert!(e.contains("ValidationException"), "{e}");

        let e = err(&s, "/no-such-op", json!({})).await;
        assert!(e.contains("UnknownOperationException"), "{e}");
    }

    #[test]
    fn identifiers() {
        assert!(is_control_identifier(
            "arn:aws:controlcatalog:::control/abc"
        ));
        assert!(is_control_identifier(
            "arn:aws:controltower:us-east-1::control/AWS-GR_CLOUDTRAIL_CHANGE_PROHIBITED"
        ));
        assert!(!is_control_identifier(
            "arn:aws:controltower:us-east-1::baseline/X"
        ));
        assert!(is_ou_arn(
            "arn:aws:organizations::111122223333:ou/o-abc/ou-ab-12345678"
        ));
        assert!(!is_ou_arn(
            "arn:aws:organizations::111122223333:account/o-abc/111122223333"
        ));
        let parent =
            "arn:aws:controltower:us-east-1:111122223333:enabledbaseline/XABCDEFGHIJKLMNOP";
        assert_eq!(child_arn(parent, "1"), child_arn(parent, "1"));
        assert_ne!(child_arn(parent, "1"), child_arn(parent, "2"));
        assert_eq!(child_arn(parent, "1").rsplit('/').next().unwrap().len(), 17);
        assert_eq!(random_id(16).len(), 16);
    }
}
