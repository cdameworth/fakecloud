//! Keeps clusters' data planes in step with the EKS control plane, and
//! answers their API servers' sign-in webhook.

use std::sync::Arc;

use chrono::Utc;
use fakecloud_core::auth::CredentialResolver;
use fakecloud_persistence::SnapshotStore;
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

use super::auth::{self, ClusterAuth, EntryView};
use super::{ClusterSpec, DataPlaneError, EksDataPlane, NodegroupSpec};
use crate::service::save_eks_snapshot;
use crate::state::{Cluster, ClusterDataPlane, Nodegroup, SharedEksState};

/// The EKS service's handle on the data plane runtime. Cheap to clone; every
/// background task gets its own copy.
#[derive(Clone)]
pub struct EksKubernetes {
    pub(crate) state: SharedEksState,
    pub(crate) snapshot_store: Option<Arc<dyn SnapshotStore>>,
    pub(crate) snapshot_lock: Arc<AsyncMutex<()>>,
    pub(crate) runtime: Arc<EksDataPlane>,
    pub(crate) resolver: Option<Arc<dyn CredentialResolver>>,
    pub(crate) verify_sigv4: bool,
}

/// The data-plane facts of a cluster that is being deleted (it is gone from
/// state by the time its containers are removed).
#[derive(Debug, Clone)]
pub struct DeletedCluster {
    pub incarnation: String,
}

fn spec_of(account_id: &str, c: &Cluster, dp: &ClusterDataPlane) -> ClusterSpec {
    let region = c.arn.split(':').nth(3).unwrap_or("us-east-1").to_string();
    ClusterSpec {
        incarnation: dp.incarnation.clone(),
        arn: c.arn.clone(),
        name: c.name.clone(),
        version: c.version.clone(),
        account_id: account_id.to_string(),
        region,
        service_cidr: c.kubernetes_network_config["serviceIpv4Cidr"]
            .as_str()
            .map(str::to_string),
        node_token: dp.node_token.clone(),
    }
}

fn nodegroup_spec(ng: &Nodegroup) -> NodegroupSpec {
    let desired = ng.scaling_config["desiredSize"]
        .as_u64()
        .or_else(|| ng.scaling_config["minSize"].as_u64())
        .unwrap_or(0) as usize;
    let instance_type = ng.instance_types[0]
        .as_str()
        .unwrap_or("t3.medium")
        .to_string();
    NodegroupSpec {
        arn: ng.arn.clone(),
        name: ng.name.clone(),
        desired,
        capacity_type: ng.capacity_type.clone(),
        instance_type,
        version: ng.version.clone(),
        labels: ng.labels.clone(),
        taints: ng.taints.clone(),
    }
}

/// The setup a new cluster's data plane starts from.
pub fn new_cluster_data_plane(
    cluster_arn: &str,
    created_at: &chrono::DateTime<Utc>,
    principal: Option<&fakecloud_core::auth::Principal>,
    account_id: &str,
    access_config_req: Option<&Value>,
) -> ClusterDataPlane {
    let creator_arn = match principal {
        Some(p) if p.principal_type == fakecloud_core::auth::PrincipalType::AssumedRole => {
            auth::role_arn_from_session(&p.arn)
        }
        Some(p) => p.arn.clone(),
        None => format!("arn:aws:iam::{account_id}:root"),
    };
    ClusterDataPlane {
        incarnation: fakecloud_core::data_volume::incarnation_id(&[
            cluster_arn,
            &created_at.to_rfc3339(),
        ]),
        node_token: super::new_node_token(),
        endpoint: None,
        creator_arn: Some(creator_arn),
        bootstrap_creator_admin: access_config_req
            .and_then(|a| a.get("bootstrapClusterCreatorAdminPermissions"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        error: None,
    }
}

impl EksKubernetes {
    async fn save(&self) {
        save_eks_snapshot(
            &self.state,
            self.snapshot_store.clone(),
            &self.snapshot_lock,
        )
        .await;
    }

    fn cluster_spec(&self, account_id: &str, cluster: &str) -> Option<ClusterSpec> {
        let accounts = self.state.read();
        let c = accounts.get(account_id)?.clusters.get(cluster)?;
        let dp = c.data_plane.as_ref()?;
        Some(spec_of(account_id, c, dp))
    }

    /// Start a new cluster's API server in the background; the cluster turns
    /// ACTIVE once it serves, FAILED if it can't start.
    pub fn cluster_created(&self, account_id: &str, cluster: &str) {
        let this = self.clone();
        let account_id = account_id.to_string();
        let cluster = cluster.to_string();
        tokio::spawn(async move { this.converge_cluster(&account_id, &cluster, false).await });
    }

    /// Bring a cluster's API server (and, with `nodegroups`, its node groups'
    /// nodes) up, and record the outcome.
    async fn converge_cluster(&self, account_id: &str, cluster: &str, nodegroups: bool) {
        let Some(spec) = self.cluster_spec(account_id, cluster) else {
            return;
        };
        let result = self.runtime.bring_up(&spec).await;
        let still_here = {
            let mut accounts = self.state.write();
            let state = accounts.get_or_create(account_id);
            match state.clusters.get_mut(cluster) {
                Some(c)
                    if c.data_plane.as_ref().map(|d| &d.incarnation) == Some(&spec.incarnation) =>
                {
                    let dp = c.data_plane.as_mut().expect("checked");
                    match &result {
                        Ok(ep) => {
                            dp.endpoint = Some(ep.url.clone());
                            dp.error = None;
                            c.certificate_authority_data = ep.ca_data.clone();
                            if c.status == "CREATING" || c.status == "FAILED" {
                                c.status = "ACTIVE".to_string();
                            }
                            if let Some(cas) = state.certificate_authorities.get_mut(cluster) {
                                for ca in cas
                                    .values_mut()
                                    .filter(|ca| ca.activated_by.as_deref() == Some("EKS"))
                                {
                                    ca.data = ep.ca_data.clone();
                                }
                            }
                        }
                        Err(DataPlaneError::Deleted) => {}
                        Err(e) => {
                            tracing::warn!(cluster = %spec.arn, error = %e, "EKS cluster API server failed to start");
                            dp.error = Some(e.to_string());
                            c.status = "FAILED".to_string();
                        }
                    }
                    true
                }
                _ => false,
            }
        };
        if !still_here {
            // Deleted (or recreated) while starting.
            self.runtime.tear_down(&spec.incarnation).await;
            return;
        }
        self.save().await;
        if result.is_ok() {
            self.access_changed(account_id, cluster);
            if nodegroups {
                let names: Vec<String> = self
                    .state
                    .read()
                    .get(account_id)
                    .and_then(|s| s.nodegroups.get(cluster))
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                for ng in names {
                    self.converge_nodegroup(account_id, cluster, &ng).await;
                }
            }
        }
    }

    /// Remove a deleted cluster's data plane.
    pub fn cluster_deleted(&self, deleted: DeletedCluster) {
        let runtime = self.runtime.clone();
        tokio::spawn(async move { runtime.tear_down(&deleted.incarnation).await });
    }

    /// Run a created, resized or relabeled node group's nodes.
    pub fn nodegroup_changed(&self, account_id: &str, cluster: &str, nodegroup: &str) {
        let this = self.clone();
        let (a, c, n) = (
            account_id.to_string(),
            cluster.to_string(),
            nodegroup.to_string(),
        );
        tokio::spawn(async move { this.converge_nodegroup(&a, &c, &n).await });
    }

    async fn converge_nodegroup(&self, account_id: &str, cluster: &str, nodegroup: &str) {
        let Some(spec) = self.cluster_spec(account_id, cluster) else {
            return;
        };
        let Some(ng) = self
            .state
            .read()
            .get(account_id)
            .and_then(|s| s.nodegroups.get(cluster))
            .and_then(|m| m.get(nodegroup))
            .map(nodegroup_spec)
        else {
            return;
        };
        let result = self.runtime.sync_nodegroup(&spec, &ng).await;
        let still_here = {
            let mut accounts = self.state.write();
            let state = accounts.get_or_create(account_id);
            match state
                .nodegroups
                .get_mut(cluster)
                .and_then(|m| m.get_mut(nodegroup))
                .filter(|n| n.arn == ng.arn)
            {
                Some(current) => {
                    match &result {
                        Ok(_) => {
                            if matches!(
                                current.status.as_str(),
                                "CREATING" | "CREATE_FAILED" | "DEGRADED"
                            ) {
                                current.status = "ACTIVE".to_string();
                            }
                        }
                        Err(e) => {
                            tracing::warn!(nodegroup = %ng.arn, error = %e, "EKS node group nodes failed to start");
                            current.status = if current.status == "CREATING" {
                                "CREATE_FAILED".to_string()
                            } else {
                                "DEGRADED".to_string()
                            };
                        }
                    }
                    true
                }
                None => false,
            }
        };
        if !still_here {
            // Deleted while its nodes were starting.
            self.runtime
                .remove_nodegroup(&spec, &ng.arn, &ng.name)
                .await;
            return;
        }
        self.save().await;
    }

    /// Remove a deleted node group's nodes.
    pub fn nodegroup_deleted(
        &self,
        account_id: &str,
        cluster: &str,
        nodegroup_arn: &str,
        name: &str,
    ) {
        let Some(spec) = self.cluster_spec(account_id, cluster) else {
            return;
        };
        let runtime = self.runtime.clone();
        let (arn, name) = (nodegroup_arn.to_string(), name.to_string());
        tokio::spawn(async move { runtime.remove_nodegroup(&spec, &arn, &name).await });
    }

    /// Re-sync the access policies' RBAC after an access entry, policy
    /// association or authentication-mode change.
    pub fn access_changed(&self, account_id: &str, cluster: &str) {
        let Some((spec, auth)) = self.cluster_auth(account_id, cluster) else {
            return;
        };
        let runtime = self.runtime.clone();
        tokio::spawn(async move {
            if let Err(e) = runtime
                .sync_access(&spec.incarnation, &auth.access_entries)
                .await
            {
                tracing::debug!(cluster = %spec.arn, error = %e, "EKS access policy sync deferred");
            }
        });
    }

    fn cluster_auth(&self, account_id: &str, cluster: &str) -> Option<(ClusterSpec, ClusterAuth)> {
        let accounts = self.state.read();
        let state = accounts.get(account_id)?;
        let c = state.clusters.get(cluster)?;
        let dp = c.data_plane.as_ref()?;
        let mode = c.access_config["authenticationMode"]
            .as_str()
            .unwrap_or("CONFIG_MAP")
            .to_string();
        let api_mode = mode != "CONFIG_MAP";
        let access_entries = if api_mode {
            state
                .access_entries
                .get(cluster)
                .map(|m| {
                    m.values()
                        .map(|e| EntryView {
                            principal_arn: e.principal_arn.clone(),
                            username: e.username.clone(),
                            kubernetes_groups: e.kubernetes_groups.clone(),
                            type_: e.type_.clone(),
                            policies: e
                                .associated_policies
                                .iter()
                                .map(|p| (p.policy_arn.clone(), p.access_scope.clone()))
                                .collect(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Some((
            spec_of(account_id, c, dp),
            ClusterAuth {
                account_id: account_id.to_string(),
                authentication_mode: mode,
                creator_arn: dp.creator_arn.clone(),
                creator_is_admin: dp.bootstrap_creator_admin,
                access_entries,
            },
        ))
    }

    /// Answer a cluster API server's `TokenReview` for the cluster
    /// `account/region/cluster`.
    pub async fn authenticate(
        &self,
        account_id: &str,
        region: &str,
        cluster: &str,
        body: &[u8],
    ) -> Value {
        match self.review(account_id, region, cluster, body).await {
            Ok(user) => auth::token_review_response(Some(&user)),
            Err(reason) => {
                tracing::info!(cluster, account_id, %reason, "EKS sign-in refused");
                auth::token_review_response(None)
            }
        }
    }

    async fn review(
        &self,
        account_id: &str,
        region: &str,
        cluster: &str,
        body: &[u8],
    ) -> Result<auth::KubeUser, String> {
        let token = auth::token_from_review(body).ok_or("no token in the review")?;
        let (spec, cluster_auth) = self
            .cluster_auth(account_id, cluster)
            .filter(|(s, _)| s.region == region)
            .ok_or("no such cluster")?;
        let call = auth::decode_token(&token).map_err(|e| e.to_string())?;
        let caller = auth::verify_token(
            &call,
            cluster,
            account_id,
            self.resolver.as_deref(),
            self.verify_sigv4,
            Utc::now(),
        )
        .map_err(|e| e.to_string())?;
        let aws_auth = if cluster_auth.authentication_mode != "API" {
            Some(
                self.runtime
                    .aws_auth(&spec.incarnation)
                    .await
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        let user = auth::map_caller(&caller, &cluster_auth, aws_auth.as_ref())
            .ok_or_else(|| format!("{} has no access to the cluster", caller.canonical_arn))?;
        if cluster_auth
            .access_entries
            .iter()
            .any(|e| !e.policies.is_empty())
        {
            // Bindings must exist before the API server authorizes this
            // request.
            if let Err(e) = self
                .runtime
                .sync_access(&spec.incarnation, &cluster_auth.access_entries)
                .await
            {
                tracing::warn!(cluster = %spec.arn, error = %e, "EKS access policy sync failed");
            }
        }
        Ok(user)
    }

    /// Restart the data planes of persisted clusters (fakecloud restart).
    pub fn recover(&self) {
        let clusters: Vec<(String, String)> = {
            let accounts = self.state.read();
            accounts
                .iter()
                .flat_map(|(account, state)| {
                    state
                        .clusters
                        .values()
                        .filter(|c| c.data_plane.is_some() && c.status != "DELETING")
                        .map(|c| (account.to_string(), c.name.clone()))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        for (account, cluster) in clusters {
            let this = self.clone();
            tokio::spawn(async move { this.converge_cluster(&account, &cluster, true).await });
        }
    }
}
