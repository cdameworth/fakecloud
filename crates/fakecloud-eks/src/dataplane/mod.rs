//! A real Kubernetes data plane behind EKS clusters (opt-in).
//!
//! With `FAKECLOUD_EKS_DATA_PLANE=1` and Docker or Podman available, every
//! EKS cluster is backed by a k3s server container: a conformant Kubernetes
//! API server of the cluster's minor version, reachable at the cluster's
//! `endpoint` and serving the certificate in `certificateAuthority.data`, so
//! `aws eks update-kubeconfig` + `kubectl`, Helm and Kubernetes SDKs work
//! against it. Managed node groups become k3s agent containers (one per
//! node, up to a cap) that register as nodes with EKS's node labels and the
//! group's own labels and taints, so pods schedule and run on them.
//!
//! Sign-in works like EKS: the API server sends every bearer token to
//! fakecloud's token-review webhook, which verifies the `aws eks get-token`
//! token and maps the caller through the cluster creator, access entries and
//! the `aws-auth` ConfigMap ([`auth`]); access policies become RBAC
//! ([`rbac`]).
//!
//! The control plane is unchanged when the data plane is off (the default),
//! because a k3s server needs a privileged container and a few hundred MB of
//! memory per cluster.

pub mod auth;
pub mod control;
pub mod k3s;
pub mod rbac;

pub use control::{DeletedCluster, EksKubernetes};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use parking_lot::RwLock;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

/// Turns the data plane on (`1` / `true`).
pub const ENABLE_ENV: &str = "FAKECLOUD_EKS_DATA_PLANE";
/// Turns it off even when enabled (the Terraform acceptance harness sets it,
/// as it does for every other container backend).
pub const DISABLE_ENV: &str = "FAKECLOUD_EKS_DISABLE_BACKEND";
/// Most nodes one managed node group runs (default 3). A node group's
/// `desiredSize` above it is reported as asked but runs this many nodes.
pub const MAX_NODES_ENV: &str = "FAKECLOUD_EKS_MAX_NODES_PER_NODEGROUP";
/// Comma-separated images loaded into every node before it starts, for
/// hosts whose nodes can't pull from registries (air-gapped hosts, TLS
/// proxies). They must already be in the local image store.
pub const NODE_IMAGES_ENV: &str = "FAKECLOUD_EKS_NODE_IMAGES";

const LABEL_CLUSTER: &str = "fakecloud-eks";
const LABEL_NODEGROUP: &str = "fakecloud-eks-nodegroup";
const PORT_ATTEMPTS: u32 = 5;
const SERVER_READY_TIMEOUT: Duration = Duration::from_secs(240);
const NODE_READY_TIMEOUT: Duration = Duration::from_secs(240);
const MANAGED_LABELS_ANNOTATION: &str = "eks.fakecloud.dev/nodegroup-labels";
const SERVER_CA_PATH: &str = "/var/lib/rancher/k3s/server/tls/server-ca.crt";

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[derive(Debug, thiserror::Error)]
pub enum DataPlaneError {
    #[error("the cluster was deleted")]
    Deleted,
    #[error("no k3s image for Kubernetes version {0}; set FAKECLOUD_EKS_K3S_IMAGE")]
    UnsupportedVersion(String),
    #[error("{0}")]
    Container(String),
    #[error("the cluster's API server is not running")]
    NotRunning,
}

/// What a cluster's data plane is built from.
#[derive(Debug, Clone)]
pub struct ClusterSpec {
    /// Unique per cluster incarnation (a same-name recreate gets a new one).
    pub incarnation: String,
    pub arn: String,
    pub name: String,
    pub version: String,
    pub account_id: String,
    pub region: String,
    pub service_cidr: Option<String>,
    /// Secret agents join with; persisted so a restart can rejoin.
    pub node_token: String,
}

/// Where clients reach a running cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub url: String,
    /// base64 of the API server's CA certificate (PEM), as EKS reports it.
    pub ca_data: String,
}

/// A managed node group, as its nodes need it.
#[derive(Debug, Clone)]
pub struct NodegroupSpec {
    pub arn: String,
    pub name: String,
    pub desired: usize,
    pub capacity_type: String,
    pub instance_type: String,
    pub version: String,
    pub labels: Value,
    pub taints: Value,
}

#[derive(Debug, Clone)]
struct Running {
    server: String,
    network: String,
    endpoint: Endpoint,
    access_fingerprint: Option<String>,
    access_synced_at: Option<Instant>,
}

/// Docker/Podman runtime for EKS data planes.
pub struct EksDataPlane {
    cli: String,
    net: fakecloud_core::container_net::HostNetworking,
    instance_id: String,
    server_port: u16,
    max_nodes: usize,
    node_images: Vec<String>,
    preload_tar: OnceCell<Option<std::path::PathBuf>>,
    running: RwLock<HashMap<String, Running>>,
    locks: parking_lot::Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    deleted: RwLock<HashSet<String>>,
}

impl std::fmt::Debug for EksDataPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EksDataPlane")
            .field("cli", &self.cli)
            .field("server_port", &self.server_port)
            .finish()
    }
}

impl EksDataPlane {
    /// The runtime, when [`ENABLE_ENV`] is set, [`DISABLE_ENV`] is not and a
    /// container CLI is available. `server_port` is the port fakecloud
    /// listens on, which the clusters' API servers call for sign-in.
    pub fn from_env(server_port: u16) -> Option<Self> {
        if !env_flag(ENABLE_ENV) || env_flag(DISABLE_ENV) {
            return None;
        }
        let cli = fakecloud_core::container_net::detect_container_cli()?;
        let net = fakecloud_core::container_net::HostNetworking::detect(&cli);
        let max_nodes = std::env::var(MAX_NODES_ENV)
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(3);
        let node_images = std::env::var(NODE_IMAGES_ENV)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Some(Self {
            cli,
            net,
            instance_id: format!("fakecloud-{}", std::process::id()),
            server_port,
            max_nodes,
            node_images,
            preload_tar: OnceCell::new(),
            running: RwLock::new(HashMap::new()),
            locks: parking_lot::Mutex::new(HashMap::new()),
            deleted: RwLock::new(HashSet::new()),
        })
    }

    pub fn cli_name(&self) -> &str {
        &self.cli
    }

    /// Nodes a node group of `desired` runs.
    pub fn node_count(&self, desired: usize) -> usize {
        desired.min(self.max_nodes)
    }

    fn lock_for(&self, incarnation: &str) -> Arc<AsyncMutex<()>> {
        self.locks
            .lock()
            .entry(incarnation.to_string())
            .or_default()
            .clone()
    }

    fn names(spec: &ClusterSpec) -> (String, String) {
        let short = k3s::short_id(&spec.incarnation);
        (
            format!("fakecloud-eks-{}-{short}", k3s::sanitize(&spec.name)),
            format!("fakecloud-eks-{short}"),
        )
    }

    fn volume_name(spec: &ClusterSpec) -> String {
        fakecloud_core::data_volume::scoped_volume_name(
            "eks",
            fakecloud_core::data_volume::current_scope().tag(),
            &[&k3s::short_id(&spec.incarnation)],
        )
    }

    /// The webhook URL a cluster's API server calls for sign-in.
    fn webhook_url(&self, spec: &ClusterSpec) -> String {
        format!(
            "http://{}:{}/_fakecloud/eks/authenticate/{}/{}/{}",
            self.net.host_alias, self.server_port, spec.account_id, spec.region, spec.name
        )
    }

    /// The running cluster's endpoint, if its API server is up.
    pub fn endpoint(&self, incarnation: &str) -> Option<Endpoint> {
        self.running
            .read()
            .get(incarnation)
            .map(|r| r.endpoint.clone())
    }

    /// Start (or, after a fakecloud restart, restart on its data volume) the
    /// cluster's API server and wait until it serves.
    pub async fn bring_up(&self, spec: &ClusterSpec) -> Result<Endpoint, DataPlaneError> {
        let lock = self.lock_for(&spec.incarnation);
        let _guard = lock.lock().await;
        if self.deleted.read().contains(&spec.incarnation) {
            return Err(DataPlaneError::Deleted);
        }
        if let Some(ep) = self.endpoint(&spec.incarnation) {
            return Ok(ep);
        }
        let image =
            k3s::image_for_version(&spec.version, std::env::var(k3s::IMAGE_ENV).ok().as_deref())
                .ok_or_else(|| DataPlaneError::UnsupportedVersion(spec.version.clone()))?;
        let (server, network) = Self::names(spec);

        // Anything left by an earlier run of this cluster (a crash, a failed
        // bring-up) goes first; the data volume stays.
        self.remove_labeled(&format!("{LABEL_CLUSTER}={}", spec.incarnation))
            .await;
        self.ensure_network(&network, &spec.incarnation).await?;
        let volume = Self::volume_name(spec);
        self.ensure_volume(&volume).await?;

        let authn = k3s::authn_webhook_kubeconfig(&self.webhook_url(spec));
        let mut tls_sans: Vec<String> = vec![
            "127.0.0.1".into(),
            "localhost".into(),
            self.net.host_alias.clone(),
            self.net.sibling_host.clone(),
            server.clone(),
        ];
        tls_sans.dedup();
        let args = k3s::server_args(&tls_sans, spec.service_cidr.as_deref());

        let mut last_err = String::new();
        for _ in 0..PORT_ATTEMPTS {
            let port = alloc_free_port()?;
            let mut create = vec![
                "create".to_string(),
                "--name".into(),
                server.clone(),
                "--hostname".into(),
                server.clone(),
                "--privileged".into(),
                "--network".into(),
                network.clone(),
                "-p".into(),
                format!("{port}:{}", k3s::API_PORT),
                "-v".into(),
                format!("{volume}:/var/lib/rancher/k3s"),
                "--label".into(),
                format!("{LABEL_CLUSTER}={}", spec.incarnation),
                "--label".into(),
                format!("fakecloud-instance={}", self.instance_id),
                "-e".into(),
                format!("K3S_TOKEN={}", spec.node_token),
            ];
            self.net.push_add_host_args(&mut create);
            create.push(image.clone());
            create.extend(args.iter().cloned());
            self.run(&create).await?;
            self.copy_in(&server, k3s::AUTHN_WEBHOOK_PATH, authn.as_bytes())
                .await?;
            match self.run(&["start", &server]).await {
                Ok(_) => {}
                Err(DataPlaneError::Container(e)) if is_port_conflict(&e) => {
                    last_err = e;
                    let _ = self.run(&["rm", "-f", "-v", &server]).await;
                    continue;
                }
                Err(e) => return Err(e),
            }
            self.wait_ready(&server).await?;
            let ca_pem = self.exec(&server, &["cat", SERVER_CA_PATH], None).await?;
            let endpoint = Endpoint {
                url: format!("https://{}:{port}", self.net.sibling_host),
                ca_data: base64::engine::general_purpose::STANDARD.encode(ca_pem.as_bytes()),
            };
            tracing::info!(cluster = %spec.arn, endpoint = %endpoint.url, %image, "EKS cluster API server is up");
            self.running.write().insert(
                spec.incarnation.clone(),
                Running {
                    server,
                    network,
                    endpoint: endpoint.clone(),
                    access_fingerprint: None,
                    access_synced_at: None,
                },
            );
            return Ok(endpoint);
        }
        Err(DataPlaneError::Container(format!(
            "no free host port after {PORT_ATTEMPTS} attempts: {last_err}"
        )))
    }

    /// Remove a cluster's containers, network and data volume.
    pub async fn tear_down(&self, incarnation: &str) {
        self.deleted.write().insert(incarnation.to_string());
        let lock = self.lock_for(incarnation);
        let _guard = lock.lock().await;
        let running = self.running.write().remove(incarnation);
        self.remove_labeled(&format!("{LABEL_CLUSTER}={incarnation}"))
            .await;
        let network = format!("fakecloud-eks-{}", k3s::short_id(incarnation));
        let _ = self.run(&["network", "rm", &network]).await;
        let volume = fakecloud_core::data_volume::scoped_volume_name(
            "eks",
            fakecloud_core::data_volume::current_scope().tag(),
            &[&k3s::short_id(incarnation)],
        );
        let _ = self.run(&["volume", "rm", "-f", &volume]).await;
        if running.is_some() {
            tracing::info!(incarnation, "EKS cluster data plane removed");
        }
    }

    /// Stop every container this process started (shutdown). Data volumes
    /// stay, so a persistent fakecloud restarts its clusters with their
    /// Kubernetes objects intact.
    pub async fn stop_all(&self) {
        self.running.write().clear();
        let ids = self
            .output(&[
                "ps",
                "-aq",
                "--filter",
                &format!("label=fakecloud-instance={}", self.instance_id),
                "--filter",
                &format!("label={LABEL_CLUSTER}"),
            ])
            .await
            .unwrap_or_default();
        for id in ids.split_whitespace() {
            let _ = self.run(&["rm", "-f", "-v", id]).await;
        }
        let nets = self
            .output(&[
                "network",
                "ls",
                "-q",
                "--filter",
                &format!("label=fakecloud-instance={}", self.instance_id),
            ])
            .await
            .unwrap_or_default();
        for id in nets.split_whitespace() {
            let _ = self.run(&["network", "rm", id]).await;
        }
        let _ = tokio::fs::remove_dir_all(self.preload_root()).await;
    }

    /// Run the node group's nodes: start missing ones, remove extra ones,
    /// refresh labels and taints, then wait until all are Ready. Returns how
    /// many nodes run.
    pub async fn sync_nodegroup(
        &self,
        spec: &ClusterSpec,
        ng: &NodegroupSpec,
    ) -> Result<usize, DataPlaneError> {
        let lock = self.lock_for(&spec.incarnation);
        let _guard = lock.lock().await;
        let running = self
            .running
            .read()
            .get(&spec.incarnation)
            .cloned()
            .ok_or(DataPlaneError::NotRunning)?;
        let image =
            k3s::image_for_version(&ng.version, std::env::var(k3s::IMAGE_ENV).ok().as_deref())
                .ok_or_else(|| DataPlaneError::UnsupportedVersion(ng.version.clone()))?;
        let want = self.node_count(ng.desired);
        let taints = k3s::node_taints(&ng.taints);
        let short = k3s::short_id(&spec.incarnation);

        let existing: BTreeSet<String> = self
            .output(&[
                "ps",
                "-a",
                "--format",
                "{{.Names}}",
                "--filter",
                &format!("label={LABEL_NODEGROUP}={}", ng.arn),
            ])
            .await
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();

        let mut nodes = Vec::new();
        for i in 0..want {
            let zone = format!("{}{}", spec.region, ["a", "b", "c"][i % 3]);
            let node = k3s::NodeSpec {
                name: k3s::node_name(&spec.region, &ng.arn, i),
                labels: k3s::node_labels(
                    &ng.name,
                    &ng.capacity_type,
                    &ng.instance_type,
                    &spec.region,
                    Some(&zone),
                    &ng.labels,
                ),
                taints: taints.clone(),
            };
            let container = format!("fakecloud-eks-{short}-{}-{i}", k3s::sanitize(&ng.name));
            if !existing.contains(&container) {
                self.start_node(spec, ng, &running, &image, &container, &node)
                    .await?;
            }
            nodes.push((container, node));
        }
        // Scale in: drop nodes above the wanted count, highest index first.
        let keep: BTreeSet<&String> = nodes.iter().map(|(c, _)| c).collect();
        for container in existing.iter().filter(|c| !keep.contains(c)).rev() {
            if let Some(i) = container
                .rsplit('-')
                .next()
                .and_then(|i| i.parse::<usize>().ok())
            {
                let name = k3s::node_name(&spec.region, &ng.arn, i);
                let _ = self
                    .kubectl(
                        &running.server,
                        &["delete", "node", &name, "--wait=false"],
                        None,
                    )
                    .await;
            }
            let _ = self.run(&["rm", "-f", "-v", container]).await;
        }
        self.wait_nodes_ready(&running.server, &nodes).await?;
        for (_, node) in &nodes {
            self.apply_node_metadata(&running.server, node).await?;
        }
        Ok(nodes.len())
    }

    /// Remove a node group's nodes.
    pub async fn remove_nodegroup(&self, spec: &ClusterSpec, nodegroup_arn: &str, name: &str) {
        let lock = self.lock_for(&spec.incarnation);
        let _guard = lock.lock().await;
        let server = self
            .running
            .read()
            .get(&spec.incarnation)
            .map(|r| r.server.clone());
        if let Some(server) = server {
            let _ = self
                .kubectl(
                    &server,
                    &[
                        "delete",
                        "nodes",
                        "-l",
                        &format!("eks.amazonaws.com/nodegroup={name}"),
                        "--wait=false",
                    ],
                    None,
                )
                .await;
        }
        self.remove_labeled(&format!("{LABEL_NODEGROUP}={nodegroup_arn}"))
            .await;
    }

    /// The cluster's `aws-auth` ConfigMap mappings (empty when it has none).
    pub async fn aws_auth(&self, incarnation: &str) -> Result<auth::AwsAuth, DataPlaneError> {
        let server = self.server(incarnation)?;
        match self
            .kubectl(
                &server,
                &[
                    "get",
                    "configmap",
                    "aws-auth",
                    "-n",
                    "kube-system",
                    "-o",
                    "json",
                    "--ignore-not-found",
                ],
                None,
            )
            .await?
        {
            s if s.trim().is_empty() => Ok(auth::AwsAuth::default()),
            s => Ok(auth::parse_aws_auth(
                &serde_json::from_str(&s).unwrap_or(Value::Null),
            )),
        }
    }

    /// Bring the access policies' RBAC bindings in line with `entries`.
    /// Cheap when nothing changed.
    pub async fn sync_access(
        &self,
        incarnation: &str,
        entries: &[auth::EntryView],
    ) -> Result<(), DataPlaneError> {
        let server = self.server(incarnation)?;
        let wildcards = rbac::has_wildcards(entries);
        let namespaces: Vec<String> = if entries.iter().any(|e| !e.policies.is_empty()) {
            self.kubectl(&server, &["get", "namespaces", "-o", "name"], None)
                .await?
                .lines()
                .map(|l| l.trim_start_matches("namespace/").to_string())
                .collect()
        } else {
            Vec::new()
        };
        let desired = rbac::desired_bindings(entries, &namespaces);
        let fingerprint = rbac::fingerprint(&desired);
        {
            let running = self.running.read();
            if let Some(r) = running.get(incarnation) {
                let fresh = r
                    .access_synced_at
                    .is_some_and(|t| !wildcards || t.elapsed() < Duration::from_secs(30));
                if r.access_fingerprint.as_deref() == Some(fingerprint.as_str()) && fresh {
                    return Ok(());
                }
            }
        }
        let list = serde_json::json!({"apiVersion": "v1", "kind": "List", "items": desired});
        self.kubectl(
            &server,
            &["apply", "-f", "-"],
            Some(list.to_string().as_bytes()),
        )
        .await?;
        // Prune bindings nobody asks for any more.
        let wanted = rbac::object_keys(&desired);
        let current = self
            .kubectl(
                &server,
                &[
                    "get",
                    "clusterrolebindings,rolebindings",
                    "-A",
                    "-l",
                    rbac::MANAGED_LABEL,
                    "-o",
                    "json",
                ],
                None,
            )
            .await?;
        let current: Value = serde_json::from_str(&current).unwrap_or(Value::Null);
        for item in current["items"].as_array().into_iter().flatten() {
            let key = rbac::object_keys(std::slice::from_ref(item));
            if key.is_subset(&wanted) {
                continue;
            }
            let kind = item["kind"].as_str().unwrap_or("").to_ascii_lowercase();
            let name = item["metadata"]["name"].as_str().unwrap_or("");
            let mut args = vec!["delete", kind.as_str(), name, "--ignore-not-found"];
            if let Some(ns) = item["metadata"]["namespace"].as_str() {
                args.extend(["-n", ns]);
            }
            self.kubectl(&server, &args, None).await?;
        }
        if let Some(r) = self.running.write().get_mut(incarnation) {
            r.access_fingerprint = Some(fingerprint);
            r.access_synced_at = Some(Instant::now());
        }
        Ok(())
    }

    fn server(&self, incarnation: &str) -> Result<String, DataPlaneError> {
        self.running
            .read()
            .get(incarnation)
            .map(|r| r.server.clone())
            .ok_or(DataPlaneError::NotRunning)
    }

    async fn start_node(
        &self,
        spec: &ClusterSpec,
        ng: &NodegroupSpec,
        running: &Running,
        image: &str,
        container: &str,
        node: &k3s::NodeSpec,
    ) -> Result<(), DataPlaneError> {
        let mut create = vec![
            "create".to_string(),
            "--name".into(),
            container.to_string(),
            "--hostname".into(),
            node.name.clone(),
            "--privileged".into(),
            "--network".into(),
            running.network.clone(),
            "--label".into(),
            format!("{LABEL_CLUSTER}={}", spec.incarnation),
            "--label".into(),
            format!("{LABEL_NODEGROUP}={}", ng.arn),
            "--label".into(),
            format!("fakecloud-instance={}", self.instance_id),
            "-e".into(),
            format!("K3S_URL=https://{}:{}", running.server, k3s::API_PORT),
            "-e".into(),
            format!("K3S_TOKEN={}", spec.node_token),
        ];
        self.net.push_add_host_args(&mut create);
        create.push(image.to_string());
        create.extend(k3s::agent_args(node));
        self.run(&create).await?;
        // A fixed node password, so a node recreated after a restart is
        // allowed to take its old name back.
        let password = k3s::short_id(&format!("{}|{}", spec.node_token, node.name));
        self.copy_in(container, "/etc/rancher/node/password", password.as_bytes())
            .await?;
        if let Some(root) = self.preload_tar().await {
            // The archive sits in a staged `var/lib/rancher/k3s/agent/images`
            // tree; copying its top directory onto `/` creates the missing
            // parents, and k3s imports the archive when the agent starts.
            let src = root.join("var").to_string_lossy().into_owned();
            let dest = format!("{container}:/");
            if let Err(e) = self.run(&["cp", &src, &dest]).await {
                tracing::warn!(error = %e, "could not preload images into EKS node");
            }
        }
        self.run(&["start", container]).await?;
        Ok(())
    }

    /// The staged tree holding the node-image archive, saved once per
    /// process. Returns the tree's root.
    async fn preload_tar(&self) -> Option<std::path::PathBuf> {
        if self.node_images.is_empty() {
            return None;
        }
        self.preload_tar
            .get_or_init(|| async {
                let root = self.preload_root();
                let dir = root.join("var/lib/rancher/k3s/agent/images");
                if let Err(e) = tokio::fs::create_dir_all(&dir).await {
                    tracing::warn!(error = %e, "could not stage EKS node images");
                    return None;
                }
                let path_s = dir
                    .join("fakecloud-preload.tar")
                    .to_string_lossy()
                    .into_owned();
                let mut args = vec!["save", "-o", path_s.as_str()];
                args.extend(self.node_images.iter().map(String::as_str));
                match self.run(&args).await {
                    Ok(_) => Some(root),
                    Err(e) => {
                        tracing::warn!(error = %e, images = ?self.node_images, "could not save EKS node images");
                        None
                    }
                }
            })
            .await
            .clone()
    }

    fn preload_root(&self) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("fakecloud-eks-images-{}", std::process::id()))
    }

    async fn wait_nodes_ready(
        &self,
        server: &str,
        nodes: &[(String, k3s::NodeSpec)],
    ) -> Result<(), DataPlaneError> {
        if nodes.is_empty() {
            return Ok(());
        }
        let start = Instant::now();
        loop {
            let out = self
                .kubectl(server, &["get", "nodes", "-o", "json"], None)
                .await
                .unwrap_or_default();
            let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
            let ready: BTreeSet<&str> = v["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|n| {
                    n["status"]["conditions"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|c| c["type"] == "Ready" && c["status"] == "True")
                })
                .filter_map(|n| n["metadata"]["name"].as_str())
                .collect();
            if nodes.iter().all(|(_, n)| ready.contains(n.name.as_str())) {
                return Ok(());
            }
            if start.elapsed() > NODE_READY_TIMEOUT {
                let missing: Vec<&str> = nodes
                    .iter()
                    .map(|(_, n)| n.name.as_str())
                    .filter(|n| !ready.contains(n))
                    .collect();
                return Err(DataPlaneError::Container(format!(
                    "nodes not Ready after {}s: {}",
                    NODE_READY_TIMEOUT.as_secs(),
                    missing.join(", ")
                )));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Set the node's node-group labels and taints, replacing the ones set
    /// before (an UpdateNodegroupConfig changes them on running nodes).
    async fn apply_node_metadata(
        &self,
        server: &str,
        node: &k3s::NodeSpec,
    ) -> Result<(), DataPlaneError> {
        let out = self
            .kubectl(server, &["get", "node", &node.name, "-o", "json"], None)
            .await?;
        let current: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        let patch = node_metadata_patch(&current, node);
        self.kubectl(
            server,
            &[
                "patch",
                "node",
                &node.name,
                "--type",
                "merge",
                "-p",
                &patch.to_string(),
            ],
            None,
        )
        .await?;
        Ok(())
    }

    async fn wait_ready(&self, server: &str) -> Result<(), DataPlaneError> {
        let start = Instant::now();
        loop {
            if let Ok(out) = self
                .kubectl(server, &["get", "--raw", "/readyz"], None)
                .await
            {
                if out.trim() == "ok" {
                    // RBAC bootstrap roles exist once the server is ready, but
                    // the default service account takes a moment longer.
                    return Ok(());
                }
            }
            if start.elapsed() > SERVER_READY_TIMEOUT {
                let logs = self
                    .output(&["logs", "--tail", "20", server])
                    .await
                    .unwrap_or_default();
                return Err(DataPlaneError::Container(format!(
                    "API server not ready after {}s: {}",
                    SERVER_READY_TIMEOUT.as_secs(),
                    last_line(&logs)
                )));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn ensure_network(&self, network: &str, incarnation: &str) -> Result<(), DataPlaneError> {
        if self.run(&["network", "inspect", network]).await.is_ok() {
            return Ok(());
        }
        self.run(&[
            "network",
            "create",
            "--label",
            &format!("{LABEL_CLUSTER}={incarnation}"),
            "--label",
            &format!("fakecloud-instance={}", self.instance_id),
            network,
        ])
        .await
        .map(|_| ())
    }

    async fn ensure_volume(&self, volume: &str) -> Result<(), DataPlaneError> {
        if self.run(&["volume", "inspect", volume]).await.is_ok() {
            return Ok(());
        }
        let mut args = vec!["volume".to_string(), "create".to_string()];
        for l in fakecloud_core::data_volume::current_scope().labels() {
            args.push("--label".into());
            args.push(l);
        }
        args.push(volume.to_string());
        self.run(&args).await.map(|_| ())
    }

    async fn remove_labeled(&self, label: &str) {
        let ids = self
            .output(&["ps", "-aq", "--filter", &format!("label={label}")])
            .await
            .unwrap_or_default();
        let ids: Vec<&str> = ids.split_whitespace().collect();
        if !ids.is_empty() {
            let mut args = vec!["rm", "-f", "-v"];
            args.extend(ids);
            let _ = self.run(&args).await;
        }
    }

    /// Write `content` to `path` inside a created (not yet started)
    /// container.
    async fn copy_in(
        &self,
        container: &str,
        path: &str,
        content: &[u8],
    ) -> Result<(), DataPlaneError> {
        let tmp = std::env::temp_dir().join(format!(
            "fakecloud-eks-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        tokio::fs::write(&tmp, content)
            .await
            .map_err(|e| DataPlaneError::Container(e.to_string()))?;
        let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
        // `cp` needs the parent directory; k3s images ship /etc/rancher but
        // not /etc/rancher/node.
        let staged = std::env::temp_dir().join(format!(
            "fakecloud-eks-dir-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let result = async {
            let file_name = path.rsplit('/').next().unwrap_or("file");
            let mut nested = staged.clone();
            for part in dir
                .trim_start_matches('/')
                .split('/')
                .filter(|p| !p.is_empty())
            {
                nested.push(part);
            }
            tokio::fs::create_dir_all(&nested)
                .await
                .map_err(|e| DataPlaneError::Container(e.to_string()))?;
            tokio::fs::rename(&tmp, nested.join(file_name))
                .await
                .map_err(|e| DataPlaneError::Container(e.to_string()))?;
            // Copy the staged tree's top directory onto `/`, so missing
            // parents are created.
            let top = dir.trim_start_matches('/').split('/').next().unwrap_or("");
            let src = staged.join(top);
            self.run(&["cp", &src.to_string_lossy(), &format!("{container}:/")])
                .await
                .map(|_| ())
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&staged).await;
        let _ = tokio::fs::remove_file(&tmp).await;
        result
    }

    async fn kubectl(
        &self,
        server: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<String, DataPlaneError> {
        let mut full = vec!["kubectl"];
        full.extend_from_slice(args);
        self.exec(server, &full, stdin).await
    }

    async fn exec(
        &self,
        container: &str,
        cmd: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<String, DataPlaneError> {
        let mut args = vec!["exec"];
        if stdin.is_some() {
            args.push("-i");
        }
        args.push(container);
        args.extend_from_slice(cmd);
        let mut child = tokio::process::Command::new(&self.cli)
            .args(&args)
            .stdin(if stdin.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| DataPlaneError::Container(e.to_string()))?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input)
                .await
                .map_err(|e| DataPlaneError::Container(e.to_string()))?;
        }
        let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
            .await
            .map_err(|_| DataPlaneError::Container(format!("`{}` timed out", cmd.join(" "))))?
            .map_err(|e| DataPlaneError::Container(e.to_string()))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(DataPlaneError::Container(last_line(
                &String::from_utf8_lossy(&out.stderr),
            )))
        }
    }

    async fn run<S: AsRef<str>>(&self, args: &[S]) -> Result<String, DataPlaneError> {
        let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
        let out = tokio::time::timeout(
            Duration::from_secs(300),
            tokio::process::Command::new(&self.cli)
                .args(&args)
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| DataPlaneError::Container(format!("`{}` timed out", args.join(" "))))?
        .map_err(|e| DataPlaneError::Container(e.to_string()))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(DataPlaneError::Container(last_line(
                &String::from_utf8_lossy(&out.stderr),
            )))
        }
    }

    async fn output(&self, args: &[&str]) -> Option<String> {
        self.run(args).await.ok()
    }
}

/// The merge patch that gives `node` its node-group labels and taints. Keys
/// fakecloud set before but the node group no longer has are removed (they
/// are remembered in an annotation); taints from Kubernetes itself
/// (`node.kubernetes.io/...`) are kept.
pub fn node_metadata_patch(current: &Value, node: &k3s::NodeSpec) -> Value {
    let previous: BTreeSet<String> = current["metadata"]["annotations"][MANAGED_LABELS_ANNOTATION]
        .as_str()
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let mut labels = serde_json::Map::new();
    for key in previous.iter().filter(|k| !node.labels.contains_key(*k)) {
        labels.insert(key.clone(), Value::Null);
    }
    for (k, v) in &node.labels {
        labels.insert(k.clone(), Value::String(v.clone()));
    }
    let mut taints: Vec<Value> = current["spec"]["taints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| {
            t["key"].as_str().is_some_and(|k| {
                k.starts_with("node.kubernetes.io/")
                    || k.starts_with("node.cloudprovider.kubernetes.io/")
            })
        })
        .cloned()
        .collect();
    for t in &node.taints {
        let (kv, effect) = t.rsplit_once(':').unwrap_or((t.as_str(), "NoSchedule"));
        let (key, value) = kv.split_once('=').unwrap_or((kv, ""));
        let mut taint = serde_json::json!({"key": key, "effect": effect});
        if !value.is_empty() {
            taint["value"] = Value::String(value.to_string());
        }
        taints.push(taint);
    }
    let managed: Vec<&str> = node.labels.keys().map(String::as_str).collect();
    serde_json::json!({
        "metadata": {
            "labels": labels,
            "annotations": {MANAGED_LABELS_ANNOTATION: managed.join(",")},
        },
        "spec": {"taints": taints},
    })
}

fn last_line(s: &str) -> String {
    let line = s
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("")
        .replace(|c: char| c.is_control(), " ");
    line.chars().take(300).collect()
}

fn is_port_conflict(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("port is already allocated")
        || s.contains("address already in use")
        || s.contains("bind for")
}

fn alloc_free_port() -> Result<u16, DataPlaneError> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| DataPlaneError::Container(format!("could not allocate a host port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| DataPlaneError::Container(e.to_string()))?
        .port();
    Ok(port)
}

/// A random secret for a new cluster's node token.
pub fn new_node_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn metadata_patch_replaces_managed_labels_and_taints() {
        let current = json!({
            "metadata": {
                "labels": {"old": "1", "kubernetes.io/hostname": "n"},
                "annotations": {MANAGED_LABELS_ANNOTATION: "old,team"}
            },
            "spec": {"taints": [
                {"key": "node.kubernetes.io/not-ready", "effect": "NoSchedule"},
                {"key": "gone", "effect": "NoExecute"}
            ]}
        });
        let node = k3s::NodeSpec {
            name: "n".into(),
            labels: BTreeMap::from([("team".to_string(), "b".to_string())]),
            taints: vec!["gpu=true:NoSchedule".into()],
        };
        let patch = node_metadata_patch(&current, &node);
        assert_eq!(patch["metadata"]["labels"]["old"], Value::Null);
        assert_eq!(patch["metadata"]["labels"]["team"], "b");
        assert!(patch["metadata"]["labels"]
            .get("kubernetes.io/hostname")
            .is_none());
        let taints = patch["spec"]["taints"].as_array().unwrap();
        assert_eq!(taints.len(), 2);
        assert_eq!(taints[0]["key"], "node.kubernetes.io/not-ready");
        assert_eq!(
            taints[1],
            json!({"key": "gpu", "value": "true", "effect": "NoSchedule"})
        );
        assert_eq!(
            patch["metadata"]["annotations"][MANAGED_LABELS_ANNOTATION],
            "team"
        );
    }

    #[test]
    fn off_unless_enabled() {
        // The flag is read from the environment; without it there is no
        // runtime, whatever container CLI is installed.
        if std::env::var(ENABLE_ENV).is_err() {
            assert!(EksDataPlane::from_env(4566).is_none());
        }
    }

    #[test]
    fn node_tokens_are_random() {
        assert_ne!(new_node_token(), new_node_token());
        assert_eq!(new_node_token().len(), 64);
    }
}
