//! Pure builders for the k3s containers behind an EKS cluster's data plane.
//!
//! Everything here is deterministic and container-free so it can be unit
//! tested: the image a Kubernetes version runs on, the `k3s server` / `k3s
//! agent` argument lists, and the name, labels and taints a managed node
//! group's nodes register with.

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Override for the k3s image every cluster and node runs, whatever its
/// Kubernetes version (`rancher/k3s:<tag>` or a mirror of it).
pub const IMAGE_ENV: &str = "FAKECLOUD_EKS_K3S_IMAGE";

/// The k3s release each EKS Kubernetes minor version runs on: the newest
/// stable k3s build of that minor on Docker Hub as of 2026-12-09. A cluster's
/// API server reports exactly this Kubernetes version (`kubectl version`), so
/// the table follows the EKS cluster-version catalog (1.28-1.34).
const K3S_RELEASES: &[(&str, &str)] = &[
    ("1.28", "v1.28.15-k3s1"),
    ("1.29", "v1.29.15-k3s1"),
    ("1.30", "v1.30.14-k3s2"),
    ("1.31", "v1.31.14-k3s1"),
    ("1.32", "v1.32.13-k3s1"),
    ("1.33", "v1.33.13-k3s2"),
    ("1.34", "v1.34.13-k3s1"),
];

/// The k3s image a cluster (or node group) of Kubernetes `version` runs.
/// `override_image` (the [`IMAGE_ENV`] value) wins when set. `None` for a
/// version with no k3s build in the table.
pub fn image_for_version(version: &str, override_image: Option<&str>) -> Option<String> {
    if let Some(img) = override_image.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(img.to_string());
    }
    let minor = minor_version(version);
    K3S_RELEASES
        .iter()
        .find(|(v, _)| *v == minor)
        .map(|(_, tag)| format!("rancher/k3s:{tag}"))
}

/// `1.31` from `1.31`, `1.31.4` or `v1.31.4-eks-...`.
fn minor_version(version: &str) -> String {
    let v = version.trim_start_matches('v');
    let mut parts = v.split(['.', '-']);
    match (parts.next(), parts.next()) {
        (Some(major), Some(minor)) => format!("{major}.{minor}"),
        _ => v.to_string(),
    }
}

/// In-container port the API server listens on.
pub const API_PORT: u16 = 6443;

/// Where the token-webhook kubeconfig is copied in the server container.
pub const AUTHN_WEBHOOK_PATH: &str = "/etc/rancher/fakecloud-eks-authn.yaml";

/// How long the API server caches an authenticated token. Short, so access
/// entry changes show up quickly (EKS itself propagates them in seconds).
pub const AUTHN_CACHE_TTL: &str = "10s";

/// The `k3s server` arguments for a cluster's control plane.
///
/// `--disable-agent` keeps the control plane node-less, as on EKS: pods only
/// run once a node group (or Fargate) supplies nodes. Traefik, ServiceLB,
/// metrics-server and the local-path provisioner are k3s extras EKS does not
/// install, so they are off; CoreDNS stays (EKS installs it as a default
/// add-on). Every name a client may dial the API server by is added to the
/// serving certificate.
pub fn server_args(tls_sans: &[String], service_cidr: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "server".to_string(),
        "--disable-agent".to_string(),
        "--disable=traefik,servicelb,metrics-server,local-storage".to_string(),
        format!("--https-listen-port={API_PORT}"),
        format!(
            "--kube-apiserver-arg=authentication-token-webhook-config-file={AUTHN_WEBHOOK_PATH}"
        ),
        "--kube-apiserver-arg=authentication-token-webhook-version=v1".to_string(),
        format!("--kube-apiserver-arg=authentication-token-webhook-cache-ttl={AUTHN_CACHE_TTL}"),
    ];
    if let Some(cidr) = service_cidr.filter(|c| !c.is_empty()) {
        args.push(format!("--service-cidr={cidr}"));
        if let Some(dns) = cluster_dns_ip(cidr) {
            args.push(format!("--cluster-dns={dns}"));
        }
    }
    for san in tls_sans {
        args.push(format!("--tls-san={san}"));
    }
    args
}

/// The cluster DNS address k3s must use for a service CIDR: its `.10`
/// address, as EKS uses (`10.100.0.10` for `10.100.0.0/16`).
pub fn cluster_dns_ip(service_cidr: &str) -> Option<String> {
    let (net, _) = service_cidr.split_once('/')?;
    let octets: Vec<u8> = net
        .split('.')
        .map(|o| o.parse().ok())
        .collect::<Option<_>>()?;
    if octets.len() != 4 {
        return None;
    }
    Some(format!("{}.{}.{}.10", octets[0], octets[1], octets[2]))
}

/// The kubeconfig the API server uses to call fakecloud's token webhook.
pub fn authn_webhook_kubeconfig(webhook_url: &str) -> String {
    format!(
        "apiVersion: v1\n\
         kind: Config\n\
         clusters:\n\
         - name: fakecloud\n  cluster:\n    server: {webhook_url}\n\
         users:\n\
         - name: kube-apiserver\n\
         contexts:\n\
         - name: webhook\n  context:\n    cluster: fakecloud\n    user: kube-apiserver\n\
         current-context: webhook\n"
    )
}

/// A node of a managed node group, as the agent container registers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSpec {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    /// `key=value:Effect` (Kubernetes taint syntax).
    pub taints: Vec<String>,
}

/// Hard eviction thresholds for emulated nodes: low enough that a shared,
/// mostly-full host disk does not trigger evictions, still a floor.
pub const NODE_EVICTION_HARD: &str =
    "imagefs.available<1%,nodefs.available<1%,memory.available<50Mi";

/// The `k3s agent` arguments for one node.
pub fn agent_args(node: &NodeSpec) -> Vec<String> {
    let mut args = vec![
        "agent".to_string(),
        format!("--node-name={}", node.name),
        // Emulated nodes share the host's disk, so the kubelet's default
        // eviction thresholds (sized for a dedicated EC2 volume) would put
        // every node under DiskPressure on a busy laptop or CI runner.
        format!("--kubelet-arg=eviction-hard={NODE_EVICTION_HARD}"),
    ];
    for (k, v) in &node.labels {
        args.push(format!("--node-label={k}={v}"));
    }
    for t in &node.taints {
        args.push(format!("--node-taint={t}"));
    }
    args
}

/// The private-DNS node name EKS gives an instance: `ip-a-b-c-d.ec2.internal`
/// in us-east-1, `ip-a-b-c-d.<region>.compute.internal` elsewhere. The
/// address is derived from the node group and index (stable across restarts)
/// inside `10.0.0.0/16`, avoiding `.0` and `.255` host octets.
pub fn node_name(region: &str, nodegroup_arn: &str, index: usize) -> String {
    let digest = Sha256::digest(format!("{nodegroup_arn}#{index}").as_bytes());
    let c = digest[0];
    let d = 1 + (digest[1] % 254);
    let suffix = if region == "us-east-1" {
        "ec2.internal".to_string()
    } else {
        format!("{region}.compute.internal")
    };
    format!("ip-10-0-{c}-{d}.{suffix}")
}

/// The labels EKS puts on a managed node group's nodes, plus the node group's
/// own `labels`.
pub fn node_labels(
    nodegroup: &str,
    capacity_type: &str,
    instance_type: &str,
    region: &str,
    zone: Option<&str>,
    user_labels: &Value,
) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert(
        "eks.amazonaws.com/nodegroup".to_string(),
        nodegroup.to_string(),
    );
    labels.insert(
        "eks.amazonaws.com/capacityType".to_string(),
        capacity_type.to_string(),
    );
    labels.insert(
        "node.kubernetes.io/instance-type".to_string(),
        instance_type.to_string(),
    );
    labels.insert(
        "topology.kubernetes.io/region".to_string(),
        region.to_string(),
    );
    if let Some(z) = zone {
        labels.insert("topology.kubernetes.io/zone".to_string(), z.to_string());
    }
    if let Some(map) = user_labels.as_object() {
        for (k, v) in map {
            if let Some(v) = v.as_str() {
                labels.insert(k.clone(), v.to_string());
            }
        }
    }
    labels
}

/// Kubernetes taints for a node group's `taints` (`[{key, value, effect}]`,
/// effects `NO_SCHEDULE` / `NO_EXECUTE` / `PREFER_NO_SCHEDULE`).
pub fn node_taints(taints: &Value) -> Vec<String> {
    let Some(list) = taints.as_array() else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|t| {
            let key = t.get("key")?.as_str()?;
            let effect = match t.get("effect")?.as_str()? {
                "NO_SCHEDULE" => "NoSchedule",
                "NO_EXECUTE" => "NoExecute",
                "PREFER_NO_SCHEDULE" => "PreferNoSchedule",
                _ => return None,
            };
            Some(match t.get("value").and_then(Value::as_str) {
                Some(v) if !v.is_empty() => format!("{key}={v}:{effect}"),
                _ => format!("{key}:{effect}"),
            })
        })
        .collect()
}

/// Docker-safe fragment of a name: lowercase alphanumerics and `-`.
pub fn sanitize(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    out.trim_matches('-').chars().take(40).collect()
}

/// A short stable id for a cluster ARN, used in container and network names
/// so a same-name cluster in another account or region never collides.
pub fn short_id(arn: &str) -> String {
    let digest = Sha256::digest(arn.as_bytes());
    digest[..5].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn image_follows_the_cluster_minor_version() {
        assert_eq!(
            image_for_version("1.31", None).as_deref(),
            Some("rancher/k3s:v1.31.14-k3s1")
        );
        assert_eq!(
            image_for_version("1.34.2", None).as_deref(),
            Some("rancher/k3s:v1.34.13-k3s1")
        );
        assert_eq!(image_for_version("1.20", None), None);
        assert_eq!(
            image_for_version("1.20", Some("mirror/k3s:x")).as_deref(),
            Some("mirror/k3s:x")
        );
        assert_eq!(
            image_for_version("1.31", Some("  ")).as_deref(),
            Some("rancher/k3s:v1.31.14-k3s1")
        );
    }

    #[test]
    fn every_catalog_version_has_an_image() {
        for v in ["1.28", "1.29", "1.30", "1.31", "1.32", "1.33", "1.34"] {
            assert!(image_for_version(v, None).is_some(), "{v}");
        }
    }

    #[test]
    fn server_runs_without_a_node_and_trusts_the_webhook() {
        let args = server_args(&["127.0.0.1".into()], Some("10.100.0.0/16"));
        assert_eq!(args[0], "server");
        assert!(args.contains(&"--disable-agent".to_string()));
        assert!(args.contains(&"--tls-san=127.0.0.1".to_string()));
        assert!(args.contains(&"--service-cidr=10.100.0.0/16".to_string()));
        assert!(args.contains(&"--cluster-dns=10.100.0.10".to_string()));
        assert!(args.iter().any(|a| a.ends_with(AUTHN_WEBHOOK_PATH)));
        assert!(args
            .iter()
            .any(|a| a == "--kube-apiserver-arg=authentication-token-webhook-version=v1"));
    }

    #[test]
    fn cluster_dns_is_the_dot_ten_address() {
        assert_eq!(
            cluster_dns_ip("172.20.0.0/16").as_deref(),
            Some("172.20.0.10")
        );
        assert_eq!(cluster_dns_ip("bogus"), None);
    }

    #[test]
    fn node_names_look_like_ec2_private_dns() {
        let a = node_name("us-east-1", "arn:ng", 0);
        assert!(
            a.starts_with("ip-10-0-") && a.ends_with(".ec2.internal"),
            "{a}"
        );
        let b = node_name("eu-west-1", "arn:ng", 0);
        assert!(b.ends_with(".eu-west-1.compute.internal"), "{b}");
        assert_eq!(a, node_name("us-east-1", "arn:ng", 0));
        assert_ne!(a, node_name("us-east-1", "arn:ng", 1));
    }

    #[test]
    fn labels_carry_eks_and_user_keys() {
        let labels = node_labels(
            "workers",
            "ON_DEMAND",
            "m5.large",
            "us-east-1",
            Some("us-east-1a"),
            &json!({"team": "a"}),
        );
        assert_eq!(labels["eks.amazonaws.com/nodegroup"], "workers");
        assert_eq!(labels["eks.amazonaws.com/capacityType"], "ON_DEMAND");
        assert_eq!(labels["node.kubernetes.io/instance-type"], "m5.large");
        assert_eq!(labels["topology.kubernetes.io/zone"], "us-east-1a");
        assert_eq!(labels["team"], "a");
    }

    #[test]
    fn taints_map_eks_effects() {
        let taints = node_taints(&json!([
            {"key": "gpu", "value": "true", "effect": "NO_SCHEDULE"},
            {"key": "spot", "effect": "PREFER_NO_SCHEDULE"},
            {"key": "x", "effect": "BOGUS"}
        ]));
        assert_eq!(taints, vec!["gpu=true:NoSchedule", "spot:PreferNoSchedule"]);
    }

    #[test]
    fn agent_args_register_labels_and_taints() {
        let node = NodeSpec {
            name: "ip-10-0-1-2.ec2.internal".into(),
            labels: BTreeMap::from([("a".to_string(), "b".to_string())]),
            taints: vec!["k=v:NoSchedule".into()],
        };
        assert_eq!(
            agent_args(&node),
            vec![
                "agent",
                "--node-name=ip-10-0-1-2.ec2.internal",
                "--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%,memory.available<50Mi",
                "--node-label=a=b",
                "--node-taint=k=v:NoSchedule"
            ]
        );
    }

    #[test]
    fn webhook_kubeconfig_points_at_fakecloud() {
        let cfg = authn_webhook_kubeconfig("http://h:4566/_fakecloud/eks/authenticate/x");
        assert!(cfg.contains("server: http://h:4566/_fakecloud/eks/authenticate/x"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(&cfg).expect("yaml");
        assert_eq!(parsed["current-context"], "webhook");
    }

    #[test]
    fn sanitize_and_short_id() {
        assert_eq!(sanitize("My_Cluster.1"), "my-cluster-1");
        assert_eq!(short_id("a").len(), 10);
        assert_ne!(short_id("a"), short_id("b"));
    }
}
