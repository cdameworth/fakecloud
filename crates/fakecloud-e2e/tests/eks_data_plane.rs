//! EKS data-plane E2E: proves a fakecloud EKS cluster is a REAL Kubernetes
//! API, not a formatted-but-dead `*.eks.amazonaws.com` endpoint.
//!
//! With `FAKECLOUD_EKS_DATA_PLANE=1`, CreateCluster starts a k3s server
//! container and reports its address as the cluster endpoint. The test signs
//! in exactly as `aws eks get-token` does (a presigned STS GetCallerIdentity
//! URL in a `k8s-aws-v1.` bearer token), checks that the cluster creator is a
//! cluster admin, that an unmapped IAM user is rejected until an access entry
//! with `AmazonEKSViewPolicy` is associated, and that a managed node group
//! registers real nodes carrying the EKS node labels.
//!
//! The k3s containers are heavy, so the suite runs only when
//! `FAKECLOUD_E2E_EKS_DATA_PLANE=1` and Docker is available. Set
//! `FAKECLOUD_EKS_NODE_IMAGES` to preload images into nodes on hosts that
//! can't pull from a registry.

use std::time::Duration;

use aws_sdk_eks::types::{
    AccessScope, AccessScopeType, AuthenticationMode, CreateAccessConfigRequest,
    NodegroupScalingConfig, NodegroupStatus, VpcConfigRequest,
};
use base64::Engine;
use chrono::Utc;
use fakecloud_testkit::TestServer;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

const ROOT_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const ROOT_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .arg("info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn require_data_plane_or_skip(test: &str) -> bool {
    if std::env::var("FAKECLOUD_E2E_EKS_DATA_PLANE").as_deref() != Ok("1") {
        eprintln!("Skipping {test}: FAKECLOUD_E2E_EKS_DATA_PLANE!=1");
        return false;
    }
    if docker_available() {
        return true;
    }
    if std::env::var("CI").is_ok() {
        panic!("docker is required for {test} when FAKECLOUD_E2E_EKS_DATA_PLANE=1");
    }
    eprintln!("Skipping {test}: docker not available");
    false
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn uri_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The bearer token `aws eks get-token` produces: a presigned STS
/// GetCallerIdentity URL with the cluster name in the signed
/// `x-k8s-aws-id` header.
fn eks_token(cluster: &str, access_key: &str, secret: &str) -> String {
    let host = "sts.us-east-1.amazonaws.com";
    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let date = &amz_date[..8];
    let scope = format!("{date}/us-east-1/sts/aws4_request");
    let mut params = [
        ("Action", "GetCallerIdentity".to_string()),
        ("Version", "2011-06-15".to_string()),
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
        ("X-Amz-Credential", format!("{access_key}/{scope}")),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", "60".to_string()),
        ("X-Amz-SignedHeaders", "host;x-k8s-aws-id".to_string()),
    ];
    params.sort();
    let query = params
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let canonical = format!(
        "GET\n/\n{query}\nhost:{host}\nx-k8s-aws-id:{cluster}\n\nhost;x-k8s-aws-id\nUNSIGNED-PAYLOAD"
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let mut key = format!("AWS4{secret}").into_bytes();
    for part in [date, "us-east-1", "sts", "aws4_request"] {
        key = hmac(&key, part);
    }
    let signature = hex::encode(hmac(&key, &to_sign));
    let url = format!("https://{host}/?{query}&X-Amz-Signature={signature}");
    format!(
        "k8s-aws-v1.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url)
    )
}

struct Kube {
    http: reqwest::Client,
    endpoint: String,
}

impl Kube {
    fn new(endpoint: &str, ca_b64: &str) -> Self {
        let pem = base64::engine::general_purpose::STANDARD
            .decode(ca_b64)
            .expect("CA data is base64");
        let ca = reqwest::Certificate::from_pem(&pem).expect("CA is PEM");
        let http = reqwest::Client::builder()
            .add_root_certificate(ca)
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("client");
        Self {
            http,
            endpoint: endpoint.to_string(),
        }
    }

    async fn get(&self, token: &str, path: &str) -> (u16, Value) {
        let resp = self
            .http
            .get(format!("{}{path}", self.endpoint))
            .bearer_auth(token)
            .send()
            .await
            .expect("kube GET");
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn post(&self, token: &str, path: &str, body: Value) -> (u16, Value) {
        let resp = self
            .http
            .post(format!("{}{path}", self.endpoint))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("kube POST");
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

async fn wait_for<F, Fut, T>(what: &str, deadline: Duration, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let start = std::time::Instant::now();
    loop {
        if let Some(v) = probe().await {
            return v;
        }
        if start.elapsed() > deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

fn eks_containers() -> Vec<String> {
    let out = std::process::Command::new("docker")
        .args(["ps", "-aq", "--filter", "label=fakecloud-eks"])
        .output()
        .expect("docker ps");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn eks_cluster_is_a_real_kubernetes_api() {
    if !require_data_plane_or_skip("eks_cluster_is_a_real_kubernetes_api") {
        return;
    }
    let mut env = vec![("FAKECLOUD_EKS_DATA_PLANE", "1".to_string())];
    if let Ok(images) = std::env::var("FAKECLOUD_EKS_NODE_IMAGES") {
        env.push(("FAKECLOUD_EKS_NODE_IMAGES", images));
    }
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let server = TestServer::start_with_env(&env).await;
    let eks = server.eks_client().await;
    let iam = aws_sdk_iam::Client::new(&server.aws_config().await);
    let name = "dataplane";

    eks.create_cluster()
        .name(name)
        .role_arn("arn:aws:iam::123456789012:role/eks")
        .version("1.34")
        .resources_vpc_config(VpcConfigRequest::builder().subnet_ids("subnet-1").build())
        .access_config(
            CreateAccessConfigRequest::builder()
                .authentication_mode(AuthenticationMode::ApiAndConfigMap)
                .build(),
        )
        .send()
        .await
        .expect("create cluster");

    let cluster = wait_for("cluster ACTIVE", Duration::from_secs(300), || async {
        let c = eks
            .describe_cluster()
            .name(name)
            .send()
            .await
            .ok()?
            .cluster?;
        match c.status()?.as_str() {
            "ACTIVE" => Some(c),
            "FAILED" => panic!("cluster failed: {:?}", c.health()),
            _ => None,
        }
    })
    .await;
    let endpoint = cluster.endpoint().expect("endpoint").to_string();
    assert!(
        !endpoint.contains("eks.amazonaws.com"),
        "endpoint should be the live API server, got {endpoint}"
    );
    let ca = cluster
        .certificate_authority()
        .and_then(|c| c.data())
        .expect("CA data");
    let kube = Kube::new(&endpoint, ca);

    // The cluster creator is a cluster admin.
    let admin = eks_token(name, ROOT_KEY, ROOT_SECRET);
    let (status, review) = kube
        .post(
            &admin,
            "/apis/authentication.k8s.io/v1/selfsubjectreviews",
            serde_json::json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "SelfSubjectReview"
            }),
        )
        .await;
    assert_eq!(status, 201, "{review}");
    let groups = review["status"]["userInfo"]["groups"].to_string();
    assert!(groups.contains("system:masters"), "{review}");
    let (status, _) = kube.get(&admin, "/api/v1/namespaces").await;
    assert_eq!(status, 200);

    // A token that is not a presigned GetCallerIdentity call is rejected.
    // (Binding a token to its cluster rides on its signature, so a token
    // for another cluster is rejected only with --verify-sigv4; the unit
    // tests cover that.)
    let (status, _) = kube.get("k8s-aws-v1.garbage", "/api/v1/namespaces").await;
    assert_eq!(status, 401);

    // An IAM user with no access entry is not a user of the cluster (EKS
    // answers 401, as for a bad token)...
    iam.create_user()
        .user_name("viewer")
        .send()
        .await
        .expect("user");
    let key = iam
        .create_access_key()
        .user_name("viewer")
        .send()
        .await
        .expect("key")
        .access_key
        .expect("access key");
    let viewer = || eks_token(name, key.access_key_id(), key.secret_access_key());
    let (status, _) = kube.get(&viewer(), "/api/v1/namespaces").await;
    assert_eq!(status, 401);

    // ...until an access entry with the view policy is associated.
    let user_arn = "arn:aws:iam::123456789012:user/viewer";
    eks.create_access_entry()
        .cluster_name(name)
        .principal_arn(user_arn)
        .send()
        .await
        .expect("access entry");
    eks.associate_access_policy()
        .cluster_name(name)
        .principal_arn(user_arn)
        .policy_arn("arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy")
        .access_scope(
            AccessScope::builder()
                .r#type(AccessScopeType::Cluster)
                .build(),
        )
        .send()
        .await
        .expect("associate policy");
    wait_for("view access", Duration::from_secs(60), || async {
        let (status, _) = kube.get(&viewer(), "/api/v1/namespaces").await;
        (status == 200).then_some(())
    })
    .await;
    let (status, _) = kube
        .post(
            &viewer(),
            "/api/v1/namespaces/default/configmaps",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "nope"}
            }),
        )
        .await;
    assert_eq!(status, 403, "the view policy must not allow writes");

    // A managed node group registers real nodes with the EKS labels.
    eks.create_nodegroup()
        .cluster_name(name)
        .nodegroup_name("workers")
        .node_role("arn:aws:iam::123456789012:role/node")
        .subnets("subnet-1")
        .instance_types("m5.large")
        .labels("team", "web")
        .scaling_config(
            NodegroupScalingConfig::builder()
                .min_size(1)
                .max_size(2)
                .desired_size(1)
                .build(),
        )
        .send()
        .await
        .expect("node group");
    wait_for("node group ACTIVE", Duration::from_secs(300), || async {
        let ng = eks
            .describe_nodegroup()
            .cluster_name(name)
            .nodegroup_name("workers")
            .send()
            .await
            .ok()?
            .nodegroup?;
        match ng.status()? {
            NodegroupStatus::Active => Some(()),
            NodegroupStatus::CreateFailed | NodegroupStatus::Degraded => {
                panic!("node group failed: {:?}", ng.health())
            }
            _ => None,
        }
    })
    .await;
    let (status, nodes) = kube.get(&admin, "/api/v1/nodes").await;
    assert_eq!(status, 200);
    let items = nodes["items"].as_array().expect("nodes");
    assert_eq!(items.len(), 1, "{nodes}");
    let node = &items[0];
    let labels = &node["metadata"]["labels"];
    assert_eq!(labels["eks.amazonaws.com/nodegroup"], "workers");
    assert_eq!(labels["eks.amazonaws.com/capacityType"], "ON_DEMAND");
    assert_eq!(labels["node.kubernetes.io/instance-type"], "m5.large");
    assert_eq!(labels["team"], "web");
    let node_name = node["metadata"]["name"].as_str().expect("node name");
    assert!(
        node_name.starts_with("ip-10-0-") && node_name.ends_with(".ec2.internal"),
        "{node_name}"
    );

    // Deleting the cluster removes its containers.
    eks.delete_nodegroup()
        .cluster_name(name)
        .nodegroup_name("workers")
        .send()
        .await
        .expect("delete node group");
    eks.delete_cluster()
        .name(name)
        .send()
        .await
        .expect("delete cluster");
    wait_for("containers removed", Duration::from_secs(120), || async {
        eks_containers().is_empty().then_some(())
    })
    .await;
}
