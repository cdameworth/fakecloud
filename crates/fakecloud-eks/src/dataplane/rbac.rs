//! EKS access policies as Kubernetes RBAC.
//!
//! EKS grants an access entry's associated access policies inside its own
//! authorizer. A k3s API server has no such authorizer, so fakecloud gives
//! each entry with policies its own group at sign-in
//! ([`super::auth::access_entry_group`]) and binds that group to the
//! Kubernetes role each policy corresponds to, cluster-wide or in the
//! policy's namespaces.

use std::collections::BTreeSet;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::auth::{access_entry_group, EntryView};

/// Label on every binding fakecloud manages, so stale ones can be pruned.
pub const MANAGED_LABEL: &str = "eks.fakecloud.dev/access-policy";

/// The ClusterRole for `AmazonEKSAdminViewPolicy` (read everything, Secrets
/// included), which has no built-in Kubernetes counterpart.
pub const ADMIN_VIEW_ROLE: &str = "fakecloud:eks-admin-view";

/// The Kubernetes ClusterRole an EKS access policy grants. `None` for
/// policies fakecloud does not map (they grant nothing).
pub fn cluster_role_for(policy_arn: &str) -> Option<&'static str> {
    let name = policy_arn.rsplit('/').next()?;
    Some(match name {
        "AmazonEKSClusterAdminPolicy" => "cluster-admin",
        "AmazonEKSAdminPolicy" => "admin",
        "AmazonEKSEditPolicy" => "edit",
        "AmazonEKSViewPolicy" => "view",
        "AmazonEKSAdminViewPolicy" => ADMIN_VIEW_ROLE,
        _ => return None,
    })
}

/// Namespaces an access scope covers, expanding `prefix*` wildcards against
/// `existing`. `None` for a cluster-wide scope.
pub fn scope_namespaces(scope: &Value, existing: &[String]) -> Option<BTreeSet<String>> {
    if scope.get("type").and_then(Value::as_str) != Some("namespace") {
        return None;
    }
    let mut out = BTreeSet::new();
    for ns in scope
        .get("namespaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        match ns.strip_suffix('*') {
            Some(prefix) => out.extend(existing.iter().filter(|e| e.starts_with(prefix)).cloned()),
            None => {
                out.insert(ns.to_string());
            }
        }
    }
    Some(out)
}

/// True when any policy scope uses a namespace wildcard (so the bindings
/// depend on which namespaces exist).
pub fn has_wildcards(entries: &[EntryView]) -> bool {
    entries.iter().flat_map(|e| &e.policies).any(|(_, scope)| {
        scope
            .get("namespaces")
            .and_then(Value::as_array)
            .is_some_and(|ns| {
                ns.iter()
                    .filter_map(Value::as_str)
                    .any(|n| n.ends_with('*'))
            })
    })
}

/// The RBAC objects the access entries' policies call for, as a Kubernetes
/// `List` for `kubectl apply`. Namespaced bindings are only emitted for
/// namespaces in `existing` (a binding in a missing namespace would fail the
/// whole apply); a later sign-in picks up namespaces created afterwards.
pub fn desired_bindings(entries: &[EntryView], existing: &[String]) -> Vec<Value> {
    let mut items = vec![json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": ADMIN_VIEW_ROLE, "labels": {MANAGED_LABEL: "true"}},
        "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["get", "list", "watch"]}]
    })];
    let existing_set: BTreeSet<&String> = existing.iter().collect();
    for entry in entries.iter().filter(|e| e.type_ == "STANDARD") {
        let group = access_entry_group(&entry.principal_arn);
        for (policy, scope) in &entry.policies {
            let Some(role) = cluster_role_for(policy) else {
                continue;
            };
            let subjects = json!([{
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Group",
                "name": group,
            }]);
            let role_ref = json!({
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": role,
            });
            let name = binding_name(&entry.principal_arn, policy);
            match scope_namespaces(scope, existing) {
                None => items.push(json!({
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRoleBinding",
                    "metadata": {"name": name, "labels": {MANAGED_LABEL: "true"}},
                    "roleRef": role_ref,
                    "subjects": subjects,
                })),
                Some(namespaces) => {
                    for ns in namespaces.iter().filter(|n| existing_set.contains(n)) {
                        items.push(json!({
                            "apiVersion": "rbac.authorization.k8s.io/v1",
                            "kind": "RoleBinding",
                            "metadata": {
                                "name": name,
                                "namespace": ns,
                                "labels": {MANAGED_LABEL: "true"},
                            },
                            "roleRef": role_ref,
                            "subjects": subjects,
                        }));
                    }
                }
            }
        }
    }
    items
}

/// `kind/namespace/name` keys of objects, to diff against what exists.
pub fn object_keys(items: &[Value]) -> BTreeSet<String> {
    items
        .iter()
        .map(|o| {
            format!(
                "{}/{}/{}",
                o["kind"].as_str().unwrap_or(""),
                o["metadata"]["namespace"].as_str().unwrap_or(""),
                o["metadata"]["name"].as_str().unwrap_or("")
            )
        })
        .collect()
}

/// Fingerprint of the desired objects, to skip re-applying an unchanged set.
pub fn fingerprint(items: &[Value]) -> String {
    let digest = Sha256::digest(serde_json::to_vec(items).unwrap_or_default());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn binding_name(principal_arn: &str, policy_arn: &str) -> String {
    let digest = Sha256::digest(format!("{principal_arn}|{policy_arn}").as_bytes());
    let short: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    let policy = policy_arn
        .rsplit('/')
        .next()
        .unwrap_or("policy")
        .trim_start_matches("AmazonEKS")
        .trim_end_matches("Policy")
        .to_ascii_lowercase();
    format!("fakecloud-eks-{policy}-{short}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(policies: Vec<(&str, Value)>) -> EntryView {
        EntryView {
            principal_arn: "arn:aws:iam::1:role/dev".into(),
            username: "u".into(),
            kubernetes_groups: vec![],
            type_: "STANDARD".into(),
            policies: policies
                .into_iter()
                .map(|(p, s)| (p.to_string(), s))
                .collect(),
        }
    }

    const VIEW: &str = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
    const EDIT: &str = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy";

    #[test]
    fn policies_map_to_kubernetes_roles() {
        assert_eq!(cluster_role_for(VIEW), Some("view"));
        assert_eq!(
            cluster_role_for("arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"),
            Some("cluster-admin")
        );
        assert_eq!(
            cluster_role_for("arn:aws:eks::aws:cluster-access-policy/Other"),
            None
        );
    }

    #[test]
    fn cluster_scope_is_a_cluster_role_binding() {
        let items = desired_bindings(&[entry(vec![(VIEW, json!({"type": "cluster"}))])], &[]);
        let crb: Vec<_> = items
            .iter()
            .filter(|o| o["kind"] == "ClusterRoleBinding")
            .collect();
        assert_eq!(crb.len(), 1);
        assert_eq!(crb[0]["roleRef"]["name"], "view");
        assert_eq!(
            crb[0]["subjects"][0]["name"],
            access_entry_group("arn:aws:iam::1:role/dev")
        );
    }

    #[test]
    fn namespace_scope_binds_existing_namespaces_and_wildcards() {
        let existing = vec!["dev-a".to_string(), "dev-b".to_string(), "prod".to_string()];
        let e = entry(vec![(
            EDIT,
            json!({"type": "namespace", "namespaces": ["dev-*", "prod", "missing"]}),
        )]);
        assert!(has_wildcards(std::slice::from_ref(&e)));
        let items = desired_bindings(&[e], &existing);
        let ns: BTreeSet<_> = items
            .iter()
            .filter(|o| o["kind"] == "RoleBinding")
            .map(|o| o["metadata"]["namespace"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            ns,
            BTreeSet::from(["dev-a".into(), "dev-b".into(), "prod".into()])
        );
    }

    #[test]
    fn fingerprint_tracks_changes() {
        let a = desired_bindings(&[entry(vec![(VIEW, json!({"type": "cluster"}))])], &[]);
        let b = desired_bindings(&[entry(vec![(EDIT, json!({"type": "cluster"}))])], &[]);
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(object_keys(&a).len(), 2);
    }
}
