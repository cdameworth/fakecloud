//! Service-level tests driving both Route 53 ARC services through
//! `AwsService::handle`, the way the server does.

use std::sync::Arc;

use parking_lot::RwLock;
use serde_json::{json, Value};

use fakecloud_core::multi_account::MultiAccountState;
use fakecloud_core::service::{AwsRequest, AwsResponse, AwsService, AwsServiceError};

use crate::*;

const ACCOUNT: &str = "000000000000";

struct Fixture {
    state: SharedRoute53RecoveryState,
    cc: Route53RecoveryControlConfigService,
    cluster: Route53RecoveryClusterService,
}

fn fixture() -> Fixture {
    let state: SharedRoute53RecoveryState = Arc::new(RwLock::new(MultiAccountState::new(
        ACCOUNT,
        "us-west-2",
        "",
    )));
    let (cc, cluster) = Route53Recovery::new(state.clone())
        .with_endpoint("http://localhost:4566")
        .with_health_check_lookup(Arc::new(|_: &str, arn: &str| {
            if arn.contains("routingcontrol") {
                vec!["hc-1".to_string()]
            } else {
                Vec::new()
            }
        }))
        .build();
    Fixture { state, cc, cluster }
}

fn request(method: http::Method, path: &str, query: &str, action: &str, body: Value) -> AwsRequest {
    AwsRequest {
        service: String::new(),
        action: action.to_string(),
        region: "us-west-2".to_string(),
        account_id: ACCOUNT.to_string(),
        request_id: "rid".to_string(),
        headers: http::HeaderMap::new(),
        query_params: std::collections::HashMap::new(),
        body: if body.is_null() {
            bytes::Bytes::new()
        } else {
            bytes::Bytes::from(serde_json::to_vec(&body).unwrap())
        },
        body_stream: parking_lot::Mutex::new(None),
        path_segments: vec![],
        raw_path: path.to_string(),
        raw_query: query.to_string(),
        method,
        is_query_protocol: false,
        access_key_id: None,
        principal: None,
    }
}

fn enc(arn: &str) -> String {
    percent_encoding::utf8_percent_encode(arn, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn body_of(resp: &AwsResponse) -> Value {
    serde_json::from_slice(resp.body.expect_bytes()).unwrap()
}

impl Fixture {
    async fn cc(
        &self,
        method: http::Method,
        path: &str,
        body: Value,
    ) -> Result<Value, AwsServiceError> {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        self.cc
            .handle(request(method, path, query, "", body))
            .await
            .map(|r| body_of(&r))
    }

    async fn data(&self, action: &str, body: Value) -> Result<Value, AwsServiceError> {
        self.cluster
            .handle(request(http::Method::POST, "/v1", "", action, body))
            .await
            .map(|r| body_of(&r))
    }

    /// A deployed cluster with a custom control panel and two routing controls.
    async fn topology(&self) -> (String, String, String, String) {
        use http::Method;
        let cluster = self
            .cc(
                Method::POST,
                "/cluster",
                json!({ "ClusterName": "prod", "Tags": { "env": "prod" } }),
            )
            .await
            .unwrap();
        let cluster_arn = cluster["Cluster"]["ClusterArn"]
            .as_str()
            .unwrap()
            .to_string();
        let cp = self
            .cc(
                Method::POST,
                "/controlpanel",
                json!({ "ClusterArn": cluster_arn, "ControlPanelName": "cells" }),
            )
            .await
            .unwrap();
        let cp_arn = cp["ControlPanel"]["ControlPanelArn"]
            .as_str()
            .unwrap()
            .to_string();
        let mut rcs = Vec::new();
        for name in ["east", "west"] {
            let rc = self
                .cc(
                    Method::POST,
                    "/routingcontrol",
                    json!({
                        "ClusterArn": cluster_arn,
                        "ControlPanelArn": cp_arn,
                        "RoutingControlName": name,
                    }),
                )
                .await
                .unwrap();
            rcs.push(
                rc["RoutingControl"]["RoutingControlArn"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
        (cluster_arn, cp_arn, rcs[0].clone(), rcs[1].clone())
    }
}

#[test]
fn action_lists_match_the_models() {
    let cc: Vec<String> = CONTROL_CONFIG_ACTIONS
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(cc, validate::control_config_model().operation_names());
    let cl: Vec<String> = CLUSTER_ACTIONS.iter().map(|s| s.to_string()).collect();
    assert_eq!(cl, validate::cluster_model().operation_names());
}

#[tokio::test]
async fn cluster_create_deploys_with_default_panel_and_endpoints() {
    use http::Method;
    let f = fixture();
    let out = f
        .cc(Method::POST, "/cluster", json!({ "ClusterName": "prod" }))
        .await
        .unwrap();
    let c = &out["Cluster"];
    assert_eq!(c["Status"], "PENDING");
    assert_eq!(c["NetworkType"], "IPV4");
    assert_eq!(c["Owner"], ACCOUNT);
    assert_eq!(c["ClusterEndpoints"].as_array().unwrap().len(), 5);
    assert_eq!(
        c["ClusterEndpoints"][0]["Endpoint"],
        "http://localhost:4566/v1"
    );
    let arn = c["ClusterArn"].as_str().unwrap();
    assert!(arn.starts_with("arn:aws:route53-recovery-control::000000000000:cluster/"));

    let described = f
        .cc(Method::GET, &format!("/cluster/{}", enc(arn)), Value::Null)
        .await
        .unwrap();
    assert_eq!(described["Cluster"]["Status"], "DEPLOYED");

    let panels = f
        .cc(
            Method::GET,
            &format!("/controlpanels?ClusterArn={}", enc(arn)),
            Value::Null,
        )
        .await
        .unwrap();
    let panels = panels["ControlPanels"].as_array().unwrap();
    assert_eq!(panels.len(), 1);
    assert_eq!(panels[0]["DefaultControlPanel"], true);
    assert_eq!(panels[0]["Name"], "DefaultControlPanel");

    // A routing control with no control panel lands in the default one.
    let rc = f
        .cc(
            Method::POST,
            "/routingcontrol",
            json!({ "ClusterArn": arn, "RoutingControlName": "rc" }),
        )
        .await
        .unwrap();
    assert_eq!(
        rc["RoutingControl"]["ControlPanelArn"],
        panels[0]["ControlPanelArn"]
    );
}

#[tokio::test]
async fn client_token_makes_create_idempotent() {
    use http::Method;
    let f = fixture();
    let body = json!({ "ClusterName": "prod", "ClientToken": "tok" });
    let a = f.cc(Method::POST, "/cluster", body.clone()).await.unwrap();
    let b = f.cc(Method::POST, "/cluster", body).await.unwrap();
    assert_eq!(a["Cluster"]["ClusterArn"], b["Cluster"]["ClusterArn"]);
    let list = f.cc(Method::GET, "/cluster", Value::Null).await.unwrap();
    assert_eq!(list["Clusters"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn validation_and_not_found_errors() {
    use http::Method;
    let f = fixture();
    let err = f.cc(Method::POST, "/cluster", json!({})).await.unwrap_err();
    assert_eq!(err.code(), "ValidationException");
    let err = f
        .cc(
            Method::GET,
            "/cluster/arn:aws:route53-recovery-control::000000000000:cluster/nope",
            Value::Null,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ResourceNotFoundException");
    let err = f
        .cc(Method::GET, "/cluster?MaxResults=0", Value::Null)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ValidationException");
    let err = f
        .data("GetRoutingControlState", json!({ "RoutingControlArn": "arn:aws:route53-recovery-control::000000000000:controlpanel/x/routingcontrol/y" }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ResourceNotFoundException");
    assert!(err.extra_fields().iter().any(|(k, _)| k == "resourceType"));
}

#[tokio::test]
async fn delete_ordering_is_enforced() {
    use http::Method;
    let f = fixture();
    let (cluster, cp, east, west) = f.topology().await;
    let err = f
        .cc(
            Method::DELETE,
            &format!("/cluster/{}", enc(&cluster)),
            Value::Null,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ConflictException");
    let err = f
        .cc(
            Method::DELETE,
            &format!("/controlpanel/{}", enc(&cp)),
            Value::Null,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ConflictException");
    for rc in [&east, &west] {
        f.cc(
            Method::DELETE,
            &format!("/routingcontrol/{}", enc(rc)),
            Value::Null,
        )
        .await
        .unwrap();
    }
    f.cc(
        Method::DELETE,
        &format!("/controlpanel/{}", enc(&cp)),
        Value::Null,
    )
    .await
    .unwrap();
    f.cc(
        Method::DELETE,
        &format!("/cluster/{}", enc(&cluster)),
        Value::Null,
    )
    .await
    .unwrap();
    let guard = f.state.read();
    let d = guard.get(ACCOUNT).unwrap();
    assert!(d.clusters.is_empty());
    assert!(d.control_panels.is_empty());
    assert!(d.tags.is_empty());
}

#[tokio::test]
async fn routing_control_state_round_trips_through_data_plane() {
    use http::Method;
    let f = fixture();
    let (_, cp, east, west) = f.topology().await;
    let got = f
        .data(
            "GetRoutingControlState",
            json!({ "RoutingControlArn": east }),
        )
        .await
        .unwrap();
    assert_eq!(got["RoutingControlState"], "Off");
    assert_eq!(got["RoutingControlName"], "east");

    f.data(
        "UpdateRoutingControlState",
        json!({ "RoutingControlArn": east, "RoutingControlState": "On" }),
    )
    .await
    .unwrap();
    let listed = f
        .data("ListRoutingControls", json!({ "ControlPanelArn": cp }))
        .await
        .unwrap();
    let rcs = listed["RoutingControls"].as_array().unwrap();
    assert_eq!(rcs.len(), 2);
    let east_row = rcs.iter().find(|r| r["RoutingControlArn"] == east).unwrap();
    assert_eq!(east_row["RoutingControlState"], "On");
    assert_eq!(east_row["ControlPanelName"], "cells");
    let west_row = rcs.iter().find(|r| r["RoutingControlArn"] == west).unwrap();
    assert_eq!(west_row["RoutingControlState"], "Off");
    assert_eq!(routing_control_is_on(&f.state, ACCOUNT, &east), Some(true));
    assert_eq!(routing_control_is_on(&f.state, ACCOUNT, &west), Some(false));

    // Paginated through the control plane too.
    let page = f
        .cc(
            Method::GET,
            &format!("/controlpanel/{}/routingcontrols?MaxResults=1", enc(&cp)),
            Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(page["RoutingControls"].as_array().unwrap().len(), 1);
    assert_eq!(page["NextToken"], "1");
}

#[tokio::test]
async fn assertion_rule_blocks_unsafe_change_until_overridden() {
    use http::Method;
    let f = fixture();
    let (_, cp, east, west) = f.topology().await;
    f.data(
        "UpdateRoutingControlState",
        json!({ "RoutingControlArn": east, "RoutingControlState": "On" }),
    )
    .await
    .unwrap();
    let rule = f
        .cc(
            Method::POST,
            "/safetyrule",
            json!({ "AssertionRule": {
                "AssertedControls": [east, west],
                "ControlPanelArn": cp,
                "Name": "at-least-one-cell",
                "RuleConfig": { "Inverted": false, "Threshold": 1, "Type": "ATLEAST" },
                "WaitPeriodMs": 5000
            }}),
        )
        .await
        .unwrap();
    let rule_arn = rule["AssertionRule"]["SafetyRuleArn"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(rule["AssertionRule"]["Status"], "PENDING");

    // Turning off the only On cell would leave none On.
    let err = f
        .data(
            "UpdateRoutingControlState",
            json!({ "RoutingControlArn": east, "RoutingControlState": "Off" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ConflictException");
    assert!(err.message().contains(&rule_arn));

    // Failing over east -> west in one batch keeps the rule satisfied.
    f.data(
        "UpdateRoutingControlStates",
        json!({ "UpdateRoutingControlStateEntries": [
            { "RoutingControlArn": east, "RoutingControlState": "Off" },
            { "RoutingControlArn": west, "RoutingControlState": "On" }
        ]}),
    )
    .await
    .unwrap();

    // Overriding the rule lets the last cell go Off.
    f.data(
        "UpdateRoutingControlState",
        json!({
            "RoutingControlArn": west,
            "RoutingControlState": "Off",
            "SafetyRulesToOverride": [rule_arn]
        }),
    )
    .await
    .unwrap();

    // The rule is listed, described and updated as an assertion rule.
    let listed = f
        .cc(
            Method::GET,
            &format!("/controlpanel/{}/safetyrules", enc(&cp)),
            Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(listed["SafetyRules"][0]["ASSERTION"]["Status"], "DEPLOYED");
    let updated = f
        .cc(
            Method::PUT,
            "/safetyrule",
            json!({ "AssertionRuleUpdate": { "Name": "renamed", "SafetyRuleArn": rule_arn, "WaitPeriodMs": 1000 } }),
        )
        .await
        .unwrap();
    assert_eq!(updated["AssertionRule"]["Name"], "renamed");
    assert_eq!(updated["AssertionRule"]["WaitPeriodMs"], 1000);
    let err = f
        .cc(
            Method::PUT,
            "/safetyrule",
            json!({ "GatingRuleUpdate": { "Name": "x", "SafetyRuleArn": rule_arn, "WaitPeriodMs": 1 } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ValidationException");

    // A routing control in use by a rule cannot be deleted.
    let err = f
        .cc(
            Method::DELETE,
            &format!("/routingcontrol/{}", enc(&east)),
            Value::Null,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ConflictException");
}

#[tokio::test]
async fn gating_rule_requires_gate_and_validates_controls() {
    use http::Method;
    let f = fixture();
    let (cluster, cp, east, west) = f.topology().await;
    let err = f
        .cc(
            Method::POST,
            "/safetyrule",
            json!({ "GatingRule": {
                "GatingControls": [east],
                "TargetControls": ["arn:aws:route53-recovery-control::000000000000:controlpanel/zz/routingcontrol/nope"],
                "ControlPanelArn": cp,
                "Name": "gate",
                "RuleConfig": { "Inverted": false, "Threshold": 0, "Type": "AND" },
                "WaitPeriodMs": 0
            }}),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ValidationException");
    f.cc(
        Method::POST,
        "/safetyrule",
        json!({ "GatingRule": {
            "GatingControls": [east],
            "TargetControls": [west],
            "ControlPanelArn": cp,
            "Name": "gate",
            "RuleConfig": { "Inverted": false, "Threshold": 0, "Type": "AND" },
            "WaitPeriodMs": 0
        }}),
    )
    .await
    .unwrap();
    let err = f
        .data(
            "UpdateRoutingControlState",
            json!({ "RoutingControlArn": west, "RoutingControlState": "On" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ConflictException");
    // Opening the gate and moving the target together is allowed.
    f.data(
        "UpdateRoutingControlStates",
        json!({ "UpdateRoutingControlStateEntries": [
            { "RoutingControlArn": east, "RoutingControlState": "On" },
            { "RoutingControlArn": west, "RoutingControlState": "On" }
        ]}),
    )
    .await
    .unwrap();
    // A control from another control panel cannot join this panel's rule.
    let other = f
        .cc(
            Method::POST,
            "/routingcontrol",
            json!({ "ClusterArn": cluster, "RoutingControlName": "other" }),
        )
        .await
        .unwrap();
    let other = other["RoutingControl"]["RoutingControlArn"]
        .as_str()
        .unwrap();
    let err = f
        .cc(
            Method::POST,
            "/safetyrule",
            json!({ "AssertionRule": {
                "AssertedControls": [east, other],
                "ControlPanelArn": cp,
                "Name": "mixed",
                "RuleConfig": { "Inverted": false, "Threshold": 1, "Type": "ATLEAST" },
                "WaitPeriodMs": 0
            }}),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ValidationException");
}

#[tokio::test]
async fn tags_policy_and_health_checks() {
    use http::Method;
    let f = fixture();
    let (cluster, cp, east, _) = f.topology().await;
    let tags = f
        .cc(
            Method::GET,
            &format!("/tags/{}", enc(&cluster)),
            Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(tags["Tags"]["env"], "prod");
    f.cc(
        Method::POST,
        &format!("/tags/{}", enc(&cp)),
        json!({ "Tags": { "team": "sre", "tier": "1" } }),
    )
    .await
    .unwrap();
    f.cc(
        Method::DELETE,
        &format!("/tags/{}?TagKeys=tier", enc(&cp)),
        Value::Null,
    )
    .await
    .unwrap();
    let tags = f
        .cc(Method::GET, &format!("/tags/{}", enc(&cp)), Value::Null)
        .await
        .unwrap();
    assert_eq!(tags["Tags"], json!({ "team": "sre" }));

    let policy = f
        .cc(
            Method::GET,
            &format!("/resourcePolicy/{}", enc(&cp)),
            Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(policy, json!({}));

    let hcs = f
        .cc(
            Method::GET,
            &format!(
                "/routingcontrol/{}/associatedRoute53HealthChecks",
                enc(&east)
            ),
            Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(hcs["HealthCheckIds"], json!(["hc-1"]));

    // Unencoded ARN path labels resolve too.
    let raw = f
        .cc(
            Method::GET,
            &format!("/controlpanel/{cp}/routingcontrols"),
            Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(raw["RoutingControls"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn updates_rename_resources() {
    use http::Method;
    let f = fixture();
    let (cluster, cp, east, _) = f.topology().await;
    let c = f
        .cc(
            Method::PUT,
            "/cluster",
            json!({ "ClusterArn": cluster, "NetworkType": "DUALSTACK" }),
        )
        .await
        .unwrap();
    assert_eq!(c["Cluster"]["NetworkType"], "DUALSTACK");
    let p = f
        .cc(
            Method::PUT,
            "/controlpanel",
            json!({ "ControlPanelArn": cp, "ControlPanelName": "renamed" }),
        )
        .await
        .unwrap();
    assert_eq!(p["ControlPanel"]["Name"], "renamed");
    assert_eq!(p["ControlPanel"]["RoutingControlCount"], 2);
    let r = f
        .cc(
            Method::PUT,
            "/routingcontrol",
            json!({ "RoutingControlArn": east, "RoutingControlName": "east-1" }),
        )
        .await
        .unwrap();
    assert_eq!(r["RoutingControl"]["Name"], "east-1");
    let got = f
        .data(
            "GetRoutingControlState",
            json!({ "RoutingControlArn": east }),
        )
        .await
        .unwrap();
    assert_eq!(got["RoutingControlName"], "east-1");
}
