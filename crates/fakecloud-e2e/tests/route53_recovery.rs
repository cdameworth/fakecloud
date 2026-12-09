//! End-to-end tests for Route 53 Application Recovery Controller routing
//! control, driven through the real `aws-sdk-route53recoverycontrolconfig` and
//! `aws-sdk-route53recoverycluster` clients against a live fakecloud server.
//!
//! Covers the control plane (cluster -> control panel -> routing controls ->
//! safety rules, tags), the cluster data plane reached through the endpoint the
//! cluster advertises, safety-rule enforcement and override, and the Route 53
//! integration: a `RECOVERY_CONTROL` health check follows its routing control,
//! so flipping routing controls fails a DNS failover record set over.

use aws_sdk_route53::types::{
    Change, ChangeAction, ChangeBatch, HealthCheckConfig, HealthCheckType, ResourceRecord,
    ResourceRecordSet, ResourceRecordSetFailover, RrType,
};
use aws_sdk_route53recoverycluster::error::ProvideErrorMetadata;
use aws_sdk_route53recoverycluster::types::{RoutingControlState, UpdateRoutingControlStateEntry};
use aws_sdk_route53recoverycontrolconfig::types::{NewAssertionRule, RuleConfig, RuleType, Status};
use fakecloud_testkit::TestServer;

struct Topology {
    cluster_arn: String,
    control_panel_arn: String,
    east: String,
    west: String,
    endpoint: String,
}

async fn control_client(server: &TestServer) -> aws_sdk_route53recoverycontrolconfig::Client {
    aws_sdk_route53recoverycontrolconfig::Client::new(&server.aws_config_in("us-west-2").await)
}

/// A data-plane client pointed at one of the cluster's advertised endpoints,
/// the way real applications are configured.
async fn cluster_client(
    server: &TestServer,
    endpoint: &str,
    region: &str,
) -> aws_sdk_route53recoverycluster::Client {
    let base = server.aws_config_in(region).await;
    let conf = aws_sdk_route53recoverycluster::config::Builder::from(&base)
        .endpoint_url(endpoint)
        .build();
    aws_sdk_route53recoverycluster::Client::from_conf(conf)
}

async fn build_topology(arc: &aws_sdk_route53recoverycontrolconfig::Client) -> Topology {
    let cluster = arc
        .create_cluster()
        .cluster_name("prod-cluster")
        .client_token("cluster-token-1")
        .tags("env", "prod")
        .send()
        .await
        .expect("create cluster");
    let cluster = cluster.cluster().expect("cluster");
    let cluster_arn = cluster.cluster_arn().unwrap().to_string();
    assert_eq!(cluster.status(), Some(&Status::Pending));
    assert_eq!(cluster.cluster_endpoints().len(), 5);
    let endpoint = cluster.cluster_endpoints()[0]
        .endpoint()
        .unwrap()
        .to_string();
    assert!(endpoint.ends_with("/v1"), "{endpoint}");

    // Creation settles to DEPLOYED, as a real cluster does after a while.
    let described = arc
        .describe_cluster()
        .cluster_arn(&cluster_arn)
        .send()
        .await
        .expect("describe cluster");
    assert_eq!(
        described.cluster().unwrap().status(),
        Some(&Status::Deployed)
    );

    let cp = arc
        .create_control_panel()
        .cluster_arn(&cluster_arn)
        .control_panel_name("cells")
        .send()
        .await
        .expect("create control panel");
    let control_panel_arn = cp
        .control_panel()
        .unwrap()
        .control_panel_arn()
        .unwrap()
        .to_string();

    let mut arns = Vec::new();
    for name in ["cell-east", "cell-west"] {
        let rc = arc
            .create_routing_control()
            .cluster_arn(&cluster_arn)
            .control_panel_arn(&control_panel_arn)
            .routing_control_name(name)
            .send()
            .await
            .expect("create routing control");
        arns.push(
            rc.routing_control()
                .unwrap()
                .routing_control_arn()
                .unwrap()
                .to_string(),
        );
    }
    Topology {
        cluster_arn,
        control_panel_arn,
        east: arns[0].clone(),
        west: arns[1].clone(),
        endpoint,
    }
}

#[tokio::test]
async fn control_plane_crud_and_tags() {
    let server = TestServer::start().await;
    let arc = control_client(&server).await;
    let t = build_topology(&arc).await;

    // The same client token returns the same cluster.
    let again = arc
        .create_cluster()
        .cluster_name("prod-cluster")
        .client_token("cluster-token-1")
        .send()
        .await
        .unwrap();
    assert_eq!(
        again.cluster().unwrap().cluster_arn(),
        Some(t.cluster_arn.as_str())
    );
    assert_eq!(
        arc.list_clusters().send().await.unwrap().clusters().len(),
        1
    );

    // The cluster's default panel plus ours.
    let panels = arc
        .list_control_panels()
        .cluster_arn(&t.cluster_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(panels.control_panels().len(), 2);
    let ours = panels
        .control_panels()
        .iter()
        .find(|p| p.control_panel_arn() == Some(t.control_panel_arn.as_str()))
        .unwrap();
    assert_eq!(ours.routing_control_count(), Some(2));
    assert_eq!(ours.default_control_panel(), Some(false));

    let rcs = arc
        .list_routing_controls()
        .control_panel_arn(&t.control_panel_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(rcs.routing_controls().len(), 2);

    let renamed = arc
        .update_routing_control()
        .routing_control_arn(&t.east)
        .routing_control_name("cell-east-1")
        .send()
        .await
        .unwrap();
    assert_eq!(
        renamed.routing_control().unwrap().name(),
        Some("cell-east-1")
    );

    arc.tag_resource()
        .resource_arn(&t.control_panel_arn)
        .tags("team", "sre")
        .send()
        .await
        .unwrap();
    let tags = arc
        .list_tags_for_resource()
        .resource_arn(&t.cluster_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(
        tags.tags().unwrap().get("env").map(String::as_str),
        Some("prod")
    );
    arc.untag_resource()
        .resource_arn(&t.control_panel_arn)
        .tag_keys("team")
        .send()
        .await
        .unwrap();
    let tags = arc
        .list_tags_for_resource()
        .resource_arn(&t.control_panel_arn)
        .send()
        .await
        .unwrap();
    assert!(tags.tags().unwrap().is_empty());

    // Deletes must go bottom-up.
    let err = arc
        .delete_cluster()
        .cluster_arn(&t.cluster_arn)
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        aws_sdk_route53recoverycontrolconfig::error::ProvideErrorMetadata::code(&err),
        Some("ConflictException")
    );
    for rc in [&t.east, &t.west] {
        arc.delete_routing_control()
            .routing_control_arn(rc)
            .send()
            .await
            .unwrap();
    }
    arc.delete_control_panel()
        .control_panel_arn(&t.control_panel_arn)
        .send()
        .await
        .unwrap();
    arc.delete_cluster()
        .cluster_arn(&t.cluster_arn)
        .send()
        .await
        .unwrap();
    let err = arc
        .describe_cluster()
        .cluster_arn(&t.cluster_arn)
        .send()
        .await
        .unwrap_err();
    assert!(err.into_service_error().is_resource_not_found_exception());
}

#[tokio::test]
async fn data_plane_enforces_safety_rules() {
    let server = TestServer::start().await;
    let arc = control_client(&server).await;
    let t = build_topology(&arc).await;
    // Real clients rotate across the cluster's regional endpoints.
    let data = cluster_client(&server, &t.endpoint, "us-east-1").await;

    let state = data
        .get_routing_control_state()
        .routing_control_arn(&t.east)
        .send()
        .await
        .expect("get state");
    assert_eq!(state.routing_control_state(), &RoutingControlState::Off);
    assert_eq!(state.routing_control_name(), Some("cell-east"));

    data.update_routing_control_state()
        .routing_control_arn(&t.east)
        .routing_control_state(RoutingControlState::On)
        .send()
        .await
        .expect("turn east on");

    let rule = arc
        .create_safety_rule()
        .assertion_rule(
            NewAssertionRule::builder()
                .asserted_controls(&t.east)
                .asserted_controls(&t.west)
                .control_panel_arn(&t.control_panel_arn)
                .name("at-least-one-cell")
                .rule_config(
                    RuleConfig::builder()
                        .inverted(false)
                        .threshold(1)
                        .r#type(RuleType::Atleast)
                        .build(),
                )
                .wait_period_ms(5000)
                .build(),
        )
        .send()
        .await
        .expect("create safety rule");
    let rule_arn = rule
        .assertion_rule()
        .unwrap()
        .safety_rule_arn()
        .unwrap()
        .to_string();

    // Turning off the only On cell is blocked by the rule.
    let err = data
        .update_routing_control_state()
        .routing_control_arn(&t.east)
        .routing_control_state(RoutingControlState::Off)
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("ConflictException"));
    assert!(err.message().unwrap_or_default().contains(&rule_arn));

    // Failing over in one batch keeps a cell On, so it is allowed.
    data.update_routing_control_states()
        .update_routing_control_state_entries(
            UpdateRoutingControlStateEntry::builder()
                .routing_control_arn(&t.east)
                .routing_control_state(RoutingControlState::Off)
                .build()
                .unwrap(),
        )
        .update_routing_control_state_entries(
            UpdateRoutingControlStateEntry::builder()
                .routing_control_arn(&t.west)
                .routing_control_state(RoutingControlState::On)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .expect("fail over east -> west");

    let listed = data
        .list_routing_controls()
        .control_panel_arn(&t.control_panel_arn)
        .send()
        .await
        .unwrap();
    let states: Vec<(String, RoutingControlState)> = listed
        .routing_controls()
        .iter()
        .map(|rc| {
            (
                rc.routing_control_name().unwrap().to_string(),
                rc.routing_control_state().unwrap().clone(),
            )
        })
        .collect();
    assert!(states.contains(&("cell-east".to_string(), RoutingControlState::Off)));
    assert!(states.contains(&("cell-west".to_string(), RoutingControlState::On)));

    // Break glass: override the rule to turn every cell off.
    data.update_routing_control_state()
        .routing_control_arn(&t.west)
        .routing_control_state(RoutingControlState::Off)
        .safety_rules_to_override(&rule_arn)
        .send()
        .await
        .expect("override safety rule");

    let rules = arc
        .list_safety_rules()
        .control_panel_arn(&t.control_panel_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(rules.safety_rules().len(), 1);
    assert!(rules.safety_rules()[0].assertion().is_some());

    let missing = data
        .get_routing_control_state()
        .routing_control_arn(format!(
            "{}/routingcontrol/0000000000000000",
            t.control_panel_arn
        ))
        .send()
        .await
        .unwrap_err();
    assert!(missing
        .into_service_error()
        .is_resource_not_found_exception());
}

#[tokio::test]
async fn routing_controls_drive_route53_failover() {
    let server = TestServer::start().await;
    let arc = control_client(&server).await;
    let t = build_topology(&arc).await;
    let data = cluster_client(&server, &t.endpoint, "us-west-2").await;
    let r53 = aws_sdk_route53::Client::new(&server.aws_config().await);

    let mut health_checks = Vec::new();
    for (i, rc) in [&t.east, &t.west].iter().enumerate() {
        let hc = r53
            .create_health_check()
            .caller_reference(format!("arc-hc-{i}"))
            .health_check_config(
                HealthCheckConfig::builder()
                    .r#type(HealthCheckType::RecoveryControl)
                    .routing_control_arn(rc.as_str())
                    .build()
                    .unwrap(),
            )
            .send()
            .await
            .expect("create RECOVERY_CONTROL health check");
        health_checks.push(hc.health_check().unwrap().id().to_string());
    }

    let associated = arc
        .list_associated_route53_health_checks()
        .routing_control_arn(&t.east)
        .send()
        .await
        .unwrap();
    assert_eq!(associated.health_check_ids(), &[health_checks[0].clone()]);

    let zone = r53
        .create_hosted_zone()
        .name("app.example.com")
        .caller_reference("arc-zone")
        .send()
        .await
        .unwrap();
    let zone_id = zone.hosted_zone().unwrap().id().to_string();
    let record = |set_id: &str, role: ResourceRecordSetFailover, ip: &str, hc: &str| {
        Change::builder()
            .action(ChangeAction::Upsert)
            .resource_record_set(
                ResourceRecordSet::builder()
                    .name("api.app.example.com.")
                    .r#type(RrType::A)
                    .ttl(60)
                    .set_identifier(set_id)
                    .failover(role)
                    .health_check_id(hc)
                    .resource_records(ResourceRecord::builder().value(ip).build().unwrap())
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap()
    };
    r53.change_resource_record_sets()
        .hosted_zone_id(&zone_id)
        .change_batch(
            ChangeBatch::builder()
                .changes(record(
                    "east",
                    ResourceRecordSetFailover::Primary,
                    "198.51.100.1",
                    &health_checks[0],
                ))
                .changes(record(
                    "west",
                    ResourceRecordSetFailover::Secondary,
                    "198.51.100.2",
                    &health_checks[1],
                ))
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let short_zone = zone_id.trim_start_matches("/hostedzone/").to_string();
    let answer = || async {
        r53.test_dns_answer()
            .hosted_zone_id(&short_zone)
            .record_name("api.app.example.com")
            .record_type(RrType::A)
            .send()
            .await
            .unwrap()
            .record_data()
            .to_vec()
    };
    let hc_status = |id: String| {
        let r53 = r53.clone();
        async move {
            let out = r53
                .get_health_check_status()
                .health_check_id(id)
                .send()
                .await
                .unwrap();
            out.health_check_observations()[0]
                .status_report()
                .unwrap()
                .status()
                .unwrap()
                .to_string()
        }
    };

    // East On: the primary answers and its health check is healthy.
    data.update_routing_control_state()
        .routing_control_arn(&t.east)
        .routing_control_state(RoutingControlState::On)
        .send()
        .await
        .unwrap();
    assert!(hc_status(health_checks[0].clone())
        .await
        .starts_with("Success"));
    assert!(hc_status(health_checks[1].clone())
        .await
        .starts_with("Failure"));
    assert_eq!(answer().await, vec!["198.51.100.1".to_string()]);

    // Flip traffic to west: DNS fails over to the secondary.
    data.update_routing_control_states()
        .update_routing_control_state_entries(
            UpdateRoutingControlStateEntry::builder()
                .routing_control_arn(&t.east)
                .routing_control_state(RoutingControlState::Off)
                .build()
                .unwrap(),
        )
        .update_routing_control_state_entries(
            UpdateRoutingControlStateEntry::builder()
                .routing_control_arn(&t.west)
                .routing_control_state(RoutingControlState::On)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert!(hc_status(health_checks[0].clone())
        .await
        .starts_with("Failure"));
    assert_eq!(answer().await, vec!["198.51.100.2".to_string()]);
}
