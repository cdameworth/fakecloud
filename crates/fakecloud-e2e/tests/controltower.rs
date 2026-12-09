//! AWS Control Tower E2E: drives the real `aws-sdk-controltower` client
//! against fakecloud, with the organization built through
//! `aws-sdk-organizations`, so the restJson1 wire format and the
//! Organizations side effects of a landing zone are checked together.

mod helpers;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use aws_credential_types::Credentials;
use aws_sdk_controltower::types::{
    EnabledBaselineFilter, EnabledBaselineParameter, EnabledControlFilter,
    LandingZoneOperationStatus, LandingZoneOperationType,
};
use aws_sdk_controltower::Client as CtClient;
use aws_sdk_organizations::types::CreateAccountState;
use aws_sdk_organizations::Client as OrgsClient;
use aws_smithy_types::{Document, Number};
use helpers::TestServer;
use serde_json::{json, Value};

const MGMT_ACCOUNT: &str = "111111111111";
const REGION: &str = "us-east-1";
const CT_BASELINE_ID: &str = "17BSJV3IGJ2QSGA2";

async fn start() -> TestServer {
    TestServer::start_with_env(&[
        ("FAKECLOUD_IAM", "strict"),
        ("FAKECLOUD_VERIFY_SIGV4", "true"),
        // Control Tower and Organizations are pure control plane.
        ("FAKECLOUD_CONTAINER_CLI", "false"),
    ])
    .await
}

async fn config_for(server: &TestServer, account: &str) -> aws_config::SdkConfig {
    let (akid, secret) = server.create_admin(account, "admin").await;
    aws_config::defaults(aws_config::BehaviorVersion::latest())
        .endpoint_url(server.endpoint())
        .region(aws_config::Region::new(REGION))
        .credentials_provider(Credentials::new(akid, secret, None, None, "ct-test"))
        .load()
        .await
}

fn doc(v: &Value) -> Document {
    match v {
        Value::Null => Document::Null,
        Value::Bool(b) => Document::Bool(*b),
        Value::Number(n) => match n.as_u64() {
            Some(u) => Document::Number(Number::PosInt(u)),
            None => Document::Number(Number::Float(n.as_f64().unwrap())),
        },
        Value::String(s) => Document::String(s.clone()),
        Value::Array(a) => Document::Array(a.iter().map(doc).collect()),
        Value::Object(o) => Document::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), doc(v)))
                .collect::<HashMap<_, _>>(),
        ),
    }
}

async fn create_account(orgs: &OrgsClient, name: &str) -> String {
    let created = orgs
        .create_account()
        .email(format!("{}@example.com", name.to_lowercase()))
        .account_name(name)
        .send()
        .await
        .unwrap();
    let request_id = created
        .create_account_status()
        .unwrap()
        .id()
        .unwrap()
        .to_string();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = orgs
            .describe_create_account_status()
            .create_account_request_id(&request_id)
            .send()
            .await
            .unwrap();
        let status = status.create_account_status().unwrap();
        if status.state() == Some(&CreateAccountState::Succeeded) {
            return status.account_id().unwrap().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "CreateAccount {name} did not finish"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

struct Org {
    orgs: OrgsClient,
    ct: CtClient,
    log: String,
    audit: String,
    workload: String,
    root_id: String,
}

/// An all-features organization with log archive, audit and one workload
/// account, plus Control Tower and Organizations clients for the management
/// account.
async fn org(server: &TestServer) -> Org {
    let cfg = config_for(server, MGMT_ACCOUNT).await;
    let orgs = OrgsClient::new(&cfg);
    orgs.create_organization().send().await.unwrap();
    let log = create_account(&orgs, "Log").await;
    let audit = create_account(&orgs, "Audit").await;
    let workload = create_account(&orgs, "Workload").await;
    let roots = orgs.list_roots().send().await.unwrap();
    let root_id = roots.roots()[0].id().unwrap().to_string();
    Org {
        ct: CtClient::new(&cfg),
        orgs,
        log,
        audit,
        workload,
        root_id,
    }
}

fn manifest(org: &Org) -> Value {
    json!({
        "governedRegions": ["us-east-1", "us-west-2"],
        "organizationStructure": {
            "security": {"name": "Security"},
            "sandbox": {"name": "Sandbox"}
        },
        "centralizedLogging": {
            "accountId": org.log,
            "configurations": {"loggingBucket": {"retentionDays": 60}}
        },
        "securityRoles": {"accountId": org.audit},
        "accessManagement": {"enabled": false}
    })
}

async fn ou_named(org: &Org, name: &str) -> (String, String) {
    let ous = org
        .orgs
        .list_organizational_units_for_parent()
        .parent_id(&org.root_id)
        .send()
        .await
        .unwrap();
    let ou = ous
        .organizational_units()
        .iter()
        .find(|o| o.name() == Some(name))
        .unwrap_or_else(|| panic!("OU {name} missing"));
    (ou.id().unwrap().to_string(), ou.arn().unwrap().to_string())
}

async fn parent_of(org: &Org, account: &str) -> String {
    let parents = org
        .orgs
        .list_parents()
        .child_id(account)
        .send()
        .await
        .unwrap();
    parents.parents()[0].id().unwrap().to_string()
}

#[tokio::test]
async fn landing_zone_lifecycle_sets_up_the_organization() {
    let server = start().await;
    let org = org(&server).await;

    let created = org
        .ct
        .create_landing_zone()
        .version("3.3")
        .manifest(doc(&manifest(&org)))
        .tags("team", "platform")
        .send()
        .await
        .unwrap();
    let lz_arn = created.arn().to_string();
    assert!(lz_arn.starts_with(&format!(
        "arn:aws:controltower:{REGION}:{MGMT_ACCOUNT}:landingzone/"
    )));

    let op = org
        .ct
        .get_landing_zone_operation()
        .operation_identifier(created.operation_identifier())
        .send()
        .await
        .unwrap();
    let details = op.operation_details().unwrap();
    assert_eq!(
        details.status(),
        Some(&LandingZoneOperationStatus::Succeeded)
    );
    assert_eq!(
        details.operation_type(),
        Some(&LandingZoneOperationType::Create)
    );

    let got = org
        .ct
        .get_landing_zone()
        .landing_zone_identifier(&lz_arn)
        .send()
        .await
        .unwrap();
    let lz = got.landing_zone().unwrap();
    assert_eq!(lz.version(), "3.3");
    assert_eq!(lz.latest_available_version(), Some("4.0"));
    assert_eq!(lz.status().map(|s| s.as_str()), Some("ACTIVE"));

    let listed = org.ct.list_landing_zones().send().await.unwrap();
    assert_eq!(listed.landing_zones().len(), 1);
    assert_eq!(listed.landing_zones()[0].arn(), Some(lz_arn.as_str()));

    // Organizations side effects: Security and Sandbox OUs under root, the
    // log archive and audit accounts moved into Security, trusted access.
    let (security_id, _) = ou_named(&org, "Security").await;
    ou_named(&org, "Sandbox").await;
    assert_eq!(parent_of(&org, &org.log).await, security_id);
    assert_eq!(parent_of(&org, &org.audit).await, security_id);
    assert_eq!(parent_of(&org, &org.workload).await, org.root_id);
    let access = org
        .orgs
        .list_aws_service_access_for_organization()
        .send()
        .await
        .unwrap();
    assert!(access
        .enabled_service_principals()
        .iter()
        .any(|p| p.service_principal() == Some("controltower.amazonaws.com")));

    // The landing zone's system baselines show up as enabled baselines.
    let baselines = org.ct.list_enabled_baselines().send().await.unwrap();
    let targets: Vec<&str> = baselines
        .enabled_baselines()
        .iter()
        .map(|b| b.target_identifier())
        .collect();
    assert!(
        targets
            .iter()
            .any(|t| t.ends_with(&format!("/{}", org.log))),
        "{targets:?}"
    );
    assert!(
        targets
            .iter()
            .any(|t| t.ends_with(&format!("/{}", org.audit))),
        "{targets:?}"
    );

    let tags = org
        .ct
        .list_tags_for_resource()
        .resource_arn(&lz_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(
        tags.tags().get("team").map(String::as_str),
        Some("platform")
    );

    // Upgrade to 4.0 drops organizationStructure; a downgrade is refused.
    let mut v4 = manifest(&org);
    v4.as_object_mut().unwrap().remove("organizationStructure");
    v4["centralizedLogging"]["enabled"] = json!(true);
    v4["securityRoles"]["enabled"] = json!(true);
    org.ct
        .update_landing_zone()
        .landing_zone_identifier(&lz_arn)
        .version("4.0")
        .manifest(doc(&v4))
        .send()
        .await
        .unwrap();
    let downgrade = org
        .ct
        .update_landing_zone()
        .landing_zone_identifier(&lz_arn)
        .version("3.3")
        .manifest(doc(&manifest(&org)))
        .send()
        .await
        .unwrap_err();
    assert!(downgrade.into_service_error().is_validation_exception());

    org.ct
        .reset_landing_zone()
        .landing_zone_identifier(&lz_arn)
        .send()
        .await
        .unwrap();
    let ops = org.ct.list_landing_zone_operations().send().await.unwrap();
    assert_eq!(ops.landing_zone_operations().len(), 3);

    org.ct
        .delete_landing_zone()
        .landing_zone_identifier(&lz_arn)
        .send()
        .await
        .unwrap();
    assert!(org
        .ct
        .list_landing_zones()
        .send()
        .await
        .unwrap()
        .landing_zones()
        .is_empty());
}

#[tokio::test]
async fn baselines_and_controls_on_an_ou() {
    let server = start().await;
    let org = org(&server).await;
    org.ct
        .create_landing_zone()
        .version("3.3")
        .manifest(doc(&manifest(&org)))
        .send()
        .await
        .unwrap();

    // A Workloads OU with a nested OU and the workload account in it.
    let workloads = org
        .orgs
        .create_organizational_unit()
        .parent_id(&org.root_id)
        .name("Workloads")
        .send()
        .await
        .unwrap();
    let workloads = workloads.organizational_unit().unwrap();
    let (wl_id, wl_arn) = (
        workloads.id().unwrap().to_string(),
        workloads.arn().unwrap().to_string(),
    );
    let nested = org
        .orgs
        .create_organizational_unit()
        .parent_id(&wl_id)
        .name("Prod")
        .send()
        .await
        .unwrap();
    let nested_arn = nested
        .organizational_unit()
        .unwrap()
        .arn()
        .unwrap()
        .to_string();
    org.orgs
        .move_account()
        .account_id(&org.workload)
        .source_parent_id(&org.root_id)
        .destination_parent_id(&wl_id)
        .send()
        .await
        .unwrap();

    let baseline_arn = format!("arn:aws:controltower:{REGION}::baseline/{CT_BASELINE_ID}");
    let got = org
        .ct
        .get_baseline()
        .baseline_identifier(&baseline_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(got.name(), "AWSControlTowerBaseline");

    let enabled = org
        .ct
        .enable_baseline()
        .baseline_identifier(&baseline_arn)
        .baseline_version("4.0")
        .target_identifier(&wl_arn)
        .tags("env", "prod")
        .send()
        .await
        .unwrap();
    let eb_arn = enabled.arn().to_string();
    let op = org
        .ct
        .get_baseline_operation()
        .operation_identifier(enabled.operation_identifier())
        .send()
        .await
        .unwrap();
    assert_eq!(
        op.baseline_operation()
            .unwrap()
            .status()
            .map(|s| s.as_str()),
        Some("SUCCEEDED")
    );

    // Enabling the same baseline on the same target again is refused.
    let dup = org
        .ct
        .enable_baseline()
        .baseline_identifier(&baseline_arn)
        .baseline_version("4.0")
        .target_identifier(&wl_arn)
        .send()
        .await
        .unwrap_err();
    assert!(dup.into_service_error().is_validation_exception());

    let detail = org
        .ct
        .get_enabled_baseline()
        .enabled_baseline_identifier(&eb_arn)
        .send()
        .await
        .unwrap();
    let detail = detail.enabled_baseline_details().unwrap();
    assert_eq!(detail.target_identifier(), wl_arn);
    assert_eq!(detail.baseline_version(), Some("4.0"));

    // The workload account in the OU is a child of the enabled baseline.
    let with_children = org
        .ct
        .list_enabled_baselines()
        .filter(
            EnabledBaselineFilter::builder()
                .parent_identifiers(&eb_arn)
                .build(),
        )
        .include_children(true)
        .send()
        .await
        .unwrap();
    let targets: Vec<&str> = with_children
        .enabled_baselines()
        .iter()
        .map(|b| b.target_identifier())
        .collect();
    assert!(
        targets
            .iter()
            .any(|t| t.ends_with(&format!("/{}", org.workload))),
        "{targets:?}"
    );

    org.ct
        .update_enabled_baseline()
        .enabled_baseline_identifier(&eb_arn)
        .baseline_version("4.0")
        .parameters(
            EnabledBaselineParameter::builder()
                .key("Note")
                .value(Document::String("x".into()))
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    org.ct
        .reset_enabled_baseline()
        .enabled_baseline_identifier(&eb_arn)
        .send()
        .await
        .unwrap();

    // A control on the OU covers its nested OU as a child.
    let control = format!("arn:aws:controltower:{REGION}::control/AWS-GR_RESTRICT_ROOT_USER");
    let ec = org
        .ct
        .enable_control()
        .control_identifier(&control)
        .target_identifier(&wl_arn)
        .send()
        .await
        .unwrap();
    let ec_arn = ec.arn().unwrap().to_string();
    let ec_detail = org
        .ct
        .get_enabled_control()
        .enabled_control_identifier(&ec_arn)
        .send()
        .await
        .unwrap();
    let ec_detail = ec_detail.enabled_control_details().unwrap();
    assert_eq!(ec_detail.control_identifier(), Some(control.as_str()));
    assert_eq!(ec_detail.target_identifier(), Some(wl_arn.as_str()));

    let listed = org
        .ct
        .list_enabled_controls()
        .target_identifier(&wl_arn)
        .send()
        .await
        .unwrap();
    assert_eq!(listed.enabled_controls().len(), 1);
    let with_children = org
        .ct
        .list_enabled_controls()
        .filter(
            EnabledControlFilter::builder()
                .parent_identifiers(&ec_arn)
                .build(),
        )
        .include_children(true)
        .send()
        .await
        .unwrap();
    let child_targets: Vec<&str> = with_children
        .enabled_controls()
        .iter()
        .filter_map(|c| c.target_identifier())
        .collect();
    assert_eq!(child_targets, vec![nested_arn.as_str()]);
    let control_op = org
        .ct
        .get_control_operation()
        .operation_identifier(ec.operation_identifier())
        .send()
        .await
        .unwrap();
    assert_eq!(
        control_op
            .control_operation()
            .unwrap()
            .status()
            .map(|s| s.as_str()),
        Some("SUCCEEDED")
    );
    let control_ops = org.ct.list_control_operations().send().await.unwrap();
    assert_eq!(control_ops.control_operations().len(), 1);

    org.ct
        .disable_control()
        .enabled_control_identifier(&ec_arn)
        .send()
        .await
        .unwrap();
    org.ct
        .disable_baseline()
        .enabled_baseline_identifier(&eb_arn)
        .send()
        .await
        .unwrap();
    let missing = org
        .ct
        .get_enabled_baseline()
        .enabled_baseline_identifier(&eb_arn)
        .send()
        .await
        .unwrap_err();
    assert!(missing
        .into_service_error()
        .is_resource_not_found_exception());
}

#[tokio::test]
async fn member_accounts_and_accounts_without_an_org_are_refused() {
    let server = start().await;

    // No organization at all: the landing zone can't be set up.
    let lonely = CtClient::new(&config_for(&server, "999999999999").await);
    let no_org_manifest = json!({
        "governedRegions": ["us-east-1"],
        "organizationStructure": {"security": {"name": "Security"}},
        "centralizedLogging": {"accountId": "222222222222"},
        "securityRoles": {"accountId": "333333333333"}
    });
    let err = lonely
        .create_landing_zone()
        .version("3.3")
        .manifest(doc(&no_org_manifest))
        .send()
        .await
        .unwrap_err();
    assert!(err.into_service_error().is_validation_exception());

    // A member account of an organization isn't the management account.
    let org = org(&server).await;
    let member = CtClient::new(&config_for(&server, &org.workload).await);
    let err = member
        .create_landing_zone()
        .version("3.3")
        .manifest(doc(&manifest(&org)))
        .send()
        .await
        .unwrap_err();
    assert!(err.into_service_error().is_access_denied_exception());
}
