//! ARC Region switch E2E.
//!
//! Drives the ARC Region switch control plane and its plan-execution engine
//! against a spawned fakecloud server via the AWS Rust SDK, which speaks the
//! real rpcv2Cbor wire format (`/service/ArcRegionSwitch/operation/<Op>`):
//!
//!   CreatePlan (ManualApproval + Route53HealthCheck steps)
//!     -> GetPlan / ListPlans / GetPlanInRegion / UpdatePlan (version bump)
//!     -> GetPlanEvaluationStatus
//!     -> ListRoute53HealthChecks (primary healthy, standby unhealthy)
//!     -> StartPlanExecution (activate us-west-2) -> pendingManualApproval
//!     -> ApprovePlanExecutionStep -> completed
//!     -> ListRoute53HealthChecks (traffic flipped to us-west-2)
//!     -> ListPlanExecutionEvents / ListPlanExecutions
//!     -> TagResource / ListTagsForResource / UntagResource
//!     -> DeletePlan

mod helpers;

use std::time::Duration;

use aws_sdk_arcregionswitch::types::{
    Approval, ExecutionAction, ExecutionApprovalConfiguration, ExecutionBlockConfiguration,
    ExecutionBlockType, ExecutionMode, ExecutionState, RecoveryApproach,
    Route53HealthCheckConfiguration, Route53HealthCheckStatus, Step, StepStatus, Workflow,
    WorkflowTargetAction,
};
use aws_sdk_arcregionswitch::Client;
use helpers::TestServer;

const ROLE: &str = "arn:aws:iam::123456789012:role/region-switch";

fn approval_step(name: &str) -> Step {
    Step::builder()
        .name(name)
        .execution_block_type(ExecutionBlockType::ExecutionApproval)
        .execution_block_configuration(ExecutionBlockConfiguration::ExecutionApprovalConfig(
            ExecutionApprovalConfiguration::builder()
                .approval_role(ROLE)
                .timeout_minutes(60)
                .build()
                .unwrap(),
        ))
        .build()
        .unwrap()
}

fn dns_step() -> Step {
    Step::builder()
        .name("flip-dns")
        .execution_block_type(ExecutionBlockType::Route53HealthCheck)
        .execution_block_configuration(ExecutionBlockConfiguration::Route53HealthCheckConfig(
            Route53HealthCheckConfiguration::builder()
                .hosted_zone_id("Z0123456789ABC")
                .record_name("app.example.com")
                .build()
                .unwrap(),
        ))
        .build()
        .unwrap()
}

fn workflow(action: WorkflowTargetAction, region: &str, steps: Vec<Step>) -> Workflow {
    Workflow::builder()
        .workflow_target_action(action)
        .workflow_target_region(region)
        .set_steps(Some(steps))
        .build()
        .unwrap()
}

async fn wait_for_state(client: &Client, arn: &str, id: &str, want: ExecutionState) {
    for _ in 0..100 {
        let exec = client
            .get_plan_execution()
            .plan_arn(arn)
            .execution_id(id)
            .send()
            .await
            .expect("get plan execution");
        if *exec.execution_state() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("execution {id} never reached {want:?}");
}

#[tokio::test]
async fn arc_region_switch_plan_and_execution_lifecycle() {
    let server = TestServer::start().await;
    let client = Client::new(&server.aws_config().await);

    let created = client
        .create_plan()
        .name("checkout")
        .regions("us-east-1")
        .regions("us-west-2")
        .primary_region("us-east-1")
        .recovery_approach(RecoveryApproach::ActivePassive)
        .execution_role(ROLE)
        .recovery_time_objective_minutes(30)
        .workflows(workflow(
            WorkflowTargetAction::Activate,
            "us-west-2",
            vec![approval_step("approve-failover"), dns_step()],
        ))
        .workflows(workflow(
            WorkflowTargetAction::Activate,
            "us-east-1",
            vec![dns_step()],
        ))
        .tags("team", "payments")
        .send()
        .await
        .expect("create plan");
    let plan = created.plan().expect("plan");
    let arn = plan.arn().to_string();
    assert!(arn.starts_with("arn:aws:arc-region-switch::123456789012:plan/checkout:"));
    assert_eq!(plan.version(), Some("1"));
    assert_eq!(plan.primary_region(), Some("us-east-1"));

    // Same name again is rejected.
    let dup = client
        .create_plan()
        .name("checkout")
        .regions("us-east-1")
        .regions("us-west-2")
        .primary_region("us-east-1")
        .recovery_approach(RecoveryApproach::ActivePassive)
        .execution_role(ROLE)
        .workflows(workflow(
            WorkflowTargetAction::Activate,
            "us-west-2",
            vec![dns_step()],
        ))
        .send()
        .await;
    assert!(dup.is_err(), "duplicate plan name must fail");

    let got = client.get_plan().arn(&arn).send().await.expect("get plan");
    assert_eq!(got.plan().unwrap().workflows().len(), 2);

    let listed = client.list_plans().send().await.expect("list plans");
    assert_eq!(listed.plans().len(), 1);
    assert_eq!(listed.plans()[0].arn(), arn);

    let in_region = client
        .get_plan_in_region()
        .arn(&arn)
        .send()
        .await
        .expect("get plan in region");
    assert_eq!(in_region.plan().unwrap().name(), "checkout");

    let updated = client
        .update_plan()
        .arn(&arn)
        .description("checkout failover")
        .execution_role(ROLE)
        .workflows(workflow(
            WorkflowTargetAction::Activate,
            "us-west-2",
            vec![approval_step("approve-failover"), dns_step()],
        ))
        .workflows(workflow(
            WorkflowTargetAction::Activate,
            "us-east-1",
            vec![dns_step()],
        ))
        .send()
        .await
        .expect("update plan");
    assert_eq!(updated.plan().unwrap().version(), Some("2"));
    assert_eq!(
        updated.plan().unwrap().description(),
        Some("checkout failover")
    );

    let eval = client
        .get_plan_evaluation_status()
        .plan_arn(&arn)
        .send()
        .await
        .expect("evaluation status");
    assert_eq!(eval.plan_arn(), arn);
    assert!(eval.evaluation_state().is_some());

    let checks = client
        .list_route53_health_checks()
        .arn(&arn)
        .send()
        .await
        .expect("list health checks");
    assert_eq!(checks.health_checks().len(), 2);
    let status_in = |checks: &[aws_sdk_arcregionswitch::types::Route53HealthCheck], r: &str| {
        checks
            .iter()
            .find(|c| c.region() == r)
            .and_then(|c| c.status().cloned())
            .expect("health check for region")
    };
    assert_eq!(
        status_in(checks.health_checks(), "us-east-1"),
        Route53HealthCheckStatus::Healthy
    );
    assert_eq!(
        status_in(checks.health_checks(), "us-west-2"),
        Route53HealthCheckStatus::Unhealthy
    );

    // Fail over to us-west-2.
    let started = client
        .start_plan_execution()
        .plan_arn(&arn)
        .target_region("us-west-2")
        .action(ExecutionAction::Activate)
        .mode(ExecutionMode::Graceful)
        .comment("game day")
        .send()
        .await
        .expect("start execution");
    let exec_id = started.execution_id().expect("execution id").to_string();
    assert_eq!(started.plan_version(), Some("2"));
    assert_eq!(started.activate_region(), Some("us-west-2"));
    assert_eq!(started.deactivate_region(), Some("us-east-1"));

    // A second run while one is active conflicts.
    let again = client
        .start_plan_execution()
        .plan_arn(&arn)
        .target_region("us-west-2")
        .action(ExecutionAction::Activate)
        .send()
        .await;
    assert!(again.is_err(), "concurrent execution must fail");

    wait_for_state(
        &client,
        &arn,
        &exec_id,
        ExecutionState::PendingManualApproval,
    )
    .await;

    client
        .approve_plan_execution_step()
        .plan_arn(&arn)
        .execution_id(&exec_id)
        .step_name("approve-failover")
        .approval(Approval::Approve)
        .comment("go")
        .send()
        .await
        .expect("approve step");

    wait_for_state(&client, &arn, &exec_id, ExecutionState::Completed).await;

    let exec = client
        .get_plan_execution()
        .plan_arn(&arn)
        .execution_id(&exec_id)
        .send()
        .await
        .expect("get execution");
    // The execution runs from the Region the call was made in.
    assert_eq!(exec.execution_region(), "us-east-1");
    assert!(exec.end_time().is_some());
    assert!(exec.actual_recovery_time().is_some());
    assert!(exec
        .step_states()
        .iter()
        .all(|s| s.status() == Some(&StepStatus::Completed)));

    let checks = client
        .list_route53_health_checks()
        .arn(&arn)
        .send()
        .await
        .expect("list health checks after failover");
    assert_eq!(
        status_in(checks.health_checks(), "us-west-2"),
        Route53HealthCheckStatus::Healthy
    );
    assert_eq!(
        status_in(checks.health_checks(), "us-east-1"),
        Route53HealthCheckStatus::Unhealthy
    );

    let events = client
        .list_plan_execution_events()
        .plan_arn(&arn)
        .execution_id(&exec_id)
        .send()
        .await
        .expect("list events");
    assert!(events.items().len() >= 4);

    let execs = client
        .list_plan_executions()
        .plan_arn(&arn)
        .send()
        .await
        .expect("list executions");
    assert_eq!(execs.items().len(), 1);

    client
        .tag_resource()
        .arn(&arn)
        .tags("env", "prod")
        .send()
        .await
        .expect("tag");
    let tags = client
        .list_tags_for_resource()
        .arn(&arn)
        .send()
        .await
        .expect("list tags");
    let tags = tags.resource_tags().expect("tags");
    assert_eq!(tags.get("team").map(String::as_str), Some("payments"));
    assert_eq!(tags.get("env").map(String::as_str), Some("prod"));
    client
        .untag_resource()
        .arn(&arn)
        .resource_tag_keys("env")
        .send()
        .await
        .expect("untag");

    client
        .delete_plan()
        .arn(&arn)
        .send()
        .await
        .expect("delete plan");
    assert!(client.get_plan().arn(&arn).send().await.is_err());
}
