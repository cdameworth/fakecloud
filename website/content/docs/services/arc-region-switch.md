+++
title = "ARC Region switch"
description = "Amazon Application Recovery Controller (ARC) Region switch on fakecloud: all 22 operations, with plans, plan evaluation, Route 53 health checks, and a plan-execution engine that runs workflows step by step, including manual approvals, Lambda custom actions, child plans, pause, resume, cancel and ungraceful mode."
weight = 82
+++

fakecloud implements **ARC Region switch** (`arc-region-switch`), the part of
Amazon Application Recovery Controller that orchestrates a planned or
unplanned switch of an application between AWS Regions. All **22 operations**
from the AWS Smithy model ship, backed by account-partitioned state that
persists across restarts in persistent mode.

The service speaks both protocols in its model: **Smithy RPC v2 CBOR**
(`POST /service/ArcRegionSwitch/operation/<Op>`, used by the AWS SDK for Rust
and other new SDKs) and **awsJson1.0** (x-amz-target `ArcRegionSwitch.<Op>`,
used by boto3 and the AWS CLI). Responses are rendered in whichever protocol the
request used. Plans are global resources:
`arn:aws:arc-region-switch::<account>:plan/<name>:<suffix>`.

Requests are validated against the model's `required` / `length` / `range` /
`enum` / `pattern` / union constraints before any handler runs, and errors are
drawn from each operation's declared error set (`ValidationException`,
`ResourceNotFoundException`, `ConflictException`, `IllegalArgumentException`,
`IllegalStateException`).

## Supported features

- **Plans** (`CreatePlan`, `GetPlan`, `UpdatePlan`, `DeletePlan`, `ListPlans`,
  `GetPlanInRegion`, `ListPlansInRegion`). A plan holds its Regions, recovery
  approach (`activeActive` or `activePassive` with a `primaryRegion`),
  workflows, execution role, RTO, alarms, triggers and report configuration.
  fakecloud checks what the live service checks on top of the model: distinct
  Regions, a primary Region that is one of the plan's Regions, workflow and
  trigger Regions inside the plan, unique plan names, and an
  `executionBlockType` that matches its configuration. `UpdatePlan` bumps the
  plan `version`. `DeletePlan` is refused with `IllegalStateException` while an
  execution is active. The `InRegion` variants return the plans and health
  checks visible from the Region the request is signed for.
- **Plan evaluation** (`GetPlanEvaluationStatus`). Each plan is evaluated
  against its own configuration and reports `passed` or `actionRequired` with
  warnings for a missing activate (or deactivate, for active/active) workflow
  in a Region, duplicate step names, a child plan that does not exist or points
  at itself, and a trigger alarm that is not associated with the plan.
- **Route 53 health checks** (`ListRoute53HealthChecks`,
  `ListRoute53HealthChecksInRegion`). Every `Route53HealthCheck` step creates one
  health check per Region (or per listed record set). For active/passive plans
  the primary Region starts healthy and the others unhealthy; when an execution
  runs the step, the health checks flip so traffic follows the activated
  Region.
- **Plan executions** (`StartPlanExecution`, `GetPlanExecution`,
  `ListPlanExecutions`, `ListPlanExecutionEvents`, `CancelPlanExecution`,
  `UpdatePlanExecution`, `UpdatePlanExecutionStep`,
  `ApprovePlanExecutionStep`). A background engine runs the chosen workflow
  (Region-specific workflows first, then the generic one for the action),
  walking steps in order and `Parallel` blocks concurrently, and records a
  chained event log (`executionStarted`, `stepStarted`, `stepSucceeded`,
  `executionPaused`, `executionSucceeded`, and the rest of the event types).
  - `ManualApproval` steps wait in `pendingManualApproval` until
    `ApprovePlanExecutionStep` approves (continue) or declines (fail the
    execution).
  - `CustomActionLambda` steps invoke the Region's Lambda function through
    fakecloud Lambda. A failed invocation fails the step and pauses the
    execution (`pausedByFailedStep`); `UpdatePlanExecution` `resume` retries
    it, and `UpdatePlanExecutionStep` `skip` moves past it.
  - `ARCRegionSwitchPlan` steps start a child execution of the referenced plan
    and wait for it, including its manual approvals.
  - `UpdatePlanExecution` supports `pause`, `resume`, `switchToUngraceful` and
    `switchToGraceful`; `CancelPlanExecution` cancels the execution and its
    children. In ungraceful mode, steps whose ungraceful behavior is `skip` are
    skipped.
  - `clientToken` makes `StartPlanExecution` idempotent, a second active
    execution of the same plan is a `ConflictException`, and a finished
    activation reports an ISO-8601 `actualRecoveryTime`.
- **Service quota warnings** (`ListServiceQuotaWarnings`) returns an empty
  list: fakecloud has no service quotas to warn about.
- **Tags** (`TagResource`, `UntagResource`, `ListTagsForResource`), keyed by
  plan ARN.

## Known limitations

- Resource steps (EC2 Auto Scaling, ECS, EKS, Aurora, DocumentDB, Neptune, RDS,
  routing controls, Lambda event source mappings and SSM commands) run through
  the engine and complete, but they do not change the resources they name. Only
  `Route53HealthCheck`, `CustomActionLambda`, `ManualApproval` and child-plan
  steps have real effects.
- Step and approval timeouts are not enforced, and no execution reports are
  written to S3.

## Example

```python
import time
import boto3

arc = boto3.client(
    "arc-region-switch", endpoint_url="http://localhost:4566", region_name="us-east-1"
)
role = "arn:aws:iam::123456789012:role/region-switch"

plan = arc.create_plan(
    name="checkout",
    regions=["us-east-1", "us-west-2"],
    primaryRegion="us-east-1",
    recoveryApproach="activePassive",
    executionRole=role,
    workflows=[
        {
            "workflowTargetAction": "activate",
            "workflowTargetRegion": "us-west-2",
            "steps": [
                {
                    "name": "approve",
                    "executionBlockType": "ManualApproval",
                    "executionBlockConfiguration": {
                        "executionApprovalConfig": {"approvalRole": role}
                    },
                },
                {
                    "name": "flip-dns",
                    "executionBlockType": "Route53HealthCheck",
                    "executionBlockConfiguration": {
                        "route53HealthCheckConfig": {
                            "hostedZoneId": "Z0123456789ABC",
                            "recordName": "app.example.com",
                        }
                    },
                },
            ],
        }
    ],
)["plan"]

run = arc.start_plan_execution(
    planArn=plan["arn"], targetRegion="us-west-2", action="activate"
)
arc.approve_plan_execution_step(
    planArn=plan["arn"],
    executionId=run["executionId"],
    stepName="approve",
    approval="approve",
)
time.sleep(1)
state = arc.get_plan_execution(planArn=plan["arn"], executionId=run["executionId"])
print(state["executionState"])  # completed
```
