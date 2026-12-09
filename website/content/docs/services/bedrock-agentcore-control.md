+++
title = "Amazon Bedrock AgentCore Control"
description = "Amazon Bedrock AgentCore control plane (bedrock-agentcore-control) on fakecloud: all 175 operations (100% conformance). restJson1."
weight = 82
+++

fakecloud implements the **Amazon Bedrock AgentCore control plane**
(`bedrock-agentcore-control`) as a restJson1 service. Requests are signed with
the SigV4 name `bedrock-agentcore`, the same name the AgentCore data plane
uses, so fakecloud routes them by path: control-plane paths go to this service.
All **175 operations** ship with **100% conformance** against AWS's own Smithy
model, backed by account- and region-partitioned state that persists across
restarts in persistent mode.

Point an SDK at fakecloud the usual way, for example:

```sh
export AWS_ENDPOINT_URL_BEDROCK_AGENTCORE_CONTROL=http://localhost:4566
aws bedrock-agentcore-control list-agent-runtimes
```

**Honest gaps.** fakecloud does not host or run agents, so the AgentCore
**data plane** (invoking runtimes, browser and code-interpreter sessions,
memory events and records, workload access tokens, evaluations, payments) is
not implemented; those paths return `UnknownOperationException`. Control-plane
resources never reach a real container, gateway endpoint, Cedar evaluator or
Secrets Manager secret: credential providers report the secret ARN AWS would
create but store no secret, policies are stored but not enforced, and dataset
examples are accepted inline only (an S3 source is rejected).

## What is real

- **Routing and validation.** Every operation is routed from the model's
  `@http` traits. Labels, query parameters and the body are merged and checked
  against the model (required members, lengths, ranges, patterns, enums), and a
  failure returns `ValidationException` with `reason` and `fieldList`.
- **Errors.** A missing resource returns `ResourceNotFoundException`, a
  duplicate name `ConflictException`, each mapped to an error the operation
  declares.
- **Identifiers and ARNs.** IDs and ARNs follow each resource's model pattern,
  for example `myAgent-a1B2c3D4e5` for a runtime and
  `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/myAgent-a1B2c3D4e5`.
- **Idempotency.** A repeated `clientToken` on a create returns the original
  resource.
- **Lifecycles.** Creates that AWS answers with `202` report a transient
  status (`CREATING`, `UPDATING`, `DELETING`); a following `Get` shows the
  settled status (`READY`, `ACTIVE` and so on).
- **Pagination.** Every list honours `maxResults` and `nextToken`.
- **Tags and resource policies.** `TagResource`, `UntagResource`,
  `ListTagsForResource` (50-tag limit) and `Put`/`Get`/`DeleteResourcePolicy`
  work on any resource ARN.

## Resources

- **Agent runtimes and endpoints.** `CreateAgentRuntime` creates version 1 and
  a `DEFAULT` endpoint that follows the latest version on update. Versions are
  listed with `ListAgentRuntimeVersions`; an endpoint must point at an existing
  version, and the `DEFAULT` endpoint cannot be deleted.
- **Gateways, targets, rules and rate limits**, including
  `SynchronizeGatewayTargets` and `BatchPutGatewayRateLimits`.
- **Memories** with semantic, summarization, user-preference, episodic and
  custom strategies; `UpdateMemory` adds, modifies and deletes strategies.
- **Browsers, browser profiles and code interpreters.** The AWS-managed
  `aws.browser.v1` and `aws.codeinterpreter.v1` are present in every region.
- **Identity.** OAuth2, API-key and payment credential providers (secrets are
  never echoed back), workload identities and the `default` token vault with
  its KMS configuration.
- **Evaluation.** Custom evaluators alongside the built-in `Builtin.*`
  evaluators, which cannot be changed or deleted, and online evaluation
  configurations.
- **Policy.** Policy engines, policies and policy generations with their
  assets.
- **Registries and registry records**, with the submit-for-approval flow
  (`DRAFT` to `PENDING_APPROVAL` or `APPROVED`) and status updates.
- **Harnesses and harness endpoints**, configuration bundles and their
  versions, capacity providers, consent portals, datasets with examples and
  versions, payment managers and connectors, and the agent insight store.

## Not implemented

- The AgentCore data plane (`bedrock-agentcore`).
- CloudFormation resource types for AgentCore.
- IAM authorization of AgentCore calls.
