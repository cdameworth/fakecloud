+++
title = "Route 53 ARC"
description = "Route 53 Application Recovery Controller routing control on fakecloud: the recovery control config API and the cluster data plane, with safety rules enforced and Route 53 health checks that follow routing controls (100% conformance)."
weight = 82
+++

fakecloud implements the routing control half of **Amazon Route 53 Application
Recovery Controller (ARC)** as two services, matching AWS:

- **`route53-recovery-control-config`** (restJson1, 25 operations): clusters,
  control panels, routing controls, safety rules, tags and resource policies.
- **`route53-recovery-cluster`** (awsJson1_0, target prefix
  `ToggleCustomerAPI`, 4 operations): the data plane that reads and flips
  routing control states.

All **29 operations** pass **100% conformance** against AWS's own Smithy
models. State is account-partitioned and persists across restarts in
persistent mode.

The point of ARC routing control is failover you can trust, so fakecloud runs
it end to end: flipping a routing control through the cluster data plane is
checked against the control panel's safety rules, and a Route 53
`RECOVERY_CONTROL` health check reports healthy exactly while its routing
control is `On`. DNS failover records that use those health checks fail over
when you flip traffic, which you can see through `GetHealthCheckStatus` and
`TestDNSAnswer`.

## Resources

- **Clusters** - `CreateCluster` returns a cluster in `PENDING` that settles to
  `DEPLOYED` on the next read, with five regional `ClusterEndpoints`. Each
  endpoint points back at fakecloud (`<endpoint>/v1`), so a data-plane client
  configured from `DescribeCluster` works without extra setup. Creating a
  cluster also creates its default control panel, as AWS does. `ClientToken`
  makes creation idempotent. `UpdateCluster` changes the network type.
  `DeleteCluster` refuses while the cluster still has routing controls or
  non-default control panels.
- **Control panels** - `CreateControlPanel`, `DescribeControlPanel`,
  `UpdateControlPanel` (rename), `ListControlPanels` (optionally filtered by
  cluster) and `DeleteControlPanel`. `RoutingControlCount` and
  `DefaultControlPanel` are kept current. The default control panel cannot be
  deleted, and a panel with routing controls cannot be deleted.
- **Routing controls** - created in the default control panel unless
  `ControlPanelArn` is given. A routing control used by a safety rule cannot be
  deleted. `ListAssociatedRoute53HealthChecks` returns the ids of Route 53
  `RECOVERY_CONTROL` health checks that point at the routing control.
- **Safety rules** - assertion rules (`ATLEAST`, `AND`, `OR`, optionally
  `Inverted`) and gating rules. `CreateSafetyRule` checks that every control
  exists and belongs to the rule's control panel, and that an `ATLEAST`
  threshold is in range. `UpdateSafetyRule` renames a rule or changes its wait
  period.
- **Tags and policies** - `TagResource`, `UntagResource` and
  `ListTagsForResource` work on clusters, control panels, routing controls and
  safety rules. `GetResourcePolicy` returns an empty policy for an existing
  resource.

## Data plane and safety rules

`GetRoutingControlState`, `ListRoutingControls`, `UpdateRoutingControlState`
and `UpdateRoutingControlStates` read and change routing control states. A new
routing control starts `Off`.

Every update is checked against the safety rules of the control panels it
touches, over the state the update would produce:

- An **assertion rule** must still hold over its asserted controls whenever the
  update changes one of them.
- A **gating rule** must hold over its gating controls before any of its target
  controls can change.

A blocked update changes nothing and returns `ConflictException` naming the
safety rule. `UpdateRoutingControlStates` applies a batch atomically, so a
failover that turns one cell `Off` and another `On` in the same call passes a
"at least one cell On" rule. Rules listed in `SafetyRulesToOverride` are
skipped, which is the break-glass path AWS documents.

## Route 53 integration

A Route 53 health check of type `RECOVERY_CONTROL` follows the state of its
routing control: `GetHealthCheckStatus` reports `Success` while the control is
`On` and `Failure` while it is `Off`, and `TestDNSAnswer` uses the same status
when it resolves failover records. A health check whose routing control does
not exist keeps the status set through the existing health-check status API.

## Not implemented

- **Readiness checks** (`route53-recovery-readiness`) are not implemented. AWS
  no longer offers them to new customers and points to ARC Region Switch
  instead.
- `WaitPeriodMs` is stored and returned but not enforced over time.
- `GetResourcePolicy` always returns an empty policy, since ARC resources can
  only be shared through AWS RAM.
