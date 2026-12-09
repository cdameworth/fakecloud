+++
title = "EKS"
description = "Amazon EKS (eks) on fakecloud: complete 70-op Elastic Kubernetes Service control plane — clusters, node groups, Fargate profiles, add-ons, access entries, identity-provider configs, pod identity, insights, capabilities, certificate authorities, and EKS Anywhere. restJson1."
weight = 46
+++

fakecloud implements **Amazon EKS** (`eks`), the managed Kubernetes service, as a
restJson1 control plane. **The complete 70-operation surface** ships — clusters,
managed node groups, Fargate profiles, add-ons, access entries, OIDC
identity-provider configs, pod-identity associations, upgrade insights,
capabilities, cluster certificate authorities, connected-cluster registration,
encryption config, and EKS Anywhere subscriptions — backed by account-partitioned state that persists across restarts
in persistent mode.

## Supported now (all 70 operations)

- **Cluster lifecycle** — `CreateCluster`, `DescribeCluster`, `ListClusters`,
  `DeleteCluster`. Clusters are created with the requested `roleArn`,
  `resourcesVpcConfig`, `version` (default 1.34), and tags, and transition
  `CREATING` -> `ACTIVE` on describe (deterministic, no background timer).
  Like EKS, `CreateCluster` (and `AWS::EKS::Cluster`) creates the cluster
  security group in EC2, in the VPC of the cluster's subnets: named
  `eks-cluster-sg-<cluster>-<id>`, tagged `aws:eks:cluster-name` and
  `kubernetes.io/cluster/<cluster>=owned`, with a self-referencing all-traffic
  ingress rule and an all-traffic egress rule. `resourcesVpcConfig` returns it
  as `clusterSecurityGroupId` (with the subnets' `vpcId`), it can be described,
  tagged and given rules through EC2, and `DeleteCluster` deletes it.
- **Cluster updates** — `UpdateClusterConfig`, `UpdateClusterVersion`, each
  minting a tracked `Update` that settles `InProgress` -> `Successful` on
  describe; `DescribeUpdate` and `ListUpdates` return the update history.
- **Managed node groups** — `CreateNodegroup`, `DescribeNodegroup`,
  `ListNodegroups`, `DeleteNodegroup`, plus `UpdateNodegroupConfig` and
  `UpdateNodegroupVersion` (tracked updates). Node groups carry `nodeRole`,
  `subnets`, `scalingConfig`, and transition `CREATING` -> `ACTIVE` on describe.
  Like EKS, each node group runs as a real EC2 Auto Scaling group
  (`resources.autoScalingGroups`), tagged `eks:cluster-name`,
  `eks:nodegroup-name` and the cluster-autoscaler discovery tags, with zones
  from the node group's subnets: it can be described and tagged through Auto
  Scaling, follows `UpdateNodegroupConfig` scaling changes, and is deleted with
  the node group. `UpdateNodegroupVersion` applies a `launchTemplate` version
  (the template's `id` / `name` must match the node group's).
- **Fargate profiles** — `CreateFargateProfile`, `DescribeFargateProfile`,
  `ListFargateProfiles`, `DeleteFargateProfile` with `podExecutionRoleArn` and
  `selectors`, their own `CREATING` -> `ACTIVE` transition.
- **Add-ons** — `CreateAddon`, `DescribeAddon`, `ListAddons`, `DeleteAddon`,
  `UpdateAddon` (tracked version updates), plus the read-only catalogue ops
  `DescribeAddonVersions` and `DescribeAddonConfiguration`. The catalogue is a
  snapshot of the real `describe-addon-versions` output from 2025-11-25 (the
  same date as the cluster-version table): every AWS-owned add-on (vpc-cni,
  coredns, kube-proxy, the EBS/EFS/FSx/Mountpoint for S3 CSI drivers,
  snapshot-controller, eks-pod-identity-agent, aws-guardduty-agent,
  aws-secrets-store-csi-driver-provider, aws-privateca-connector-for-kubernetes,
  amazon-cloudwatch-observability, adot, eks-node-monitoring-agent,
  aws-network-flow-monitoring-agent, sriov-network-metrics-exporter and the
  SageMaker HyperPod and Spaces add-ons) and every EKS-published community
  add-on (metrics-server, kube-state-metrics, prometheus-node-exporter,
  cert-manager, external-dns, fluent-bit), plus the 40 AWS Marketplace
  listings offered for 1.28-1.34 (with `marketplaceInformation`; Marketplace
  subscriptions are not modeled, so they install), with AWS's version strings,
  architectures, compute types, and per-Kubernetes-version compatibilities
  flagging the default version. `kubernetesVersion`, `addonName`, `types`,
  `owners`, and `publishers` filter it, and `CreateAddon` (or an
  `AWS::EKS::Addon` without `AddonVersion`) installs the default for the
  cluster's version. An add-on with no build for the cluster's Kubernetes
  version, or an unknown add-on name, is refused with
  `InvalidParameterException` ("Addon <name> specified is not supported in
  <version> kubernetes version", checked before any requested version); an
  `addonVersion` not offered for the cluster's version, on create or update, is
  refused with "Addon version specified is not supported". Messages match a
  live EKS cluster. `DescribeAddonConfiguration` recommends the documented
  pod identity service account and managed policies (for example
  `external-dns` -> `AmazonRoute53FullAccess`). An add-on's
  `podIdentityAssociations` become real pod identity associations in the
  add-on's namespace, owned by the add-on (`ownerArn`): they resolve through
  `DescribePodIdentityAssociation`, an `UpdateAddon` keeps the association (and
  ARN) of a service account that stays, and `DeleteAddon` deletes them.
- **Access entries** — `CreateAccessEntry`, `DescribeAccessEntry`,
  `ListAccessEntries`, `DeleteAccessEntry`, `UpdateAccessEntry`, plus
  `AssociateAccessPolicy`, `DisassociateAccessPolicy`,
  `ListAssociatedAccessPolicies` (cluster/namespace `accessScope`), and the
  read-only `ListAccessPolicies` catalogue of the `AmazonEKS*` cluster-access
  policies.
- **OIDC identity-provider configs** — `AssociateIdentityProviderConfig` and
  `DisassociateIdentityProviderConfig` (each minting a tracked cluster `Update`),
  `DescribeIdentityProviderConfig`, `ListIdentityProviderConfigs`.
- **Pod-identity associations** — `CreatePodIdentityAssociation`,
  `DescribePodIdentityAssociation`, `ListPodIdentityAssociations`,
  `UpdatePodIdentityAssociation`, `DeletePodIdentityAssociation` (map a
  `namespace`/`serviceAccount` to a `roleArn`, `a-`-prefixed `associationId`).
- **Upgrade insights** — `ListInsights`, `DescribeInsight` (seeded `PASSING`
  UPGRADE_READINESS findings per cluster), `StartInsightsRefresh`,
  `DescribeInsightsRefresh`.
- **Capabilities** — `CreateCapability`, `DescribeCapability`, `ListCapabilities`,
  `UpdateCapability` (tracked `Update`), `DeleteCapability`.
- **Certificate authorities** — `CreateCertificateAuthority`,
  `DescribeCertificateAuthority`, `ListCertificateAuthorities`,
  `DeleteCertificateAuthority`, `ActivateCertificateAuthority`. Every cluster is
  created with an EKS-signed CA already `IN_USE`; a customer-created CA starts
  `NOT_USED`/`IN_PROGRESS`, settles to `COMPLETE` on describe, and activation
  promotes it while demoting the previous signer to `NOT_USED` with
  `rollbackAvailable`. Deleting the signing CA is refused with
  `ResourceInUseException`.
- **Connected clusters** — `RegisterCluster` (creates a `PENDING` cluster with a
  `connectorConfig`) and `DeregisterCluster`.
- **Cluster maintenance** — `AssociateEncryptionConfig` and `CancelUpdate` (both
  operate on tracked `Update` records), plus the read-only `DescribeClusterVersions`
  catalogue (Kubernetes 1.28-1.34 as of 2025-11-25, with patch and platform
  versions, AWS's release and standard/extended support dates, and each
  version's support status on that date).
- **EKS Anywhere subscriptions** — `CreateEksAnywhereSubscription`,
  `DescribeEksAnywhereSubscription`, `ListEksAnywhereSubscriptions`,
  `UpdateEksAnywhereSubscription`, `DeleteEksAnywhereSubscription`
  (account-scoped, `term`/`licenseQuantity`/`autoRenew`).
- **Tagging** — `TagResource`, `UntagResource`, `ListTagsForResource` (EKS uses
  a `map<String,String>` tag shape, keyed by resource ARN).

100% conformance across the full surface: all 1,995 generated Smithy probe
variants for the 70 operations pass. By default there is no real Kubernetes
API-server endpoint; turn on the data plane below to get one.

## Kubernetes data plane (opt-in)

Set `FAKECLOUD_EKS_DATA_PLANE=1` and every cluster gets a real Kubernetes API
server, so `kubectl`, Helm, Terraform's `kubernetes` provider and controllers
can talk to it the way they talk to EKS. It needs Docker (or Podman) on the
host, like the other container-backed services.

- **API server** — `CreateCluster` starts a [k3s](https://k3s.io) server
  container whose Kubernetes minor version matches the cluster's `version`
  (1.28-1.34). The cluster stays `CREATING` until the API server answers
  `/readyz`, then turns `ACTIVE` with `endpoint` set to the live server
  (`https://127.0.0.1:<port>`) and `certificateAuthority.data` set to its CA,
  so `aws eks update-kubeconfig` produces a working kubeconfig. If the server
  can't start, the cluster turns `FAILED` with a `ClusterUnreachable` health
  issue. `DeleteCluster` removes the containers, network and volume.
- **IAM sign-in** — the API server authenticates bearer tokens through a
  webhook on fakecloud, which accepts the token `aws eks get-token` (and every
  EKS client) produces: a presigned STS `GetCallerIdentity` URL with the
  cluster name in the signed `x-k8s-aws-id` header. Tokens live 15 minutes.
  The caller is resolved through IAM (an assumed role maps to its role ARN),
  and with `--verify-sigv4` the signature, and so the cluster the token was
  made for, is checked.
- **Who gets in** — as in EKS, a principal that maps to nothing gets
  `401 Unauthorized`. The cluster creator is a cluster admin
  (`system:masters`) unless `bootstrapClusterCreatorAdminPermissions` is
  `false`. With `authenticationMode` `API` or `API_AND_CONFIG_MAP`, access
  entries apply: `username` (with `{{SessionName}}`, `{{AccountID}}` and
  friends), `kubernetesGroups`, and associated access policies, which become
  `ClusterRoleBinding`s (cluster scope) or `RoleBinding`s (namespace scope,
  wildcards included) to `cluster-admin`, `admin`, `edit` and `view`. With
  `CONFIG_MAP` or `API_AND_CONFIG_MAP`, the `aws-auth` ConfigMap's `mapRoles`,
  `mapUsers` and `mapAccounts` apply.
- **Managed node groups** — each node group runs `desiredSize` k3s agent
  containers (capped by `FAKECLOUD_EKS_MAX_NODES_PER_NODEGROUP`, default 3)
  that join the cluster as real nodes, named like EKS nodes
  (`ip-10-0-x-y.ec2.internal`) and labeled `eks.amazonaws.com/nodegroup`,
  `eks.amazonaws.com/capacityType`, `node.kubernetes.io/instance-type` and the
  topology zone/region labels, plus the node group's own `labels` and
  `taints`. The node group stays `CREATING` until its nodes are `Ready`.
  `UpdateNodegroupConfig` scales nodes in and out and reapplies labels and
  taints, and `DeleteNodegroup` drains them away.
- **Persistence** — in persistent mode each cluster's Kubernetes state lives
  in a Docker volume, so a restarted fakecloud brings its clusters back with
  their objects intact. The endpoint's port can change across a restart, so
  run `aws eks update-kubeconfig` again afterwards.

| Variable | Default | Effect |
|---|---|---|
| `FAKECLOUD_EKS_DATA_PLANE` | unset | `1` turns the data plane on |
| `FAKECLOUD_EKS_K3S_IMAGE` | per version | Use this k3s image for every cluster |
| `FAKECLOUD_EKS_MAX_NODES_PER_NODEGROUP` | `3` | Most nodes a node group runs |
| `FAKECLOUD_EKS_NODE_IMAGES` | unset | Comma-separated images to load into every node, for hosts that can't pull from a registry |
| `FAKECLOUD_EKS_DISABLE_BACKEND` | unset | `1` keeps the data plane off even when enabled |

Not modeled yet: Fargate profiles (pods matching a profile are not placed on
Fargate-style nodes), pod identity and IRSA credentials, installing add-ons
into the cluster, and upgrading the API server on `UpdateClusterVersion`. The
creator's admin access comes from `system:masters`, not from an access entry,
so it does not show in `ListAccessEntries`.

## Example

```python
import boto3
eks = boto3.client("eks", endpoint_url="http://localhost:4566")

eks.create_cluster(
    name="app",
    roleArn="arn:aws:iam::123456789012:role/eksClusterRole",
    resourcesVpcConfig={"subnetIds": ["subnet-1", "subnet-2"]},
    version="1.31",
)

cluster = eks.describe_cluster(name="app")["cluster"]
print(cluster["status"], cluster["version"])  # ACTIVE 1.31
```
