+++
title = "Control Tower"
description = "AWS Control Tower (controltower) on fakecloud: landing zones, the baseline catalog, enabled baselines, enabled controls, operations, and tagging, wired to fakecloud's Organizations. restJson1."
weight = 82
+++

fakecloud implements **AWS Control Tower** (`controltower`) as a restJson1
control plane. **The complete 28-operation surface** ships: landing zones,
the AWS-managed baseline catalog, enabled baselines, enabled controls, the
operation records each change produces, and tagging. State is
account-partitioned and persists across restarts in persistent mode.

Control Tower is wired to fakecloud's [Organizations](@/docs/services/organizations.md)
service, so a landing zone sets up and governs a real organization tree rather
than standing alone.

## Supported now (all 28 operations)

- **Landing zones**: `CreateLandingZone`, `GetLandingZone`,
  `UpdateLandingZone`, `ResetLandingZone`, `DeleteLandingZone`,
  `ListLandingZones`. One landing zone per account (a second create returns
  `ConflictException`). Versions `3.0` to `3.3` and `4.0` are accepted, and
  `latestAvailableVersion` reports `4.0`. The manifest is validated for its
  version: 3.x requires `organizationStructure.security`,
  `centralizedLogging.accountId` and `securityRoles.accountId`; 4.0 drops
  `organizationStructure`, adds `config`, and requires `enabled` in each
  shared-account section. `governedRegions`, `accessManagement`, `backup` and
  logging retention are checked too, and the log archive and audit accounts
  must differ. `UpdateLandingZone` rejects a downgrade. `remediationTypes`
  accepts `INHERITANCE_DRIFT`.
- **Organizations interplay**: a landing zone can only be created from the
  management account of an organization with all features enabled
  (`AccessDeniedException` from a member account, `ValidationException` with
  no organization), and every shared account must be an active member. A 3.x
  landing zone creates the Security OU (and the Sandbox OU when named) under
  the root and moves the log archive and audit accounts into Security. Trusted
  access is enabled for `controltower.amazonaws.com`, so
  `ListAWSServiceAccessForOrganization` shows it.
- **Landing-zone-managed baselines**: the landing zone enables
  `LogArchiveBaseline` and `AuditBaseline` on its shared accounts,
  `IdentityCenterBaseline` on the management account when
  `accessManagement.enabled` is true, and `BackupCentralVaultBaseline` /
  `BackupAdminBaseline` when `backup` is enabled. They show in
  `ListEnabledBaselines`, follow the manifest on update and reset, and cannot
  be disabled directly.
- **Baseline catalog**: `ListBaselines`, `GetBaseline` serve the AWS-managed
  baselines with their published, Region-scoped ARNs
  (`arn:aws:controltower:<region>::baseline/<ID>`).
- **Enabled baselines**: `EnableBaseline`, `GetEnabledBaseline`,
  `UpdateEnabledBaseline`, `ResetEnabledBaseline`, `DisableBaseline`,
  `ListEnabledBaselines`, `GetBaselineOperation`. Only
  `AWSControlTowerBaseline` and `BackupBaseline` can target an organizational
  unit; the target must be an OU of the caller's organization
  (`ResourceNotFoundException` otherwise). `BackupBaseline` requires
  `AWSControlTowerBaseline` on the same OU, and `AWSControlTowerBaseline`
  cannot be disabled while `BackupBaseline` depends on it. When the landing
  zone manages IAM Identity Center, `AWSControlTowerBaseline` requires the
  `IdentityCenterEnabledBaselineArn` parameter naming the Identity Center
  enabled baseline. With `includeChildren`, each account in the OU is listed
  as a child enabled baseline with `parentIdentifier`; children can be read
  but not changed. All six list filters are supported.
- **Enabled controls**: `EnableControl`, `GetEnabledControl`,
  `UpdateEnabledControl`, `ResetEnabledControl`, `DisableControl` (by enabled
  control ARN, or by control and target), `ListEnabledControls`,
  `GetControlOperation`, `ListControlOperations`. Control identifiers are
  Control Catalog ARNs (`arn:aws:controlcatalog:::control/<id>`) or legacy
  Control Tower ARNs (`arn:aws:controltower:<region>::control/<ID>`).
  `targetRegions` are the landing zone's governed Regions. With
  `includeChildren`, nested OUs under the target are listed as inherited
  children. All list filters are supported.
- **Operations**: every change records an operation
  (`GetLandingZoneOperation`, `ListLandingZoneOperations`,
  `GetBaselineOperation`, `GetControlOperation`, `ListControlOperations`),
  newest first, with start and end times.
- **Tags**: `TagResource`, `UntagResource`, `ListTagsForResource` on landing
  zones, enabled baselines and enabled controls, plus `tags` at create time.

Model constraints (ARN patterns and lengths, operation identifier format,
`maxResults` ranges, filter list sizes and enums, tag limits) are validated
with `ValidationException`, and unknown resources return
`ResourceNotFoundException`.

## Behavior notes

Operations complete synchronously: the operation a call returns already reports
`SUCCEEDED`, enabled resources report `SUCCEEDED` status, and drift reports
`IN_SYNC`. Clients that poll `Get*Operation` until it finishes return at once.

Deleting the landing zone removes every enabled baseline and enabled control
along with it. The OUs it created and the accounts it moved stay in the
organization.

## Not implemented

- Account Factory (vending accounts through Service Catalog) is not part of the
  Control Tower API and is not provided here. Create accounts with
  Organizations `CreateAccount` and move them into a governed OU.
- `ConfigBaseline`, `CentralConfigBaseline` and `CentralSecurityRolesBaseline`
  are not in the catalog yet.
- Control identifiers are checked for shape only, not against the full Control
  Catalog, and no control is enforced on member accounts.
- Drift is never detected; everything reports `IN_SYNC`.
