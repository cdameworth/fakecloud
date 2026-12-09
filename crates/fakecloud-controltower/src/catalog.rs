//! The AWS-managed baseline catalog `ListBaselines` / `GetBaseline` serve.
//!
//! Baseline ARNs are Region-scoped and owned by AWS (no account id):
//! `arn:aws:controltower:<region>::baseline/<ID>`. The ids below are the ones
//! AWS publishes for every commercial Region.

/// One catalog baseline.
pub struct CatalogBaseline {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Whether `EnableBaseline` may apply it to an organizational unit. The
    /// others are applied by the landing zone itself to its shared accounts.
    pub ou_enableable: bool,
}

pub const AWS_CONTROL_TOWER_BASELINE: &str = "AWSControlTowerBaseline";
pub const BACKUP_BASELINE: &str = "BackupBaseline";
pub const IDENTITY_CENTER_BASELINE: &str = "IdentityCenterBaseline";
pub const AUDIT_BASELINE: &str = "AuditBaseline";
pub const LOG_ARCHIVE_BASELINE: &str = "LogArchiveBaseline";
pub const BACKUP_CENTRAL_VAULT_BASELINE: &str = "BackupCentralVaultBaseline";
pub const BACKUP_ADMIN_BASELINE: &str = "BackupAdminBaseline";

/// The parameter `AWSControlTowerBaseline` takes when the landing zone manages
/// IAM Identity Center.
pub const IDENTITY_CENTER_PARAMETER: &str = "IdentityCenterEnabledBaselineArn";

pub const BASELINES: &[CatalogBaseline] = &[
    CatalogBaseline {
        id: "4T4HA1KMO10S6311",
        name: AUDIT_BASELINE,
        description: "Sets up resources to monitor security and compliance of accounts in your organization.",
        ou_enableable: false,
    },
    CatalogBaseline {
        id: "J8HX46AHS5MIKQPD",
        name: LOG_ARCHIVE_BASELINE,
        description: "Sets up a central repository for logs of API activities and resource configurations from accounts in your organization.",
        ou_enableable: false,
    },
    CatalogBaseline {
        id: "LN25R72TTG6IGPTQ",
        name: IDENTITY_CENTER_BASELINE,
        description: "Sets up shared resources for AWS Identity Center, which prepares the AWSControlTowerBaseline to set up Identity Center access for accounts.",
        ou_enableable: false,
    },
    CatalogBaseline {
        id: "17BSJV3IGJ2QSGA2",
        name: AWS_CONTROL_TOWER_BASELINE,
        description: "Sets up resources and mandatory controls for member accounts within the target OU, required for AWS Control Tower governance.",
        ou_enableable: true,
    },
    CatalogBaseline {
        id: "3WPD0NA6TJ9AOMU2",
        name: BACKUP_CENTRAL_VAULT_BASELINE,
        description: "Sets up central AWS Backup vault in your organization.",
        ou_enableable: false,
    },
    CatalogBaseline {
        id: "H6C5JFCJJ3CPU3J5",
        name: BACKUP_ADMIN_BASELINE,
        description: "Sets up delegated admin and AWS Backup Audit Manager.",
        ou_enableable: false,
    },
    CatalogBaseline {
        id: "APO9ATVPBKFRRGLK",
        name: BACKUP_BASELINE,
        description: "Sets up local Backup vault and attach Backup policy.",
        ou_enableable: true,
    },
];

/// The ARN of a catalog baseline in `region`.
pub fn baseline_arn(region: &str, id: &str) -> String {
    format!("arn:aws:controltower:{region}::baseline/{id}")
}

/// Look a baseline up by its ARN (any Region).
pub fn by_arn(arn: &str) -> Option<&'static CatalogBaseline> {
    let rest = arn.strip_prefix("arn:aws:controltower:")?;
    let (_, tail) = rest.split_once("::baseline/")?;
    BASELINES.iter().find(|b| b.id == tail)
}

/// Look a baseline up by its name.
pub fn by_name(name: &str) -> Option<&'static CatalogBaseline> {
    BASELINES.iter().find(|b| b.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arn_round_trips() {
        let b = by_name(AWS_CONTROL_TOWER_BASELINE).unwrap();
        let arn = baseline_arn("eu-west-1", b.id);
        assert_eq!(by_arn(&arn).unwrap().name, AWS_CONTROL_TOWER_BASELINE);
        assert!(by_arn("arn:aws:controltower:us-east-1::baseline/NOPE").is_none());
    }
}
