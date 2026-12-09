//! Input validation shared by the Control Tower handlers: the constraints the
//! Smithy model puts on each member, plus landing zone manifest checks.

use std::collections::BTreeMap;

use http::StatusCode;
use serde_json::Value;

use fakecloud_core::service::AwsServiceError;

use crate::state::LANDING_ZONE_VERSIONS;

pub fn validation(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::BAD_REQUEST, "ValidationException", msg)
}

pub fn not_found(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::NOT_FOUND, "ResourceNotFoundException", msg)
}

pub fn conflict(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::CONFLICT, "ConflictException", msg)
}

pub fn access_denied(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::FORBIDDEN, "AccessDeniedException", msg)
}

fn constraint(value: &str, member: &str, rule: &str) -> AwsServiceError {
    validation(&format!(
        "1 validation error detected: Value '{value}' at '{member}' failed to satisfy constraint: {rule}"
    ))
}

/// `com.amazonaws.controltower#Arn` (and the identically constrained
/// `ControlIdentifier`, `TargetIdentifier`, `ParentIdentifier`).
pub fn check_arn(value: &str, member: &str) -> Result<(), AwsServiceError> {
    let len = value.chars().count();
    if !(20..=2048).contains(&len) {
        return Err(constraint(
            value,
            member,
            "Member must have length between 20 and 2048",
        ));
    }
    let ok = value.starts_with("arn:aws")
        && value[7..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '/'))
        && value.len() > 7;
    if !ok {
        return Err(constraint(
            value,
            member,
            "Member must satisfy regular expression pattern: ^arn:aws[0-9a-zA-Z_\\-:\\/]+$",
        ));
    }
    Ok(())
}

/// `OperationIdentifier`: a lowercase UUID.
pub fn check_operation_identifier(value: &str) -> Result<(), AwsServiceError> {
    let groups: Vec<&str> = value.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    let ok = value.len() == 36
        && groups.len() == 5
        && groups.iter().zip(lens).all(|(g, l)| {
            g.len() == l
                && g.chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        });
    if ok {
        Ok(())
    } else {
        Err(constraint(
            value,
            "operationIdentifier",
            "Member must satisfy regular expression pattern: ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
        ))
    }
}

/// `LandingZoneVersion`: `^\d+.\d+$`, length 3-10, and one AWS ships.
pub fn check_landing_zone_version(value: &str) -> Result<(), AwsServiceError> {
    let shaped = (3..=10).contains(&value.len())
        && value
            .split_once('.')
            .map(|(a, b)| {
                !a.is_empty()
                    && !b.is_empty()
                    && a.chars().all(|c| c.is_ascii_digit())
                    && b.chars().all(|c| c.is_ascii_digit())
            })
            .unwrap_or(false);
    if !shaped {
        return Err(constraint(
            value,
            "version",
            "Member must satisfy regular expression pattern: ^\\d+.\\d+$",
        ));
    }
    if !LANDING_ZONE_VERSIONS.contains(&value) {
        return Err(validation(&format!(
            "Landing zone version {value} is not supported. Supported versions: {}.",
            LANDING_ZONE_VERSIONS.join(", ")
        )));
    }
    Ok(())
}

/// Compare two `major.minor` versions.
pub fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> (u64, u64) {
        let (x, y) = v.split_once('.').unwrap_or((v, "0"));
        (x.parse().unwrap_or(0), y.parse().unwrap_or(0))
    };
    parse(a) < parse(b)
}

/// `BaselineVersion`: `^\d+(?:\.\d+){0,2}$`, length 1-10.
pub fn check_baseline_version(value: &str) -> Result<(), AwsServiceError> {
    let parts: Vec<&str> = value.split('.').collect();
    let ok = (1..=10).contains(&value.len())
        && parts.len() <= 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    if ok {
        Ok(())
    } else {
        Err(constraint(
            value,
            "baselineVersion",
            "Member must satisfy regular expression pattern: ^\\d+(?:\\.\\d+){0,2}$",
        ))
    }
}

/// `BaselineArn`, the identifier `GetBaseline` takes.
pub fn check_baseline_arn(value: &str) -> Result<(), AwsServiceError> {
    let ok = (|| {
        let rest = value.strip_prefix("arn:")?;
        let (partition, rest) = rest.split_once(':')?;
        if partition.is_empty()
            || !partition
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '-')
        {
            return None;
        }
        let rest = rest.strip_prefix("controltower:")?;
        let (region, rest) = rest.split_once(':')?;
        if !region
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return None;
        }
        let (account, rest) = rest.split_once(':')?;
        if account.len() > 12 || !account.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let id = rest.strip_prefix("baseline/")?;
        (id.len() == 16
            && id
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
        .then_some(())
    })()
    .is_some();
    if ok {
        Ok(())
    } else {
        Err(constraint(
            value,
            "baselineIdentifier",
            "Member must satisfy regular expression pattern: ^arn:[a-z-]+:controltower:[a-z0-9-]*:[0-9]{0,12}:baseline/[A-Z0-9]{16}$",
        ))
    }
}

/// A `TagMap` (0-200 entries, keys 1-128 chars, values 0-256 chars).
pub fn parse_tags(
    v: Option<&Value>,
    member: &str,
) -> Result<BTreeMap<String, String>, AwsServiceError> {
    let mut out = BTreeMap::new();
    let Some(v) = v else {
        return Ok(out);
    };
    if v.is_null() {
        return Ok(out);
    }
    let obj = v
        .as_object()
        .ok_or_else(|| validation(&format!("{member} must be a map of strings.")))?;
    if obj.len() > 200 {
        return Err(validation(&format!(
            "1 validation error detected: Value at '{member}' failed to satisfy constraint: Member must have length less than or equal to 200"
        )));
    }
    for (k, val) in obj {
        check_tag_key(k, member)?;
        let s = val
            .as_str()
            .ok_or_else(|| validation(&format!("Tag values in {member} must be strings.")))?;
        if s.chars().count() > 256 {
            return Err(constraint(
                s,
                &format!("{member}.{k}"),
                "Member must have length less than or equal to 256",
            ));
        }
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

pub fn check_tag_key(k: &str, member: &str) -> Result<(), AwsServiceError> {
    let n = k.chars().count();
    if !(1..=128).contains(&n) {
        return Err(constraint(
            k,
            member,
            "Member must have length between 1 and 128",
        ));
    }
    Ok(())
}

/// A list of `{key, value}` parameters (`EnabledBaselineParameters`,
/// `EnabledControlParameters`).
pub fn parse_parameters(v: Option<&Value>) -> Result<Vec<Value>, AwsServiceError> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| validation("parameters must be a list."))?;
    let mut out = Vec::with_capacity(arr.len());
    for p in arr {
        let key = p
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| validation("Every parameter requires a string key."))?;
        let value = p
            .get("value")
            .filter(|v| !v.is_null())
            .ok_or_else(|| validation(&format!("Parameter {key} requires a value.")))?;
        out.push(serde_json::json!({ "key": key, "value": value }));
    }
    Ok(out)
}

/// `remediationTypes`: exactly one entry, `INHERITANCE_DRIFT`.
pub fn parse_remediation_types(v: Option<&Value>) -> Result<Option<Vec<String>>, AwsServiceError> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = v
        .as_array()
        .ok_or_else(|| validation("remediationTypes must be a list."))?;
    if arr.len() != 1 {
        return Err(validation(
            "1 validation error detected: Value at 'remediationTypes' failed to satisfy constraint: Member must have length between 1 and 1",
        ));
    }
    let mut out = Vec::new();
    for t in arr {
        match t.as_str() {
            Some("INHERITANCE_DRIFT") => out.push("INHERITANCE_DRIFT".to_string()),
            other => {
                return Err(constraint(
                    other.unwrap_or(""),
                    "remediationTypes",
                    "Member must satisfy enum value set: [INHERITANCE_DRIFT]",
                ))
            }
        }
    }
    Ok(Some(out))
}

/// An optional list filter member with modeled length bounds and, for enum
/// lists, the allowed values.
pub fn filter_list(
    filter: Option<&Value>,
    key: &str,
    max: usize,
    allowed: Option<&[&str]>,
) -> Result<Option<Vec<String>>, AwsServiceError> {
    let Some(v) = filter.and_then(|f| f.get(key)).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = v
        .as_array()
        .ok_or_else(|| validation(&format!("filter.{key} must be a list.")))?;
    if arr.is_empty() || arr.len() > max {
        return Err(validation(&format!(
            "1 validation error detected: Value at 'filter.{key}' failed to satisfy constraint: Member must have length between 1 and {max}"
        )));
    }
    let mut out = Vec::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| validation(&format!("filter.{key} must hold strings.")))?;
        match allowed {
            Some(values) if !values.contains(&s) => {
                return Err(constraint(
                    s,
                    &format!("filter.{key}"),
                    &format!(
                        "Member must satisfy enum value set: [{}]",
                        values.join(", ")
                    ),
                ))
            }
            Some(_) => {}
            None => check_arn(s, &format!("filter.{key}"))?,
        }
        out.push(s.to_string());
    }
    Ok(Some(out))
}

/// `maxResults` within the operation's modeled range, defaulting to its max.
pub fn max_results(body: &Value, min: i64, max: i64) -> Result<usize, AwsServiceError> {
    match body.get("maxResults").filter(|v| !v.is_null()) {
        None => Ok(max as usize),
        Some(v) => {
            let n = v
                .as_i64()
                .ok_or_else(|| validation("maxResults must be an integer."))?;
            if n < min || n > max {
                return Err(validation(&format!(
                    "1 validation error detected: Value '{n}' at 'maxResults' failed to satisfy constraint: Member must have value between {min} and {max}"
                )));
            }
            Ok(n as usize)
        }
    }
}

/// Slice `items` from the offset encoded in `nextToken`.
pub fn paginate<T>(
    mut items: Vec<T>,
    body: &Value,
    max: usize,
) -> Result<(Vec<T>, Option<String>), AwsServiceError> {
    let start = match body.get("nextToken").and_then(Value::as_str) {
        None => 0,
        Some(tok) => tok
            .parse::<usize>()
            .ok()
            .filter(|n| *n <= items.len())
            .ok_or_else(|| validation("The nextToken is invalid."))?,
    };
    let mut page: Vec<T> = items.drain(start..).collect();
    let next = if page.len() > max {
        page.truncate(max);
        Some((start + max).to_string())
    } else {
        None
    };
    Ok((page, next))
}

/// What a landing zone manifest tells Control Tower to set up.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ManifestPlan {
    pub governed_regions: Vec<String>,
    pub log_archive_account: Option<String>,
    pub audit_account: Option<String>,
    pub config_account: Option<String>,
    pub backup_admin_account: Option<String>,
    pub central_backup_account: Option<String>,
    pub security_ou_name: Option<String>,
    pub sandbox_ou_name: Option<String>,
    pub access_management: bool,
}

impl ManifestPlan {
    /// Every account the landing zone puts to a shared role.
    pub fn shared_accounts(&self) -> Vec<&str> {
        [
            &self.log_archive_account,
            &self.audit_account,
            &self.config_account,
            &self.backup_admin_account,
            &self.central_backup_account,
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect()
    }
}

const MANIFEST_KEYS: &[&str] = &[
    "governedRegions",
    "organizationStructure",
    "centralizedLogging",
    "securityRoles",
    "accessManagement",
    "backup",
    "config",
];

fn obj<'a>(
    v: &'a Value,
    path: &str,
) -> Result<&'a serde_json::Map<String, Value>, AwsServiceError> {
    v.as_object()
        .ok_or_else(|| validation(&format!("Manifest field {path} must be an object.")))
}

fn opt_bool(
    m: &serde_json::Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<bool>, AwsServiceError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(validation(&format!(
            "Manifest field {path}.{key} must be a boolean."
        ))),
    }
}

fn account_id_at(
    m: &serde_json::Map<String, Value>,
    path: &str,
    required: bool,
) -> Result<Option<String>, AwsServiceError> {
    match m.get("accountId") {
        None | Some(Value::Null) if required => Err(validation(&format!(
            "Manifest field {path}.accountId is required."
        ))),
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() == 12 && s.chars().all(|c| c.is_ascii_digit()) => {
            Ok(Some(s.clone()))
        }
        Some(_) => Err(validation(&format!(
            "Manifest field {path}.accountId must be a 12-digit AWS account id."
        ))),
    }
}

fn check_retention(m: &serde_json::Map<String, Value>, path: &str) -> Result<(), AwsServiceError> {
    let Some(configs) = m.get("configurations").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let configs = obj(configs, &format!("{path}.configurations"))?;
    for bucket in ["loggingBucket", "accessLoggingBucket"] {
        let Some(b) = configs.get(bucket).filter(|v| !v.is_null()) else {
            continue;
        };
        let b = obj(b, &format!("{path}.configurations.{bucket}"))?;
        if let Some(days) = b.get("retentionDays").filter(|v| !v.is_null()) {
            if days.as_i64().map(|d| d < 1).unwrap_or(true) {
                return Err(validation(&format!(
                    "Manifest field {path}.configurations.{bucket}.retentionDays must be an integer of at least 1."
                )));
            }
        }
    }
    Ok(())
}

/// A shared-account section (`centralizedLogging`, `securityRoles`, `config`).
/// Returns the account id when the section is enabled.
fn account_section(
    root: &serde_json::Map<String, Value>,
    key: &str,
    v4: bool,
    required: bool,
) -> Result<Option<String>, AwsServiceError> {
    let Some(sec) = root.get(key).filter(|v| !v.is_null()) else {
        if required {
            return Err(validation(&format!("Manifest field {key} is required.")));
        }
        return Ok(None);
    };
    let sec = obj(sec, key)?;
    let enabled = opt_bool(sec, "enabled", key)?;
    if v4 && enabled.is_none() {
        return Err(validation(&format!(
            "Manifest field {key}.enabled is required."
        )));
    }
    if key == "centralizedLogging" {
        check_retention(sec, key)?;
    }
    let on = enabled.unwrap_or(true);
    account_id_at(sec, key, on).map(|id| if on { id } else { None })
}

/// Validate a landing zone manifest for `version` and work out what it sets up.
pub fn plan_manifest(
    version: &str,
    manifest: Option<&Value>,
) -> Result<ManifestPlan, AwsServiceError> {
    let v4 = !version_lt(version, "4.0");
    let Some(manifest) = manifest.filter(|m| !m.is_null()) else {
        if v4 {
            return Ok(ManifestPlan::default());
        }
        return Err(validation(&format!(
            "A manifest is required for landing zone version {version}."
        )));
    };
    let root = obj(manifest, "manifest")?;
    if let Some(unknown) = root.keys().find(|k| !MANIFEST_KEYS.contains(&k.as_str())) {
        return Err(validation(&format!(
            "Manifest field {unknown} is not supported."
        )));
    }
    let mut plan = ManifestPlan::default();

    if let Some(regions) = root.get("governedRegions").filter(|v| !v.is_null()) {
        let arr = regions
            .as_array()
            .ok_or_else(|| validation("Manifest field governedRegions must be a list."))?;
        if arr.len() > 24 {
            return Err(validation(
                "Manifest field governedRegions can hold at most 24 Regions.",
            ));
        }
        for r in arr {
            let s = r.as_str().filter(|s| is_region(s)).ok_or_else(|| {
                validation(&format!(
                    "Manifest field governedRegions holds an invalid Region: {r}."
                ))
            })?;
            if !plan.governed_regions.iter().any(|g| g == s) {
                plan.governed_regions.push(s.to_string());
            }
        }
    }

    match root.get("organizationStructure").filter(|v| !v.is_null()) {
        Some(_) if v4 => {
            return Err(validation(&format!(
                "Manifest field organizationStructure is not supported in landing zone version {version}."
            )))
        }
        Some(os) => {
            let os = obj(os, "organizationStructure")?;
            let name_of = |key: &str| -> Result<Option<String>, AwsServiceError> {
                let Some(ou) = os.get(key).filter(|v| !v.is_null()) else {
                    return Ok(None);
                };
                let ou = obj(ou, &format!("organizationStructure.{key}"))?;
                match ou.get("name").and_then(Value::as_str) {
                    Some(n) if (1..=120).contains(&n.chars().count()) => Ok(Some(n.to_string())),
                    _ => Err(validation(&format!(
                        "Manifest field organizationStructure.{key}.name must be 1-120 characters."
                    ))),
                }
            };
            plan.security_ou_name = name_of("security")?;
            plan.sandbox_ou_name = name_of("sandbox")?;
            if plan.security_ou_name.is_none() {
                return Err(validation(
                    "Manifest field organizationStructure.security is required.",
                ));
            }
        }
        None if !v4 => {
            return Err(validation(
                "Manifest field organizationStructure is required.",
            ))
        }
        None => {}
    }

    plan.log_archive_account = account_section(root, "centralizedLogging", v4, !v4)?;
    plan.audit_account = account_section(root, "securityRoles", v4, !v4)?;
    if v4 {
        plan.config_account = account_section(root, "config", v4, false)?;
    } else if root.get("config").is_some_and(|v| !v.is_null()) {
        return Err(validation(&format!(
            "Manifest field config is not supported in landing zone version {version}."
        )));
    }

    if let Some(am) = root.get("accessManagement").filter(|v| !v.is_null()) {
        let am = obj(am, "accessManagement")?;
        plan.access_management = opt_bool(am, "enabled", "accessManagement")?.unwrap_or(false);
    }

    if let Some(backup) = root.get("backup").filter(|v| !v.is_null()) {
        let b = obj(backup, "backup")?;
        let enabled = opt_bool(b, "enabled", "backup")?;
        if v4 && enabled.is_none() {
            return Err(validation("Manifest field backup.enabled is required."));
        }
        if enabled.unwrap_or(false) {
            let configs = b
                .get("configurations")
                .filter(|v| !v.is_null())
                .ok_or_else(|| validation("Manifest field backup.configurations is required."))?;
            let configs = obj(configs, "backup.configurations")?;
            let account_of = |key: &str| -> Result<Option<String>, AwsServiceError> {
                let sec = configs.get(key).filter(|v| !v.is_null()).ok_or_else(|| {
                    validation(&format!(
                        "Manifest field backup.configurations.{key} is required."
                    ))
                })?;
                account_id_at(
                    obj(sec, key)?,
                    &format!("backup.configurations.{key}"),
                    true,
                )
            };
            plan.backup_admin_account = account_of("backupAdmin")?;
            plan.central_backup_account = account_of("centralBackup")?;
            if configs
                .get("kmsKeyArn")
                .is_some_and(|k| !k.is_null() && !k.is_string())
            {
                return Err(validation(
                    "Manifest field backup.configurations.kmsKeyArn must be a string.",
                ));
            }
        }
    }

    if let (Some(log), Some(audit)) = (&plan.log_archive_account, &plan.audit_account) {
        if log == audit {
            return Err(validation(
                "The log archive account and the audit account must be different accounts.",
            ));
        }
    }
    Ok(plan)
}

/// `^[a-z]{2}-[a-z\-]*-[0-9]{1}$`
fn is_region(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 5 || !b[0].is_ascii_lowercase() || !b[1].is_ascii_lowercase() || b[2] != b'-' {
        return false;
    }
    let last = b[b.len() - 1];
    if !last.is_ascii_digit() || b[b.len() - 2] != b'-' {
        return false;
    }
    b[3..b.len() - 2]
        .iter()
        .all(|c| c.is_ascii_lowercase() || *c == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn arn_constraints() {
        assert!(check_arn("arn:aws:controltower:us-east-1::control/AWS-GR_X", "x").is_ok());
        assert!(check_arn("short", "x").is_err());
        assert!(check_arn("arn:aws:controltower:us-east-1::control/a b", "x").is_err());
        assert!(check_arn("arn:other:controltower:us-east-1::x/y", "x").is_err());
    }

    #[test]
    fn operation_identifier_shape() {
        assert!(check_operation_identifier("0123abcd-0123-4abc-8def-0123456789ab").is_ok());
        assert!(check_operation_identifier("0123ABCD-0123-4abc-8def-0123456789ab").is_err());
        assert!(check_operation_identifier("nope").is_err());
    }

    #[test]
    fn versions() {
        assert!(check_landing_zone_version("3.3").is_ok());
        assert!(check_landing_zone_version("9.9").is_err());
        assert!(check_landing_zone_version("abc").is_err());
        assert!(version_lt("3.3", "4.0"));
        assert!(!version_lt("4.0", "3.3"));
        assert!(check_baseline_version("4.0").is_ok());
        assert!(check_baseline_version("1.2.3.4").is_err());
        assert!(
            check_baseline_arn("arn:aws:controltower:us-east-1::baseline/17BSJV3IGJ2QSGA2").is_ok()
        );
        assert!(check_baseline_arn("arn:aws:controltower:us-east-1::baseline/abc").is_err());
    }

    #[test]
    fn regions() {
        assert!(is_region("us-east-1"));
        assert!(is_region("ap-southeast-2"));
        assert!(!is_region("US-east-1"));
        assert!(!is_region("us-east"));
    }

    #[test]
    fn v3_manifest_requires_shared_accounts_and_security_ou() {
        let ok = json!({
            "governedRegions": ["us-east-1", "us-west-2"],
            "organizationStructure": {"security": {"name": "Security"}, "sandbox": {"name": "Sandbox"}},
            "centralizedLogging": {"accountId": "111111111111", "configurations": {"loggingBucket": {"retentionDays": 365}}},
            "securityRoles": {"accountId": "222222222222"},
            "accessManagement": {"enabled": true}
        });
        let plan = plan_manifest("3.3", Some(&ok)).unwrap();
        assert_eq!(plan.log_archive_account.as_deref(), Some("111111111111"));
        assert_eq!(plan.audit_account.as_deref(), Some("222222222222"));
        assert_eq!(plan.security_ou_name.as_deref(), Some("Security"));
        assert_eq!(plan.sandbox_ou_name.as_deref(), Some("Sandbox"));
        assert!(plan.access_management);
        assert!(plan_manifest("3.3", None).is_err());
        let mut missing = ok.clone();
        missing.as_object_mut().unwrap().remove("securityRoles");
        assert!(plan_manifest("3.3", Some(&missing)).is_err());
        let mut same = ok.clone();
        same["securityRoles"]["accountId"] = json!("111111111111");
        assert!(plan_manifest("3.3", Some(&same)).is_err());
        let mut bad_days = ok;
        bad_days["centralizedLogging"]["configurations"]["loggingBucket"]["retentionDays"] =
            json!(0);
        assert!(plan_manifest("3.3", Some(&bad_days)).is_err());
    }

    #[test]
    fn v4_manifest_rules() {
        assert_eq!(plan_manifest("4.0", None).unwrap(), ManifestPlan::default());
        let m = json!({
            "centralizedLogging": {"enabled": true, "accountId": "111111111111"},
            "securityRoles": {"enabled": false},
            "config": {"enabled": true, "accountId": "333333333333"},
            "backup": {"enabled": true, "configurations": {
                "backupAdmin": {"accountId": "444444444444"},
                "centralBackup": {"accountId": "555555555555"}
            }}
        });
        let plan = plan_manifest("4.0", Some(&m)).unwrap();
        assert_eq!(plan.audit_account, None);
        assert_eq!(plan.config_account.as_deref(), Some("333333333333"));
        assert_eq!(plan.central_backup_account.as_deref(), Some("555555555555"));
        let no_enabled = json!({"centralizedLogging": {"accountId": "111111111111"}});
        assert!(plan_manifest("4.0", Some(&no_enabled)).is_err());
        let with_ous = json!({"organizationStructure": {"security": {"name": "Security"}}});
        assert!(plan_manifest("4.0", Some(&with_ous)).is_err());
        assert!(plan_manifest("4.0", Some(&json!({"bogus": 1}))).is_err());
    }
}
