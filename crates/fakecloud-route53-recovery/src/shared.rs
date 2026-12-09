//! Primitives shared by the Route 53 ARC control plane and cluster data plane:
//! ARN synthesis, id generation, and ARN-shape checks. Kept in one place so the
//! create / describe / data-plane paths cannot diverge on wire format.
//!
//! Route 53 ARC's control plane is global: its ARNs carry no region
//! (`arn:aws:route53-recovery-control::{account}:...`).

use uuid::Uuid;

/// The ARN prefix every routing-control resource shares for an account.
fn arn_prefix(account: &str) -> String {
    format!("arn:aws:route53-recovery-control::{account}:")
}

/// A cluster ARN (`...:cluster/{uuid}`).
pub fn cluster_arn(account: &str) -> String {
    format!("{}cluster/{}", arn_prefix(account), Uuid::new_v4())
}

/// A control panel ARN (`...:controlpanel/{32-hex}`).
pub fn control_panel_arn(account: &str) -> String {
    format!("{}controlpanel/{}", arn_prefix(account), hex_id(32))
}

/// A routing control ARN nested under its control panel
/// (`...:controlpanel/{cp}/routingcontrol/{16-hex}`).
pub fn routing_control_arn(control_panel_arn: &str) -> String {
    format!("{control_panel_arn}/routingcontrol/{}", hex_id(16))
}

/// A safety rule ARN nested under its control panel
/// (`...:controlpanel/{cp}/safetyrule/{16-hex}`).
pub fn safety_rule_arn(control_panel_arn: &str) -> String {
    format!("{control_panel_arn}/safetyrule/{}", hex_id(16))
}

/// The kind of Route 53 ARC resource an ARN names, judged by its resource path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Cluster,
    ControlPanel,
    RoutingControl,
    SafetyRule,
}

/// Classify an ARN by its resource path. `None` for anything that is not a
/// Route 53 ARC routing-control resource.
pub fn resource_kind(arn: &str) -> Option<ResourceKind> {
    let (_, resource) = arn.split_once(":route53-recovery-control::")?;
    let (_, path) = resource.split_once(':')?;
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["cluster", _] => Some(ResourceKind::Cluster),
        ["controlpanel", _] => Some(ResourceKind::ControlPanel),
        ["controlpanel", _, "routingcontrol", _] => Some(ResourceKind::RoutingControl),
        ["controlpanel", _, "safetyrule", _] => Some(ResourceKind::SafetyRule),
        _ => None,
    }
}

/// The control panel ARN a routing control or safety rule ARN is nested under.
pub fn parent_control_panel(arn: &str) -> Option<&str> {
    arn.rsplit_once("/routingcontrol/")
        .or_else(|| arn.rsplit_once("/safetyrule/"))
        .map(|(cp, _)| cp)
}

/// Whether `s` matches the model's ARN pattern `^[A-Za-z0-9:\/_-]*$` with length
/// `[1, 256]`.
pub fn is_valid_arn_shape(s: &str) -> bool {
    let len = s.chars().count();
    (1..=256).contains(&len)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '_' | '-'))
}

/// Whether `s` matches the model's name pattern `^\S+$` with length `[1, 64]`.
pub fn is_valid_name(s: &str) -> bool {
    let len = s.chars().count();
    (1..=64).contains(&len) && !s.chars().any(char::is_whitespace)
}

/// A run of lowercase hex characters from fresh UUIDs.
fn hex_id(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        out.push_str(&Uuid::new_v4().simple().to_string());
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arns_classify_by_resource_path() {
        let c = cluster_arn("123456789012");
        let cp = control_panel_arn("123456789012");
        let rc = routing_control_arn(&cp);
        let sr = safety_rule_arn(&cp);
        assert_eq!(resource_kind(&c), Some(ResourceKind::Cluster));
        assert_eq!(resource_kind(&cp), Some(ResourceKind::ControlPanel));
        assert_eq!(resource_kind(&rc), Some(ResourceKind::RoutingControl));
        assert_eq!(resource_kind(&sr), Some(ResourceKind::SafetyRule));
        assert_eq!(parent_control_panel(&rc), Some(cp.as_str()));
        assert_eq!(parent_control_panel(&sr), Some(cp.as_str()));
        assert_eq!(resource_kind("arn:aws:s3:::bucket"), None);
        for arn in [&c, &cp, &rc, &sr] {
            assert!(is_valid_arn_shape(arn), "{arn}");
        }
    }

    #[test]
    fn name_and_arn_shape_checks() {
        assert!(is_valid_name("primary-cell"));
        assert!(!is_valid_name("has space"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name(&"a".repeat(65)));
        assert!(!is_valid_arn_shape("arn with space"));
        assert!(!is_valid_arn_shape(""));
    }
}
