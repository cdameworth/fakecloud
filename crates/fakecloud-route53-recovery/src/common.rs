//! Plumbing shared by the control-plane and data-plane services: the shared
//! service core (state, persistence, cross-service lookups), request parsing,
//! AWS-shaped errors, and offset pagination.

use std::sync::Arc;

use http::StatusCode;
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use tokio::sync::Mutex as AsyncMutex;

use fakecloud_core::pagination::paginate_checked;
use fakecloud_core::service::{AwsRequest, AwsResponse, AwsServiceError};
use fakecloud_persistence::SnapshotStore;

use crate::persistence::save_snapshot;
use crate::state::SharedRoute53RecoveryState;

/// Resolves the Route 53 health check ids (of type `RECOVERY_CONTROL`) that
/// reference a routing control: `(account, routing_control_arn) -> ids`.
pub type HealthCheckLookup = Arc<dyn Fn(&str, &str) -> Vec<String> + Send + Sync>;

/// State and wiring shared by both Route 53 ARC services so they read and
/// persist one consistent view.
pub struct Core {
    pub state: SharedRoute53RecoveryState,
    pub snapshot_store: Option<Arc<dyn SnapshotStore>>,
    pub snapshot_lock: Arc<AsyncMutex<()>>,
    /// Base URL advertised as every cluster endpoint (the fakecloud server).
    pub endpoint: String,
    pub health_checks: Option<HealthCheckLookup>,
}

impl Core {
    pub async fn save(&self) {
        save_snapshot(
            &self.state,
            self.snapshot_store.clone(),
            &self.snapshot_lock,
        )
        .await;
    }

    /// Settle pending resources for the account before a handler reads
    /// state. Returns `true` if anything changed (so the caller persists).
    pub fn reconcile(&self, account: &str) -> bool {
        self.state.write().get_or_create(account).reconcile()
    }
}

/// Read-only verbs; any other operation mutates persisted state.
pub fn is_mutating(action: &str) -> bool {
    !["Get", "List", "Describe"]
        .iter()
        .any(|p| action.starts_with(p))
}

pub fn ok(v: Value) -> Result<AwsResponse, AwsServiceError> {
    Ok(AwsResponse::json_value(StatusCode::OK, v))
}

pub fn parse_body(req: &AwsRequest) -> Result<Value, AwsServiceError> {
    if req.body.is_empty() {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(&req.body)
        .map_err(|e| validation(&format!("Request body is malformed: {e}")))?;
    if v.is_object() {
        Ok(v)
    } else {
        Err(validation("Request body must be a JSON object."))
    }
}

pub fn validation(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::BAD_REQUEST, "ValidationException", msg)
}

/// Control-plane `ResourceNotFoundException` (`message` only).
pub fn not_found(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::NOT_FOUND, "ResourceNotFoundException", msg)
}

/// Control-plane `ConflictException` (`message` only).
pub fn conflict(msg: &str) -> AwsServiceError {
    AwsServiceError::aws_error(StatusCode::CONFLICT, "ConflictException", msg)
}

/// Cluster data-plane `ResourceNotFoundException`, which also requires
/// `resourceId` and `resourceType`.
pub fn cluster_not_found(msg: &str, resource_id: &str, resource_type: &str) -> AwsServiceError {
    AwsServiceError::aws_error_with_fields(
        StatusCode::NOT_FOUND,
        "ResourceNotFoundException",
        msg,
        vec![
            ("resourceId".to_string(), json_str(resource_id)),
            ("resourceType".to_string(), json_str(resource_type)),
        ],
    )
}

/// Cluster data-plane `ConflictException`, which also requires `resourceId`
/// and `resourceType`.
pub fn cluster_conflict(msg: &str, resource_id: &str, resource_type: &str) -> AwsServiceError {
    AwsServiceError::aws_error_with_fields(
        StatusCode::CONFLICT,
        "ConflictException",
        msg,
        vec![
            ("resourceId".to_string(), json_str(resource_id)),
            ("resourceType".to_string(), json_str(resource_type)),
        ],
    )
}

/// Encode a string as a JSON string literal so the error builder embeds it as
/// a string even when it happens to parse as another JSON value.
fn json_str(s: &str) -> String {
    Value::String(s.to_string()).to_string()
}

pub fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(k), decode(v))
        })
        .collect()
}

fn decode(s: &str) -> String {
    percent_decode_str(&s.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}

pub fn query_one<'a>(q: &'a [(String, String)], key: &str) -> Option<&'a str> {
    q.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

pub fn query_all(q: &[(String, String)], key: &str) -> Vec<String> {
    q.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}

/// Validate and read the `MaxResults` / `NextToken` pair (from the query
/// string or a JSON body). `max_limit` is the model's upper bound, if any.
pub fn page_params(
    max_results: Option<&str>,
    next_token: Option<&str>,
    max_limit: Option<i64>,
) -> Result<(usize, Option<String>), AwsServiceError> {
    let max = match max_results {
        None => usize::MAX,
        Some(v) => {
            let n: i64 = v
                .parse()
                .map_err(|_| validation("MaxResults must be an integer."))?;
            let hi = max_limit.unwrap_or(i64::MAX);
            if n < 1 || n > hi {
                return Err(validation(&format!(
                    "1 validation error detected: Value '{n}' at 'MaxResults' failed to satisfy constraint: Member must have value between 1 and {hi}"
                )));
            }
            n as usize
        }
    };
    Ok((max, next_token.map(String::from)))
}

/// Offset pagination over already-ordered items. An unrecognised `NextToken`
/// is a `ValidationException`.
pub fn paginate(
    items: &[Value],
    max: usize,
    next_token: Option<&str>,
) -> Result<(Vec<Value>, Option<String>), AwsServiceError> {
    paginate_checked(items, next_token, max)
        .map_err(|_| validation("The NextToken is not valid. Use the token from a previous call."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutating_classification() {
        assert!(is_mutating("CreateCluster"));
        assert!(is_mutating("UpdateRoutingControlStates"));
        assert!(!is_mutating("DescribeCluster"));
        assert!(!is_mutating("ListSafetyRules"));
        assert!(!is_mutating("GetRoutingControlState"));
    }

    #[test]
    fn page_params_enforce_range() {
        assert!(page_params(Some("0"), None, Some(1000)).is_err());
        assert!(page_params(Some("1001"), None, Some(1000)).is_err());
        assert_eq!(page_params(Some("5"), None, Some(1000)).unwrap().0, 5);
        assert_eq!(page_params(None, None, None).unwrap().0, usize::MAX);
    }

    #[test]
    fn query_decodes_repeated_keys() {
        let q = parse_query("TagKeys=a&TagKeys=b%20c&MaxResults=5");
        assert_eq!(query_all(&q, "TagKeys"), vec!["a", "b c"]);
        assert_eq!(query_one(&q, "MaxResults"), Some("5"));
    }
}
