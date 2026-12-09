//! Amazon Bedrock AgentCore control plane (`bedrock-agentcore-control`),
//! restJson1. Requests are routed by method and path from the Smithy model's
//! `@http` traits, labels and query parameters are merged into the input,
//! the input is validated against the model, and the handler's result is
//! projected onto the declared output shape.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use serde_json::{Map, Value};
use tokio::sync::Mutex as AsyncMutex;

use fakecloud_core::service::{AwsRequest, AwsResponse, AwsService, AwsServiceError};
use fakecloud_persistence::SnapshotStore;

use crate::engine::{self, Ctx, Fail};
use crate::model::{model, Kind, Operation};
use crate::state::SharedAgentCoreControlState;
use crate::{hooks, special, validate};

pub const SERVICE_NAME: &str = "bedrock-agentcore-control";

/// Every operation of the control plane, in model order.
pub fn actions() -> &'static [&'static str] {
    static ACTIONS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    ACTIONS.get_or_init(|| model().operations.iter().map(|o| o.name.as_str()).collect())
}

pub struct AgentCoreControlService {
    state: SharedAgentCoreControlState,
    snapshot_store: Option<Arc<dyn SnapshotStore>>,
    snapshot_lock: Arc<AsyncMutex<()>>,
}

impl AgentCoreControlService {
    pub fn new(state: SharedAgentCoreControlState) -> Self {
        Self {
            state,
            snapshot_store: None,
            snapshot_lock: Arc::new(AsyncMutex::new(())),
        }
    }

    pub fn with_snapshot_store(mut self, store: Arc<dyn SnapshotStore>) -> Self {
        self.snapshot_store = Some(store);
        self
    }

    /// A hook that writes this service's snapshot, for callers (such as
    /// CloudFormation) that change its state outside `handle`.
    pub fn snapshot_hook(&self) -> Option<fakecloud_persistence::SnapshotHook> {
        let store = self.snapshot_store.clone()?;
        let state = self.state.clone();
        let lock = self.snapshot_lock.clone();
        Some(Arc::new(move || {
            let state = state.clone();
            let store = store.clone();
            let lock = lock.clone();
            Box::pin(async move {
                crate::persistence::save_snapshot(&state, Some(store), &lock).await;
            })
        }))
    }

    async fn save(&self) {
        crate::persistence::save_snapshot(
            &self.state,
            self.snapshot_store.clone(),
            &self.snapshot_lock,
        )
        .await;
    }
}

/// The request path split on `/`, keeping interior empty segments so an
/// empty label still reaches its operation and fails validation.
fn raw_segments(raw_path: &str) -> Vec<String> {
    let mut segs: Vec<String> = raw_path
        .trim_start_matches('/')
        .split('/')
        .map(str::to_string)
        .collect();
    if segs.len() > 1 && segs.last().is_some_and(String::is_empty) {
        segs.pop();
    }
    segs
}

fn http_status(code: &str) -> StatusCode {
    match code {
        "ResourceNotFoundException" => StatusCode::NOT_FOUND,
        "ConflictException" => StatusCode::CONFLICT,
        "AccessDeniedException" => StatusCode::FORBIDDEN,
        "ServiceQuotaExceededException" => StatusCode::PAYMENT_REQUIRED,
        "ThrottlingException" => StatusCode::TOO_MANY_REQUESTS,
        "InternalServerException" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

/// Turn a failure into the error the operation declares. When the operation
/// does not declare the natural code (some deletes declare no
/// `ValidationException`, some creates no `ResourceNotFoundException`), the
/// closest declared client error is used instead.
pub fn to_error(op: &Operation, fail: Fail) -> AwsServiceError {
    let declared = |c: &str| op.errors.iter().any(|e| e == c);
    let order: [&'static str; 3] = match fail.code {
        "ConflictException" => [
            "ConflictException",
            "ValidationException",
            "ResourceNotFoundException",
        ],
        "ResourceNotFoundException" => [
            "ResourceNotFoundException",
            "ValidationException",
            "ConflictException",
        ],
        _ => [
            "ValidationException",
            "ResourceNotFoundException",
            "ConflictException",
        ],
    };
    let code = if declared(fail.code) {
        fail.code
    } else {
        order.into_iter().find(|c| declared(c)).unwrap_or(fail.code)
    };
    let fields = if code == "ValidationException" {
        let mut f = fail.fields;
        if !f.iter().any(|(k, _)| k == "reason") {
            f.push(("reason".into(), "FieldValidationFailed".into()));
        }
        f
    } else {
        Vec::new()
    };
    AwsServiceError::aws_error_with_fields(http_status(code), code, fail.message, fields)
}

/// Merge labels, query parameters and the JSON body into one input object
/// keyed by member name.
fn build_input(
    op: &Operation,
    req: &AwsRequest,
    labels: Vec<(String, String)>,
) -> Result<Value, Fail> {
    let mut input = match req.json_body() {
        Value::Object(o) => o,
        Value::Null => Map::new(),
        _ if req.body.is_empty() => Map::new(),
        _ => return Err(Fail::validation("The request body is not a JSON object")),
    };
    let m = model();
    let shape = op.input.as_ref().and_then(|i| m.shape_ref(i));
    for (name, raw) in labels {
        input.insert(
            name,
            Value::String(fakecloud_core::path::percent_decode_segment(&raw)),
        );
    }
    for mem in shape.map(|s| s.members.as_slice()).unwrap_or_default() {
        let Some(q) = &mem.query else { continue };
        let values = req.query_param_all(q);
        if values.is_empty() {
            continue;
        }
        let v = match m.kind(&mem.target) {
            Kind::List => Value::Array(values.into_iter().map(Value::String).collect()),
            Kind::Integer => {
                let n: i64 = values[0].parse().map_err(|_| {
                    Fail::validation(format!("Value at '{}' must be an integer", mem.name))
                })?;
                Value::from(n)
            }
            Kind::Boolean => Value::Bool(values[0] == "true"),
            _ => Value::String(values[0].clone()),
        };
        input.insert(mem.name.clone(), v);
    }
    Ok(Value::Object(input))
}

fn validation_fail(errors: &[validate::FieldError]) -> Fail {
    let mut f = Fail::validation(validate::message(errors));
    let list: Vec<Value> = errors
        .iter()
        .map(|e| serde_json::json!({"name": e.path, "message": e.message}))
        .collect();
    f.fields.push((
        "fieldList".into(),
        serde_json::to_string(&list).unwrap_or_default(),
    ));
    f
}

fn is_mutating(op: &Operation) -> bool {
    let read = ["Get", "List"].iter().any(|p| op.name.starts_with(p));
    !read || op.name == "GetTokenVault"
}

impl AgentCoreControlService {
    /// Route, validate and run one request; `Err` carries the operation the
    /// failure belongs to, when one was found.
    fn execute(
        &self,
        req: &AwsRequest,
    ) -> Result<(&'static Operation, Value), (Option<&'static Operation>, Fail)> {
        let m = model();
        let segs = raw_segments(&req.raw_path);
        let Some((op, labels)) = m.route(req.method.as_str(), &segs) else {
            return Err((None, Fail::new("UnknownOperationException", "")));
        };
        let input = build_input(op, req, labels).map_err(|f| (Some(op), f))?;
        if let Some(shape) = &op.input {
            let errors = validate::validate(shape, &input);
            if !errors.is_empty() {
                return Err((Some(op), validation_fail(&errors)));
            }
        }
        let mut guard = self.state.write();
        let account = guard.get_or_create(&req.account_id);
        let region_state = account.region(&req.region);
        hooks::seed(&req.region, &req.account_id, region_state);
        let ctx = Ctx {
            op,
            input: &input,
            region: &req.region,
            account: &req.account_id,
        };
        let result = engine::run(&ctx, region_state)
            .or_else(|| special::run(&ctx, region_state))
            .unwrap_or_else(|| Err(Fail::new("InternalServerException", "unhandled operation")));
        result.map(|v| (op, v)).map_err(|f| (Some(op), f))
    }
}

#[async_trait]
impl AwsService for AgentCoreControlService {
    fn service_name(&self) -> &str {
        SERVICE_NAME
    }

    async fn handle(&self, req: AwsRequest) -> Result<AwsResponse, AwsServiceError> {
        match self.execute(&req) {
            Ok((op, body)) => {
                if is_mutating(op) {
                    self.save().await;
                }
                let status = StatusCode::from_u16(op.code).unwrap_or(StatusCode::OK);
                if status == StatusCode::NO_CONTENT {
                    return Ok(AwsResponse::json(status, Bytes::new()));
                }
                Ok(AwsResponse::json_value(status, body))
            }
            Err((None, _)) => Err(AwsServiceError::action_not_implemented(
                SERVICE_NAME,
                &format!("{} {}", req.method, req.raw_path),
            )),
            Err((Some(op), fail)) => Err(to_error(op, fail)),
        }
    }

    fn supported_actions(&self) -> &[&str] {
        actions()
    }
}
