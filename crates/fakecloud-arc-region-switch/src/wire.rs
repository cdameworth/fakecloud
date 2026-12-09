//! Response framing for both of the service's protocols.
//!
//! ARC Region switch advertises `awsJson1_0` and `rpcv2Cbor`. Handlers build
//! awsJson documents (timestamps as epoch seconds). For an rpcv2Cbor caller the
//! document is re-rendered against the operation's output shape, so a
//! timestamp becomes a tag-1 value and a `Float` member a CBOR float even when
//! its value happens to be whole -- what the SDK's typed decoder requires.

use serde_json::Value;

use fakecloud_core::cbor::{self, CborValue};
use fakecloud_core::service::{AwsRequest, AwsResponse};

use crate::model::model;

/// Whether the request arrived over rpcv2Cbor.
pub(crate) fn is_cbor(req: &AwsRequest) -> bool {
    req.headers
        .get(cbor::SMITHY_PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(cbor::RPC_V2_CBOR))
}

/// Frame `body` (an instance of `op`'s output shape) for the caller's protocol.
pub(crate) fn respond(req: &AwsRequest, op: &str, body: Value) -> AwsResponse {
    if !is_cbor(req) {
        return AwsResponse::ok_json(body);
    }
    let rendered = match model().output_of(op) {
        Some(output) => render(output, &body),
        None => cbor::json_to_cbor(&body),
    };
    AwsResponse {
        status: http::StatusCode::OK,
        content_type: cbor::CBOR_CONTENT_TYPE.to_string(),
        body: fakecloud_core::service::ResponseBody::Bytes(cbor::encode(&rendered).into()),
        headers: http::HeaderMap::new(),
    }
}

/// Render an awsJson value as CBOR typed by the shape `id`.
pub(crate) fn render(id: &str, value: &Value) -> CborValue {
    let m = model();
    match (m.kind_of(id), value) {
        (_, Value::Null) => CborValue::Null,
        ("structure" | "union", Value::Object(obj)) => {
            let Some(shape) = m.shape(id) else {
                return cbor::json_to_cbor(value);
            };
            let mut entries = Vec::new();
            for (name, member) in &shape.members {
                if let Some(v) = obj.get(name).filter(|v| !v.is_null()) {
                    entries.push((CborValue::Text(name.clone()), render(&member.target, v)));
                }
            }
            CborValue::Map(entries)
        }
        ("list", Value::Array(items)) => {
            let target = m.shape(id).and_then(|s| s.list_member.clone());
            CborValue::Array(
                items
                    .iter()
                    .map(|v| match &target {
                        Some(t) => render(t, v),
                        None => cbor::json_to_cbor(v),
                    })
                    .collect(),
            )
        }
        ("map", Value::Object(obj)) => {
            let target = m.shape(id).and_then(|s| s.map_value.clone());
            CborValue::Map(
                obj.iter()
                    .map(|(k, v)| {
                        let rendered = match &target {
                            Some(t) => render(t, v),
                            None => cbor::json_to_cbor(v),
                        };
                        (CborValue::Text(k.clone()), rendered)
                    })
                    .collect(),
            )
        }
        ("timestamp", Value::Number(n)) => cbor::timestamp(n.as_f64().unwrap_or_default()),
        ("float" | "double", Value::Number(n)) => CborValue::Float(n.as_f64().unwrap_or_default()),
        ("integer" | "long" | "short" | "byte", Value::Number(n)) => match n.as_i64() {
            Some(i) => CborValue::Integer(i.into()),
            None => CborValue::Integer((n.as_f64().unwrap_or_default() as i64).into()),
        },
        _ => cbor::json_to_cbor(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::id;
    use serde_json::json;

    fn field<'a>(v: &'a CborValue, key: &str) -> &'a CborValue {
        let CborValue::Map(entries) = v else {
            panic!("not a map: {v:?}")
        };
        &entries
            .iter()
            .find(|(k, _)| k == &CborValue::Text(key.to_string()))
            .unwrap_or_else(|| panic!("no {key}"))
            .1
    }

    #[test]
    fn timestamps_are_tagged_and_floats_stay_floats() {
        let plan = json!({
            "arn": "arn:aws:arc-region-switch::123456789012:plan/p:abcdef",
            "updatedAt": 1_700_000_000.5,
            "recoveryTimeObjectiveMinutes": 30,
            "workflows": [{
                "workflowTargetAction": "activate",
                "steps": [{
                    "name": "l",
                    "executionBlockType": "CustomActionLambda",
                    "executionBlockConfiguration": {"customActionLambdaConfig": {
                        "lambdas": [{"arn": "arn:aws:lambda:us-east-1:123456789012:function:f"}],
                        "retryIntervalMinutes": 5,
                        "regionToRun": "activatingRegion"
                    }}
                }]
            }]
        });
        let c = render(&id("Plan"), &plan);
        assert_eq!(
            field(&c, "updatedAt"),
            &CborValue::Tag(1, Box::new(CborValue::Float(1_700_000_000.5)))
        );
        assert_eq!(
            field(&c, "recoveryTimeObjectiveMinutes"),
            &CborValue::Integer(30.into())
        );
        let CborValue::Array(wfs) = field(&c, "workflows") else {
            panic!()
        };
        let CborValue::Array(steps) = field(&wfs[0], "steps") else {
            panic!()
        };
        let cfg = field(
            field(&steps[0], "executionBlockConfiguration"),
            "customActionLambdaConfig",
        );
        assert_eq!(field(cfg, "retryIntervalMinutes"), &CborValue::Float(5.0));
    }

    #[test]
    fn unknown_members_are_dropped() {
        let c = render(&id("StepState"), &json!({"name": "x", "internal": 1}));
        let CborValue::Map(entries) = c else { panic!() };
        assert_eq!(entries.len(), 1);
    }
}
