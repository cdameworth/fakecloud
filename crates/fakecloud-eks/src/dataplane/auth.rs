//! IAM sign-in for an EKS cluster's Kubernetes API.
//!
//! EKS clusters authenticate `kubectl` with a bearer token that is a
//! presigned STS `GetCallerIdentity` URL (`aws eks get-token`,
//! aws-iam-authenticator, every AWS SDK's EKS auth helper):
//! `k8s-aws-v1.` + base64url(url), with the cluster name signed in as the
//! `x-k8s-aws-id` header. Each cluster's API server hands the token to
//! fakecloud through a token-review webhook; this module checks it against
//! fakecloud's own credentials and maps the caller to a Kubernetes user the
//! way EKS does: the cluster creator, access entries (API modes) and the
//! `aws-auth` ConfigMap (CONFIG_MAP modes).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::Engine;
use chrono::{DateTime, NaiveDateTime, Utc};
use fakecloud_core::auth::{is_root_bypass, CredentialResolver, PrincipalType};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Bearer-token prefix every EKS token carries.
pub const TOKEN_PREFIX: &str = "k8s-aws-v1.";

/// Header that binds a token to one cluster.
pub const CLUSTER_ID_HEADER: &str = "x-k8s-aws-id";

/// How long after signing a token is accepted (aws-iam-authenticator's rule,
/// whatever `X-Amz-Expires` says).
pub const TOKEN_LIFETIME_SECS: i64 = 15 * 60;

/// Hash of the empty payload: what Go SDK presigners sign in place of
/// `UNSIGNED-PAYLOAD` (the AWS CLI's choice). Both are accepted.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Why a token was rejected. The text goes to fakecloud's log, never to the
/// client (the API server only learns "unauthenticated").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("token is not an EKS token")]
    NotEksToken,
    #[error("token is not a presigned GetCallerIdentity URL: {0}")]
    Malformed(&'static str),
    #[error("token is expired")]
    Expired,
    #[error("token is not signed for this cluster")]
    WrongCluster,
    #[error("access key is unknown")]
    UnknownAccessKey,
    #[error("token signature does not match")]
    BadSignature,
    #[error("principal has no access to this cluster")]
    NoAccess,
}

/// A decoded (not yet verified) EKS token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedCall {
    pub host: String,
    pub path: String,
    /// Raw query string, as signed (still percent-encoded).
    pub raw_query: String,
    /// Decoded query parameters.
    pub params: HashMap<String, String>,
}

/// Decode a bearer token into the presigned URL it carries.
pub fn decode_token(token: &str) -> Result<PresignedCall, AuthError> {
    let payload = token
        .trim()
        .strip_prefix(TOKEN_PREFIX)
        .ok_or(AuthError::NotEksToken)?;
    let payload = payload.trim_end_matches('=');
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| AuthError::Malformed("not base64url"))?;
    let url = String::from_utf8(bytes).map_err(|_| AuthError::Malformed("not UTF-8"))?;
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or(AuthError::Malformed("not an http(s) URL"))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => return Err(AuthError::Malformed("no path")),
    };
    let (path, raw_query) = path_and_query
        .split_once('?')
        .ok_or(AuthError::Malformed("no query"))?;
    if authority.is_empty() || authority.contains('@') {
        return Err(AuthError::Malformed("bad host"));
    }
    let params = raw_query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (decode_component(k), decode_component(v))
        })
        .collect();
    Ok(PresignedCall {
        host: authority.to_string(),
        path: path.to_string(),
        raw_query: raw_query.to_string(),
        params,
    })
}

fn decode_component(s: &str) -> String {
    percent_encoding::percent_decode_str(&s.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}

/// The AWS identity a verified token belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The identity's own ARN (`...:assumed-role/R/session` for a role).
    pub arn: String,
    /// The IAM ARN access entries and `aws-auth` match on
    /// (`...:role/R` for an assumed role).
    pub canonical_arn: String,
    pub account_id: String,
    pub user_id: String,
    pub access_key_id: String,
    pub session_name: Option<String>,
}

/// Verify a decoded token for `cluster_name`.
///
/// With `verify_signatures` off (fakecloud's default) the token only has to
/// be a well-formed, unexpired presigned `GetCallerIdentity` URL, and its
/// access key decides who the caller is; `test`-style keys and keys fakecloud
/// does not know are the account root of `default_account`, like every other
/// fakecloud API. With it on, the signature is checked against the key's
/// secret with the cluster name as `x-k8s-aws-id`, and unknown keys fail.
pub fn verify_token(
    call: &PresignedCall,
    cluster_name: &str,
    default_account: &str,
    resolver: Option<&dyn CredentialResolver>,
    verify_signatures: bool,
    now: DateTime<Utc>,
) -> Result<Caller, AuthError> {
    if call.path != "/" {
        return Err(AuthError::Malformed("path is not /"));
    }
    if call.params.get("Action").map(String::as_str) != Some("GetCallerIdentity") {
        return Err(AuthError::Malformed("action is not GetCallerIdentity"));
    }
    let parsed = fakecloud_aws::sigv4::parse_sigv4_presigned(&call.params)
        .ok_or(AuthError::Malformed("missing SigV4 query parameters"))?;
    if !parsed.signed_headers.iter().any(|h| h == CLUSTER_ID_HEADER) {
        return Err(AuthError::WrongCluster);
    }
    let signed_at = NaiveDateTime::parse_from_str(&parsed.amz_date, "%Y%m%dT%H%M%SZ")
        .map_err(|_| AuthError::Malformed("bad X-Amz-Date"))?
        .and_utc();
    let age = (now - signed_at).num_seconds();
    if !(-300..=TOKEN_LIFETIME_SECS).contains(&age) {
        return Err(AuthError::Expired);
    }

    let akid = parsed.access_key.clone();
    let resolved = if is_root_bypass(&akid) {
        None
    } else {
        resolver.and_then(|r| r.resolve(&akid))
    };

    if verify_signatures && !is_root_bypass(&akid) {
        let cred = resolved.as_ref().ok_or(AuthError::UnknownAccessKey)?;
        let base = vec![
            ("host".to_string(), call.host.clone()),
            (CLUSTER_ID_HEADER.to_string(), cluster_name.to_string()),
        ];
        let mut go_style = base.clone();
        go_style.push(("x-amz-content-sha256".to_string(), EMPTY_SHA256.to_string()));
        let signed = [base, go_style].iter().any(|headers| {
            let req = fakecloud_aws::sigv4::VerifyRequest {
                method: "GET",
                path: &call.path,
                query: &call.raw_query,
                headers,
                body: b"",
            };
            // The 15-minute window above is the token's lifetime; check the
            // signature as of signing time so a short X-Amz-Expires (the CLI
            // signs 60s) does not cut it shorter.
            fakecloud_aws::sigv4::verify(&parsed, &req, &cred.secret_access_key, signed_at).is_ok()
        });
        if !signed {
            return Err(AuthError::BadSignature);
        }
    }

    Ok(match resolved {
        Some(cred) => {
            let p = &cred.principal;
            let (canonical_arn, session_name) = match p.principal_type {
                PrincipalType::AssumedRole => (
                    cred.role_arn
                        .clone()
                        .unwrap_or_else(|| role_arn_from_session(&p.arn)),
                    p.arn.rsplit('/').next().map(str::to_string),
                ),
                _ => (p.arn.clone(), None),
            };
            Caller {
                arn: p.arn.clone(),
                canonical_arn,
                account_id: p.account_id.clone(),
                user_id: p.user_id.clone(),
                access_key_id: akid,
                session_name,
            }
        }
        None => {
            let root = format!("arn:aws:iam::{default_account}:root");
            Caller {
                arn: root.clone(),
                canonical_arn: root,
                account_id: default_account.to_string(),
                user_id: default_account.to_string(),
                access_key_id: akid,
                session_name: None,
            }
        }
    })
}

/// `arn:aws:sts::A:assumed-role/R/S` -> `arn:aws:iam::A:role/R`.
pub fn role_arn_from_session(session_arn: &str) -> String {
    let parts: Vec<&str> = session_arn.splitn(6, ':').collect();
    if parts.len() == 6 {
        if let Some(rest) = parts[5].strip_prefix("assumed-role/") {
            if let Some((role, _)) = rest.rsplit_once('/') {
                return format!("arn:{}:iam::{}:role/{}", parts[1], parts[4], role);
            }
        }
    }
    session_arn.to_string()
}

/// One access entry, as sign-in needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryView {
    pub principal_arn: String,
    pub username: String,
    pub kubernetes_groups: Vec<String>,
    pub type_: String,
    /// `(policy ARN, access scope)` pairs.
    pub policies: Vec<(String, Value)>,
}

/// What sign-in needs to know about a cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterAuth {
    pub account_id: String,
    /// `CONFIG_MAP`, `API` or `API_AND_CONFIG_MAP`.
    pub authentication_mode: String,
    pub creator_arn: Option<String>,
    pub creator_is_admin: bool,
    pub access_entries: Vec<EntryView>,
}

/// One `mapRoles` / `mapUsers` row of the `aws-auth` ConfigMap.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AwsAuthMapping {
    pub arn: String,
    pub username: Option<String>,
    pub groups: Vec<String>,
}

/// The `aws-auth` ConfigMap's identity mappings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AwsAuth {
    pub roles: Vec<AwsAuthMapping>,
    pub users: Vec<AwsAuthMapping>,
    pub accounts: Vec<String>,
}

/// Parse `aws-auth` from `kubectl get configmap aws-auth -o json` output.
pub fn parse_aws_auth(configmap: &Value) -> AwsAuth {
    let data = &configmap["data"];
    let rows = |key: &str, arn_key: &str| -> Vec<AwsAuthMapping> {
        let Some(text) = data.get(key).and_then(Value::as_str) else {
            return Vec::new();
        };
        let parsed: Vec<serde_yaml::Value> = serde_yaml::from_str(text).unwrap_or_default();
        parsed
            .into_iter()
            .filter_map(|row| {
                let arn = row.get(arn_key)?.as_str()?.to_string();
                Some(AwsAuthMapping {
                    arn,
                    username: row
                        .get("username")
                        .and_then(|u| u.as_str())
                        .map(str::to_string),
                    groups: row
                        .get("groups")
                        .and_then(|g| g.as_sequence())
                        .map(|g| {
                            g.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect()
    };
    let accounts = data
        .get("mapAccounts")
        .and_then(Value::as_str)
        .and_then(|t| serde_yaml::from_str::<Vec<serde_yaml::Value>>(t).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| match a {
            serde_yaml::Value::String(s) => Some(s),
            serde_yaml::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .collect();
    AwsAuth {
        roles: rows("mapRoles", "rolearn"),
        users: rows("mapUsers", "userarn"),
        accounts,
    }
}

/// The Kubernetes user a caller signs in as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeUser {
    pub username: String,
    pub uid: String,
    pub groups: Vec<String>,
    pub extra: BTreeMap<String, Vec<String>>,
}

/// Map a verified caller to a Kubernetes user, as EKS does. `None` when the
/// caller has no access to the cluster.
pub fn map_caller(
    caller: &Caller,
    cluster: &ClusterAuth,
    aws_auth: Option<&AwsAuth>,
) -> Option<KubeUser> {
    let mode = cluster.authentication_mode.as_str();
    let api_mode = mode == "API" || mode == "API_AND_CONFIG_MAP";
    let config_map_mode = mode == "CONFIG_MAP" || mode == "API_AND_CONFIG_MAP";

    let mut username: Option<String> = None;
    let mut groups: BTreeSet<String> = BTreeSet::new();

    let is_creator = cluster
        .creator_arn
        .as_deref()
        .is_some_and(|c| c == caller.canonical_arn || c == caller.arn);
    if is_creator && cluster.creator_is_admin {
        username = Some(caller.arn.clone());
        groups.insert("system:masters".to_string());
    }

    if api_mode {
        if let Some(entry) = cluster
            .access_entries
            .iter()
            .find(|e| e.principal_arn == caller.canonical_arn || e.principal_arn == caller.arn)
        {
            if entry.type_ == "STANDARD" {
                username = Some(render_username(&entry.username, caller));
                groups.extend(entry.kubernetes_groups.iter().cloned());
                if !entry.policies.is_empty() {
                    groups.insert(access_entry_group(&entry.principal_arn));
                }
            }
        }
    }

    if username.is_none() && config_map_mode {
        if let Some(map) = aws_auth {
            let row = map
                .roles
                .iter()
                .find(|r| r.arn == caller.canonical_arn)
                .or_else(|| map.users.iter().find(|u| u.arn == caller.arn));
            if let Some(row) = row {
                username = Some(
                    row.username
                        .as_deref()
                        .map(|u| render_username(u, caller))
                        .unwrap_or_else(|| caller.arn.clone()),
                );
                groups.extend(row.groups.iter().cloned());
            } else if map.accounts.iter().any(|a| a == &caller.account_id) {
                username = Some(caller.arn.clone());
            }
        }
    }

    let username = username?;
    groups.insert("system:authenticated".to_string());
    let mut extra = BTreeMap::new();
    extra.insert("arn".to_string(), vec![caller.arn.clone()]);
    extra.insert(
        "canonicalArn".to_string(),
        vec![caller.canonical_arn.clone()],
    );
    extra.insert(
        "accessKeyId".to_string(),
        vec![caller.access_key_id.clone()],
    );
    extra.insert("principalId".to_string(), vec![caller.user_id.clone()]);
    if let Some(s) = &caller.session_name {
        extra.insert("sessionName".to_string(), vec![s.clone()]);
    }
    Some(KubeUser {
        username,
        uid: format!(
            "aws-iam-authenticator:{}:{}",
            caller.account_id, caller.user_id
        ),
        groups: groups.into_iter().collect(),
        extra,
    })
}

/// Fill an EKS username template (`{{AccountID}}`, `{{SessionName}}`,
/// `{{SessionNameRaw}}`, `{{AccessKeyID}}`).
pub fn render_username(template: &str, caller: &Caller) -> String {
    let session_raw = caller.session_name.clone().unwrap_or_default();
    // EKS replaces `@` in session names (they're common: email addresses) so
    // the result stays a valid Kubernetes username.
    let session = session_raw.replace('@', "-");
    template
        .replace("{{AccountID}}", &caller.account_id)
        .replace("{{SessionNameRaw}}", &session_raw)
        .replace("{{SessionName}}", &session)
        .replace("{{AccessKeyID}}", &caller.access_key_id)
}

/// The Kubernetes group an access entry's access policies are bound to.
pub fn access_entry_group(principal_arn: &str) -> String {
    let digest = Sha256::digest(principal_arn.as_bytes());
    let short: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("fakecloud:eks-access-entry:{short}")
}

/// The `TokenReview` answer for the API server.
pub fn token_review_response(user: Option<&KubeUser>) -> Value {
    match user {
        Some(u) => json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "status": {
                "authenticated": true,
                "user": {
                    "username": u.username,
                    "uid": u.uid,
                    "groups": u.groups,
                    "extra": u.extra,
                }
            }
        }),
        None => json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "status": { "authenticated": false }
        }),
    }
}

/// The bearer token inside a `TokenReview` request body.
pub fn token_from_review(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    v["spec"]["token"].as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fakecloud_core::auth::{Principal, ResolvedCredential};

    const SECRET: &str = "secretsecretsecretsecretsecretsecret0000";

    /// Presign `GetCallerIdentity` for `cluster` the way `aws eks get-token`
    /// does (UNSIGNED-PAYLOAD) or the Go authenticator does (empty hash).
    fn token(akid: &str, cluster: &str, at: DateTime<Utc>, go_style: bool) -> String {
        let host = "sts.us-east-1.amazonaws.com";
        let amz_date = at.format("%Y%m%dT%H%M%SZ").to_string();
        let date = &amz_date[..8];
        let scope = format!("{date}/us-east-1/sts/aws4_request");
        let enc = |s: &str| {
            percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
                .replace("%2D", "-")
                .replace("%5F", "_")
                .replace("%2E", ".")
                .replace("%7E", "~")
        };
        let mut params = [
            ("Action".to_string(), "GetCallerIdentity".to_string()),
            ("Version".to_string(), "2011-06-15".to_string()),
            (
                "X-Amz-Algorithm".to_string(),
                "AWS4-HMAC-SHA256".to_string(),
            ),
            (
                "X-Amz-Credential".to_string(),
                enc(&format!("{akid}/{scope}")),
            ),
            ("X-Amz-Date".to_string(), amz_date.clone()),
            ("X-Amz-Expires".to_string(), "60".to_string()),
            ("X-Amz-SignedHeaders".to_string(), enc("host;x-k8s-aws-id")),
        ];
        params.sort();
        let query = params
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let payload = if go_style {
            EMPTY_SHA256
        } else {
            "UNSIGNED-PAYLOAD"
        };
        let canonical = format!(
            "GET\n/\n{query}\nhost:{host}\nx-k8s-aws-id:{cluster}\n\nhost;x-k8s-aws-id\n{payload}"
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let sig = fakecloud_aws::sigv4::sign_string(SECRET, date, "us-east-1", "sts", &to_sign);
        let url = format!("https://{host}/?{query}&X-Amz-Signature={sig}");
        format!(
            "{TOKEN_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url)
        )
    }

    struct Keys;
    impl CredentialResolver for Keys {
        fn resolve(&self, akid: &str) -> Option<ResolvedCredential> {
            let (arn, user_id, ty, role_arn) = match akid {
                "AKIAUSER" => (
                    "arn:aws:iam::111122223333:user/alice",
                    "AIDAALICE",
                    PrincipalType::User,
                    None,
                ),
                "ASIAROLE" => (
                    "arn:aws:sts::111122223333:assumed-role/dev/bob@example.com",
                    "AROADEV:bob@example.com",
                    PrincipalType::AssumedRole,
                    Some("arn:aws:iam::111122223333:role/dev".to_string()),
                ),
                _ => return None,
            };
            Some(ResolvedCredential {
                secret_access_key: SECRET.to_string(),
                session_token: None,
                principal: Principal {
                    arn: arn.to_string(),
                    user_id: user_id.to_string(),
                    account_id: "111122223333".to_string(),
                    principal_type: ty,
                    source_identity: None,
                    tags: None,
                },
                session_policies: vec![],
                mfa_present: false,
                token_issued_at: None,
                federated_provider: None,
                role_arn,
                federated_parent_arn: None,
            })
        }
    }

    fn check(
        tok: &str,
        cluster: &str,
        verify: bool,
        now: DateTime<Utc>,
    ) -> Result<Caller, AuthError> {
        let call = decode_token(tok)?;
        verify_token(&call, cluster, "000000000000", Some(&Keys), verify, now)
    }

    #[test]
    fn cli_and_go_tokens_verify() {
        let now = Utc::now();
        for go in [false, true] {
            let c = check(&token("AKIAUSER", "prod", now, go), "prod", true, now).unwrap();
            assert_eq!(c.arn, "arn:aws:iam::111122223333:user/alice");
            assert_eq!(c.canonical_arn, c.arn);
        }
    }

    #[test]
    fn assumed_role_maps_to_its_role() {
        let now = Utc::now();
        let c = check(&token("ASIAROLE", "prod", now, false), "prod", true, now).unwrap();
        assert_eq!(c.canonical_arn, "arn:aws:iam::111122223333:role/dev");
        assert_eq!(c.session_name.as_deref(), Some("bob@example.com"));
    }

    #[test]
    fn token_for_another_cluster_is_rejected_when_verifying() {
        let now = Utc::now();
        let tok = token("AKIAUSER", "prod", now, false);
        assert_eq!(check(&tok, "dev", true, now), Err(AuthError::BadSignature));
        // Without signature checks the cluster binding can't be checked.
        assert!(check(&tok, "dev", false, now).is_ok());
    }

    #[test]
    fn tokens_live_fifteen_minutes() {
        let signed = Utc::now() - chrono::Duration::minutes(14);
        let tok = token("AKIAUSER", "prod", signed, false);
        assert!(check(&tok, "prod", true, Utc::now()).is_ok());
        let old = token(
            "AKIAUSER",
            "prod",
            Utc::now() - chrono::Duration::minutes(16),
            false,
        );
        assert_eq!(
            check(&old, "prod", true, Utc::now()),
            Err(AuthError::Expired)
        );
    }

    #[test]
    fn unknown_keys_fail_only_when_verifying() {
        let now = Utc::now();
        let tok = token("AKIANOBODY", "prod", now, false);
        assert_eq!(
            check(&tok, "prod", true, now),
            Err(AuthError::UnknownAccessKey)
        );
        let c = check(&tok, "prod", false, now).unwrap();
        assert_eq!(c.arn, "arn:aws:iam::000000000000:root");
        // `test` keys are the account root even with signature checks on.
        let c = check(&token("test", "prod", now, false), "prod", true, now).unwrap();
        assert_eq!(c.arn, "arn:aws:iam::000000000000:root");
    }

    #[test]
    fn garbage_is_not_a_token() {
        assert_eq!(decode_token("abc"), Err(AuthError::NotEksToken));
        assert!(decode_token("k8s-aws-v1.!!!").is_err());
        let not_gci = format!(
            "{TOKEN_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode("https://sts.amazonaws.com/?Action=AssumeRole")
        );
        let call = decode_token(&not_gci).unwrap();
        assert!(verify_token(&call, "c", "0", None, false, Utc::now()).is_err());
    }

    fn caller(arn: &str, canonical: &str, session: Option<&str>) -> Caller {
        Caller {
            arn: arn.into(),
            canonical_arn: canonical.into(),
            account_id: "111122223333".into(),
            user_id: "AID".into(),
            access_key_id: "AKIA".into(),
            session_name: session.map(Into::into),
        }
    }

    fn cluster(mode: &str) -> ClusterAuth {
        ClusterAuth {
            account_id: "111122223333".into(),
            authentication_mode: mode.into(),
            creator_arn: Some("arn:aws:iam::111122223333:role/admin".into()),
            creator_is_admin: true,
            access_entries: vec![EntryView {
                principal_arn: "arn:aws:iam::111122223333:role/dev".into(),
                username: "arn:aws:sts::{{AccountID}}:assumed-role/dev/{{SessionName}}".into(),
                kubernetes_groups: vec!["devs".into()],
                type_: "STANDARD".into(),
                policies: vec![(
                    "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy".into(),
                    json!({"type": "cluster"}),
                )],
            }],
        }
    }

    #[test]
    fn creator_is_cluster_admin() {
        let c = caller(
            "arn:aws:sts::111122223333:assumed-role/admin/s",
            "arn:aws:iam::111122223333:role/admin",
            Some("s"),
        );
        let u = map_caller(&c, &cluster("CONFIG_MAP"), None).unwrap();
        assert!(u.groups.contains(&"system:masters".to_string()));
        let mut no_bootstrap = cluster("CONFIG_MAP");
        no_bootstrap.creator_is_admin = false;
        assert!(map_caller(&c, &no_bootstrap, None).is_none());
    }

    #[test]
    fn access_entries_apply_in_api_modes_only() {
        let c = caller(
            "arn:aws:sts::111122223333:assumed-role/dev/bob@example.com",
            "arn:aws:iam::111122223333:role/dev",
            Some("bob@example.com"),
        );
        let u = map_caller(&c, &cluster("API"), None).unwrap();
        assert_eq!(
            u.username,
            "arn:aws:sts::111122223333:assumed-role/dev/bob-example.com"
        );
        assert!(u.groups.contains(&"devs".to_string()));
        assert!(u
            .groups
            .contains(&access_entry_group("arn:aws:iam::111122223333:role/dev")));
        assert!(map_caller(&c, &cluster("CONFIG_MAP"), None).is_none());
    }

    #[test]
    fn aws_auth_maps_roles_users_and_accounts() {
        let cm = json!({"data": {
            "mapRoles": "- rolearn: arn:aws:iam::111122223333:role/ops\n  username: ops:{{SessionName}}\n  groups:\n    - system:masters\n",
            "mapUsers": "- userarn: arn:aws:iam::111122223333:user/carol\n  groups: [viewers]\n",
            "mapAccounts": "- \"444455556666\"\n"
        }});
        let auth = parse_aws_auth(&cm);
        assert_eq!(auth.roles.len(), 1);
        assert_eq!(auth.accounts, vec!["444455556666"]);

        let ops = caller(
            "arn:aws:sts::111122223333:assumed-role/ops/x",
            "arn:aws:iam::111122223333:role/ops",
            Some("x"),
        );
        let u = map_caller(&ops, &cluster("API_AND_CONFIG_MAP"), Some(&auth)).unwrap();
        assert_eq!(u.username, "ops:x");
        assert!(u.groups.contains(&"system:masters".to_string()));
        assert!(map_caller(&ops, &cluster("API"), Some(&auth)).is_none());

        let carol = caller(
            "arn:aws:iam::111122223333:user/carol",
            "arn:aws:iam::111122223333:user/carol",
            None,
        );
        let u = map_caller(&carol, &cluster("CONFIG_MAP"), Some(&auth)).unwrap();
        assert_eq!(u.username, carol.arn);
        assert!(u.groups.contains(&"viewers".to_string()));
    }

    #[test]
    fn token_review_round_trip() {
        let body = br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":"k8s-aws-v1.abc"}}"#;
        assert_eq!(token_from_review(body).as_deref(), Some("k8s-aws-v1.abc"));
        let denied = token_review_response(None);
        assert_eq!(denied["status"]["authenticated"], false);
        let user = KubeUser {
            username: "u".into(),
            uid: "id".into(),
            groups: vec!["g".into()],
            extra: BTreeMap::new(),
        };
        let ok = token_review_response(Some(&user));
        assert_eq!(ok["status"]["user"]["username"], "u");
    }
}
