//! The resource kinds of the AgentCore control plane and how each one is
//! named, keyed and addressed. The generic engine drives every CRUD
//! operation from this table; behaviour that differs per kind lives in
//! `hooks.rs`.

use rand::Rng;

/// How a new resource's identifier is generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdStyle {
    /// `<name>-<10 alphanumerics>`, the name trimmed to the given length.
    NameSuffix(usize),
    /// Lower-case `<name>-<10 lower-case alphanumerics>` (gateways, payments).
    Lower,
    /// `<name>-<10 of [a-z0-9]>` (policy engines, policies, generations).
    Policy,
    /// A random alphanumeric string of the given length.
    Alnum(usize),
    /// A random UUID.
    Uuid,
    /// The resource's name is its identifier (identity resources).
    Name,
    /// Taken from the named input field when given, else 12 alphanumerics.
    Given(&'static str),
}

/// How a versioned kind numbers its versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Versioning {
    /// `1`, `2`, ... stored in the named field.
    Counter(&'static str),
    /// A fresh UUID per version stored in the named field.
    Uuid(&'static str),
}

impl Versioning {
    pub fn field(&self) -> &'static str {
        match self {
            Versioning::Counter(f) | Versioning::Uuid(f) => f,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Spec {
    pub kind: &'static str,
    /// Field prefix: the record gets `<prefix>Id`, `<prefix>Arn` and
    /// `<prefix>Name` aliases next to `id`, `arn` and `name`.
    pub prefix: &'static str,
    pub create: Option<&'static str>,
    pub gets: &'static [&'static str],
    pub update: Option<&'static str>,
    pub delete: Option<&'static str>,
    pub lists: &'static [&'static str],
    /// The input member that identifies an existing resource of this kind.
    pub label: &'static str,
    /// The parent kind and the input member that identifies the parent.
    pub parent: Option<(&'static str, &'static str)>,
    /// The input member holding the resource's name.
    pub name_in: &'static str,
    /// Whether the name, not the generated id, is the record's key.
    pub key_by_name: bool,
    pub id: IdStyle,
    /// ARN template: `{region}`, `{account}`, `{id}`, `{name}`, `{parent_arn}`.
    pub arn: &'static str,
    /// The single structure member responses wrap the resource in.
    pub wrapper: Option<&'static str>,
    pub versioning: Option<Versioning>,
    /// Extra `(field, source)` aliases; source is `id`, `arn`, `name`,
    /// `parent_id`, `parent_arn` or `parent_name`.
    pub aliases: &'static [(&'static str, &'static str)],
}

const A: &str = "arn:aws:bedrock-agentcore:{region}:{account}";

macro_rules! arn {
    ($tail:literal) => {
        concat!("arn:aws:bedrock-agentcore:{region}:{account}:", $tail)
    };
}

const fn spec(kind: &'static str, prefix: &'static str, label: &'static str) -> Spec {
    Spec {
        kind,
        prefix,
        create: None,
        gets: &[],
        update: None,
        delete: None,
        lists: &[],
        label,
        parent: None,
        name_in: "name",
        key_by_name: false,
        id: IdStyle::NameSuffix(48),
        arn: "",
        wrapper: None,
        versioning: None,
        aliases: &[],
    }
}

pub fn specs() -> &'static [Spec] {
    static SPECS: std::sync::OnceLock<Vec<Spec>> = std::sync::OnceLock::new();
    SPECS.get_or_init(build)
}

pub fn spec_for(kind: &str) -> &'static Spec {
    specs()
        .iter()
        .find(|s| s.kind == kind)
        .unwrap_or_else(|| panic!("unknown kind {kind}"))
}

/// The kind and role (`create`, `get`, `update`, `delete`, `list`) of a
/// generic operation.
pub fn role_of(op: &str) -> Option<(&'static Spec, &'static str)> {
    for s in specs() {
        if s.create == Some(op) {
            return Some((s, "create"));
        }
        if s.gets.contains(&op) {
            return Some((s, "get"));
        }
        if s.update == Some(op) {
            return Some((s, "update"));
        }
        if s.delete == Some(op) {
            return Some((s, "delete"));
        }
        if s.lists.contains(&op) {
            return Some((s, "list"));
        }
    }
    None
}

/// Kinds whose parent is `kind`.
pub fn children(kind: &str) -> Vec<&'static Spec> {
    specs()
        .iter()
        .filter(|s| s.parent.map(|p| p.0) == Some(kind))
        .collect()
}

fn build() -> Vec<Spec> {
    let _ = A;
    vec![
        Spec {
            create: Some("CreateAgentRuntime"),
            gets: &["GetAgentRuntime"],
            update: Some("UpdateAgentRuntime"),
            delete: Some("DeleteAgentRuntime"),
            lists: &["ListAgentRuntimes"],
            name_in: "agentRuntimeName",
            arn: arn!("runtime/{id}"),
            versioning: Some(Versioning::Counter("agentRuntimeVersion")),
            ..spec("runtime", "agentRuntime", "agentRuntimeId")
        },
        Spec {
            create: Some("CreateAgentRuntimeEndpoint"),
            gets: &["GetAgentRuntimeEndpoint"],
            update: Some("UpdateAgentRuntimeEndpoint"),
            delete: Some("DeleteAgentRuntimeEndpoint"),
            lists: &["ListAgentRuntimeEndpoints"],
            parent: Some(("runtime", "agentRuntimeId")),
            key_by_name: true,
            arn: "{parent_arn}/runtime-endpoint/{name}",
            aliases: &[("endpointName", "name")],
            ..spec("runtime-endpoint", "agentRuntimeEndpoint", "endpointName")
        },
        Spec {
            create: Some("CreateBrowser"),
            gets: &["GetBrowser"],
            delete: Some("DeleteBrowser"),
            lists: &["ListBrowsers"],
            arn: arn!("browser-custom/{id}"),
            ..spec("browser", "browser", "browserId")
        },
        Spec {
            create: Some("CreateBrowserProfile"),
            gets: &["GetBrowserProfile"],
            delete: Some("DeleteBrowserProfile"),
            lists: &["ListBrowserProfiles"],
            arn: arn!("browser-profile/{id}"),
            ..spec("browser-profile", "profile", "profileId")
        },
        Spec {
            create: Some("CreateCapacityProvider"),
            gets: &["GetCapacityProvider"],
            update: Some("UpdateCapacityProvider"),
            delete: Some("DeleteCapacityProvider"),
            lists: &["ListCapacityProviders"],
            arn: arn!("capacity-provider/{id}"),
            ..spec("capacity-provider", "capacityProvider", "capacityProviderId")
        },
        Spec {
            create: Some("CreateCodeInterpreter"),
            gets: &["GetCodeInterpreter"],
            delete: Some("DeleteCodeInterpreter"),
            lists: &["ListCodeInterpreters"],
            arn: arn!("code-interpreter-custom/{id}"),
            ..spec("code-interpreter", "codeInterpreter", "codeInterpreterId")
        },
        Spec {
            create: Some("CreateConfigurationBundle"),
            gets: &["GetConfigurationBundle"],
            update: Some("UpdateConfigurationBundle"),
            delete: Some("DeleteConfigurationBundle"),
            lists: &["ListConfigurationBundles"],
            name_in: "bundleName",
            id: IdStyle::NameSuffix(100),
            arn: arn!("configuration-bundle/{id}"),
            versioning: Some(Versioning::Uuid("versionId")),
            ..spec("configuration-bundle", "bundle", "bundleId")
        },
        Spec {
            create: Some("CreateConsentPortal"),
            gets: &["GetConsentPortal"],
            update: Some("UpdateConsentPortal"),
            delete: Some("DeleteConsentPortal"),
            lists: &["ListConsentPortals"],
            id: IdStyle::NameSuffix(50),
            arn: arn!("consent-portal/{id}"),
            ..spec("consent-portal", "consentPortal", "consentPortalIdentifier")
        },
        Spec {
            create: Some("CreateDataset"),
            gets: &["GetDataset"],
            update: Some("UpdateDataset"),
            delete: Some("DeleteDataset"),
            lists: &["ListDatasets"],
            name_in: "datasetName",
            id: IdStyle::NameSuffix(99),
            arn: arn!("dataset/{id}"),
            ..spec("dataset", "dataset", "datasetId")
        },
        Spec {
            create: Some("CreateEvaluator"),
            gets: &["GetEvaluator"],
            update: Some("UpdateEvaluator"),
            delete: Some("DeleteEvaluator"),
            lists: &["ListEvaluators"],
            name_in: "evaluatorName",
            arn: arn!("evaluator/{id}"),
            ..spec("evaluator", "evaluator", "evaluatorId")
        },
        Spec {
            create: Some("CreateGateway"),
            gets: &["GetGateway"],
            update: Some("UpdateGateway"),
            delete: Some("DeleteGateway"),
            lists: &["ListGateways"],
            id: IdStyle::Lower,
            arn: arn!("gateway/{id}"),
            ..spec("gateway", "gateway", "gatewayIdentifier")
        },
        Spec {
            create: Some("CreateGatewayTarget"),
            gets: &["GetGatewayTarget"],
            update: Some("UpdateGatewayTarget"),
            delete: Some("DeleteGatewayTarget"),
            lists: &["ListGatewayTargets"],
            parent: Some(("gateway", "gatewayIdentifier")),
            id: IdStyle::Alnum(10),
            arn: "{parent_arn}/gateway-target/{id}",
            ..spec("gateway-target", "target", "targetId")
        },
        Spec {
            create: Some("CreateGatewayRule"),
            gets: &["GetGatewayRule"],
            update: Some("UpdateGatewayRule"),
            delete: Some("DeleteGatewayRule"),
            lists: &["ListGatewayRules"],
            parent: Some(("gateway", "gatewayIdentifier")),
            id: IdStyle::Uuid,
            arn: "{parent_arn}/rule/{id}",
            ..spec("gateway-rule", "rule", "ruleId")
        },
        Spec {
            create: Some("CreateGatewayRateLimit"),
            gets: &["GetGatewayRateLimit"],
            update: Some("UpdateGatewayRateLimit"),
            delete: Some("DeleteGatewayRateLimit"),
            lists: &["ListGatewayRateLimits"],
            parent: Some(("gateway", "gatewayIdentifier")),
            id: IdStyle::Given("rateLimitId"),
            arn: "{parent_arn}/rate-limit/{id}",
            ..spec("gateway-rate-limit", "rateLimit", "rateLimitId")
        },
        Spec {
            create: Some("CreateHarness"),
            gets: &["GetHarness"],
            update: Some("UpdateHarness"),
            delete: Some("DeleteHarness"),
            lists: &["ListHarnesses"],
            name_in: "harnessName",
            id: IdStyle::NameSuffix(40),
            arn: arn!("harness/{id}"),
            wrapper: Some("harness"),
            versioning: Some(Versioning::Counter("harnessVersion")),
            ..spec("harness", "harness", "harnessId")
        },
        Spec {
            create: Some("CreateHarnessEndpoint"),
            gets: &["GetHarnessEndpoint"],
            update: Some("UpdateHarnessEndpoint"),
            delete: Some("DeleteHarnessEndpoint"),
            lists: &["ListHarnessEndpoints"],
            parent: Some(("harness", "harnessId")),
            name_in: "endpointName",
            key_by_name: true,
            arn: "{parent_arn}/harness-endpoint/{name}",
            wrapper: Some("endpoint"),
            ..spec("harness-endpoint", "endpoint", "endpointName")
        },
        Spec {
            create: Some("CreateMemory"),
            gets: &["GetMemory"],
            update: Some("UpdateMemory"),
            delete: Some("DeleteMemory"),
            lists: &["ListMemories"],
            id: IdStyle::NameSuffix(48),
            arn: arn!("memory/{id}"),
            wrapper: Some("memory"),
            ..spec("memory", "memory", "memoryId")
        },
        Spec {
            create: Some("CreateOauth2CredentialProvider"),
            gets: &["GetOauth2CredentialProvider"],
            update: Some("UpdateOauth2CredentialProvider"),
            delete: Some("DeleteOauth2CredentialProvider"),
            lists: &["ListOauth2CredentialProviders"],
            key_by_name: true,
            id: IdStyle::Name,
            arn: "arn:aws:acps:{region}:{account}:token-vault/default/oauth2credentialprovider/{name}",
            ..spec("oauth2-credential-provider", "credentialProvider", "name")
        },
        Spec {
            create: Some("CreateApiKeyCredentialProvider"),
            gets: &["GetApiKeyCredentialProvider"],
            update: Some("UpdateApiKeyCredentialProvider"),
            delete: Some("DeleteApiKeyCredentialProvider"),
            lists: &["ListApiKeyCredentialProviders"],
            key_by_name: true,
            id: IdStyle::Name,
            arn: "arn:aws:acps:{region}:{account}:token-vault/default/apikeycredentialprovider/{name}",
            ..spec("apikey-credential-provider", "credentialProvider", "name")
        },
        Spec {
            create: Some("CreatePaymentCredentialProvider"),
            gets: &["GetPaymentCredentialProvider"],
            update: Some("UpdatePaymentCredentialProvider"),
            delete: Some("DeletePaymentCredentialProvider"),
            lists: &["ListPaymentCredentialProviders"],
            key_by_name: true,
            id: IdStyle::Name,
            arn: "arn:aws:acps:{region}:{account}:token-vault/default/paymentcredentialprovider/{name}",
            ..spec("payment-credential-provider", "credentialProvider", "name")
        },
        Spec {
            create: Some("CreateWorkloadIdentity"),
            gets: &["GetWorkloadIdentity"],
            update: Some("UpdateWorkloadIdentity"),
            delete: Some("DeleteWorkloadIdentity"),
            lists: &["ListWorkloadIdentities"],
            key_by_name: true,
            id: IdStyle::Name,
            arn: arn!("workload-identity-directory/default/workload-identity/{name}"),
            ..spec("workload-identity", "workloadIdentity", "name")
        },
        Spec {
            create: Some("CreateOnlineEvaluationConfig"),
            gets: &["GetOnlineEvaluationConfig"],
            update: Some("UpdateOnlineEvaluationConfig"),
            delete: Some("DeleteOnlineEvaluationConfig"),
            lists: &["ListOnlineEvaluationConfigs"],
            name_in: "onlineEvaluationConfigName",
            arn: arn!("online-evaluation-config/{id}"),
            ..spec(
                "online-evaluation-config",
                "onlineEvaluationConfig",
                "onlineEvaluationConfigId",
            )
        },
        Spec {
            create: Some("CreatePaymentManager"),
            gets: &["GetPaymentManager"],
            update: Some("UpdatePaymentManager"),
            delete: Some("DeletePaymentManager"),
            lists: &["ListPaymentManagers"],
            id: IdStyle::Lower,
            arn: arn!("payment-manager/{id}"),
            ..spec("payment-manager", "paymentManager", "paymentManagerId")
        },
        Spec {
            create: Some("CreatePaymentConnector"),
            gets: &["GetPaymentConnector"],
            update: Some("UpdatePaymentConnector"),
            delete: Some("DeletePaymentConnector"),
            lists: &["ListPaymentConnectors"],
            parent: Some(("payment-manager", "paymentManagerId")),
            id: IdStyle::Lower,
            arn: "{parent_arn}/payment-connector/{id}",
            ..spec("payment-connector", "paymentConnector", "paymentConnectorId")
        },
        Spec {
            create: Some("CreatePolicyEngine"),
            gets: &["GetPolicyEngine", "GetPolicyEngineSummary"],
            update: Some("UpdatePolicyEngine"),
            delete: Some("DeletePolicyEngine"),
            lists: &["ListPolicyEngines", "ListPolicyEngineSummaries"],
            id: IdStyle::Policy,
            arn: arn!("policy-engine/{id}"),
            ..spec("policy-engine", "policyEngine", "policyEngineId")
        },
        Spec {
            create: Some("CreatePolicy"),
            gets: &["GetPolicy", "GetPolicySummary"],
            update: Some("UpdatePolicy"),
            delete: Some("DeletePolicy"),
            lists: &["ListPolicies", "ListPolicySummaries"],
            parent: Some(("policy-engine", "policyEngineId")),
            id: IdStyle::Policy,
            arn: "{parent_arn}/policy/{id}",
            ..spec("policy", "policy", "policyId")
        },
        Spec {
            create: Some("StartPolicyGeneration"),
            gets: &["GetPolicyGeneration", "GetPolicyGenerationSummary"],
            lists: &["ListPolicyGenerations", "ListPolicyGenerationSummaries"],
            parent: Some(("policy-engine", "policyEngineId")),
            id: IdStyle::Policy,
            arn: "{parent_arn}/policy-generation/{id}",
            ..spec("policy-generation", "policyGeneration", "policyGenerationId")
        },
        Spec {
            create: Some("CreateRegistry"),
            gets: &["GetRegistry"],
            update: Some("UpdateRegistry"),
            delete: Some("DeleteRegistry"),
            lists: &["ListRegistries"],
            id: IdStyle::Alnum(16),
            arn: arn!("registry/{id}"),
            ..spec("registry", "registry", "registryId")
        },
        Spec {
            create: Some("CreateRegistryRecord"),
            gets: &["GetRegistryRecord"],
            update: Some("UpdateRegistryRecord"),
            delete: Some("DeleteRegistryRecord"),
            lists: &["ListRegistryRecords"],
            parent: Some(("registry", "registryId")),
            id: IdStyle::Alnum(12),
            arn: "{parent_arn}/record/{id}",
            ..spec("registry-record", "record", "recordId")
        },
        Spec {
            gets: &["GetAgentInsightStore"],
            update: Some("UpdateAgentInsightStore"),
            lists: &["ListAgentInsightStores"],
            id: IdStyle::Name,
            arn: arn!("agent-insight-store/{id}"),
            ..spec("agent-insight-store", "agentInsightStore", "agentInsightStoreId")
        },
    ]
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

pub fn random(chars: &[u8], n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| chars[rng.gen_range(0..chars.len())] as char)
        .collect()
}

pub fn random_alnum(n: usize) -> String {
    random(ALNUM, n)
}

pub fn random_lower(n: usize) -> String {
    random(LOWER, n)
}

/// A name reduced to `[A-Za-z][A-Za-z0-9_]*`, at most `max` characters.
fn word(name: &str, max: usize) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if !s.starts_with(|c: char| c.is_ascii_alphabetic()) {
        s.insert(0, 'r');
    }
    s.truncate(max);
    s
}

/// A name reduced to `([0-9a-z][-]?)+`, at most `max` characters.
fn lower_word(name: &str, max: usize) -> String {
    let mut out = String::new();
    for c in name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(max);
    let trimmed = out.trim_end_matches('-').to_string();
    if trimmed.is_empty() {
        "r".to_string()
    } else {
        trimmed
    }
}

pub fn generate_id(style: IdStyle, name: &str, given: Option<&str>) -> String {
    match style {
        IdStyle::NameSuffix(max) => format!("{}-{}", word(name, max), random_alnum(10)),
        IdStyle::Lower => format!("{}-{}", lower_word(name, 48), random_lower(10)),
        IdStyle::Policy => format!("{}-{}", word(name, 47), random_lower(10)),
        IdStyle::Alnum(n) => random_alnum(n),
        IdStyle::Uuid => uuid::Uuid::new_v4().to_string(),
        IdStyle::Name => name.to_string(),
        IdStyle::Given(_) => given
            .map(str::to_string)
            .unwrap_or_else(|| format!("rl-{}", random_lower(10))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::model;

    #[test]
    fn every_operation_in_the_table_exists() {
        let m = model();
        for s in specs() {
            let ops = s
                .create
                .iter()
                .chain(s.gets.iter())
                .chain(s.update.iter())
                .chain(s.delete.iter())
                .chain(s.lists.iter());
            for op in ops {
                assert!(m.operation(op).is_some(), "{} names unknown {op}", s.kind);
            }
            if let Some((p, _)) = s.parent {
                spec_for(p);
            }
        }
    }

    #[test]
    fn generated_ids_match_the_model_patterns() {
        let pat = |p: &str| regex::Regex::new(p).unwrap();
        let id = generate_id(IdStyle::NameSuffix(48), "my-agent.1", None);
        assert!(
            pat(r"^[a-zA-Z][a-zA-Z0-9_]{0,99}-[a-zA-Z0-9]{10}$").is_match(&id),
            "{id}"
        );
        let id = generate_id(IdStyle::Lower, "My--Gateway_", None);
        assert!(
            pat(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$").is_match(&id),
            "{id}"
        );
        let id = generate_id(IdStyle::Policy, "Engine", None);
        assert!(
            pat(r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$").is_match(&id),
            "{id}"
        );
        let id = generate_id(IdStyle::NameSuffix(48), "1abc", None);
        assert!(id.starts_with("r1abc-"), "{id}");
    }
}
