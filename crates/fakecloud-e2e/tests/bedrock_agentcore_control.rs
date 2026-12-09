//! Amazon Bedrock AgentCore control plane E2E.
//!
//! Drives the restJson1 control plane through the official AWS Rust SDK
//! against a spawned fakecloud server. The SDK signs as `bedrock-agentcore`,
//! the name the data plane shares, so this also proves dispatch sends
//! control-plane paths to `bedrock-agentcore-control`:
//!
//!   CreateAgentRuntime -> GetAgentRuntime (READY) -> DEFAULT endpoint
//!     -> duplicate name (ConflictException)
//!     -> CreateGateway -> TagResource / ListTagsForResource
//!     -> CreateMemory (semantic strategy) -> GetMemory (ACTIVE)
//!     -> DeleteAgentRuntime -> GetAgentRuntime (ResourceNotFoundException)

mod helpers;

use aws_sdk_bedrockagentcorecontrol::types::{
    AgentRuntimeArtifact, AgentRuntimeStatus, AuthorizerType, ContainerConfiguration,
    GatewayProtocolType, MemoryStatus, MemoryStrategyInput, NetworkConfiguration, NetworkMode,
    SemanticMemoryStrategyInput,
};
use aws_sdk_bedrockagentcorecontrol::Client;
use helpers::TestServer;

#[tokio::test]
async fn agentcore_control_runtime_gateway_memory_lifecycle() {
    let server = TestServer::start().await;
    let ac = Client::new(&server.aws_config().await);
    exercise_control_plane(&ac).await;
}

async fn exercise_control_plane(ac: &Client) {
    // ---- agent runtime: create -> get (READY) -> DEFAULT endpoint ---------
    let created = ac
        .create_agent_runtime()
        .agent_runtime_name("e2e_agent")
        .agent_runtime_artifact(AgentRuntimeArtifact::ContainerConfiguration(
            ContainerConfiguration::builder()
                .container_uri("123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest")
                .build()
                .unwrap(),
        ))
        .role_arn("arn:aws:iam::123456789012:role/AgentRole")
        .network_configuration(
            NetworkConfiguration::builder()
                .network_mode(NetworkMode::Public)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .expect("create agent runtime");
    let runtime_id = created.agent_runtime_id().to_string();
    assert!(runtime_id.starts_with("e2e_agent-"), "{runtime_id}");
    assert_eq!(created.agent_runtime_version(), "1");

    let got = ac
        .get_agent_runtime()
        .agent_runtime_id(&runtime_id)
        .send()
        .await
        .expect("get agent runtime");
    assert_eq!(got.status(), &AgentRuntimeStatus::Ready);
    assert_eq!(got.agent_runtime_arn(), created.agent_runtime_arn());

    let endpoints = ac
        .list_agent_runtime_endpoints()
        .agent_runtime_id(&runtime_id)
        .send()
        .await
        .expect("list endpoints");
    assert!(
        endpoints
            .runtime_endpoints()
            .iter()
            .any(|e| e.name() == "DEFAULT"),
        "expected a DEFAULT endpoint"
    );

    // A second runtime with the same name conflicts.
    let dup = ac
        .create_agent_runtime()
        .agent_runtime_name("e2e_agent")
        .agent_runtime_artifact(AgentRuntimeArtifact::ContainerConfiguration(
            ContainerConfiguration::builder()
                .container_uri("123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest")
                .build()
                .unwrap(),
        ))
        .role_arn("arn:aws:iam::123456789012:role/AgentRole")
        .network_configuration(
            NetworkConfiguration::builder()
                .network_mode(NetworkMode::Public)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .expect_err("duplicate runtime name");
    assert!(
        dup.as_service_error()
            .is_some_and(|e| e.is_conflict_exception()),
        "{dup:?}"
    );

    // ---- gateway + tags ---------------------------------------------------
    let gateway = ac
        .create_gateway()
        .name("e2e-gateway")
        .role_arn("arn:aws:iam::123456789012:role/GatewayRole")
        .protocol_type(GatewayProtocolType::Mcp)
        .authorizer_type(AuthorizerType::AwsIam)
        .send()
        .await
        .expect("create gateway");
    assert!(gateway.gateway_url().is_some_and(|u| !u.is_empty()));
    ac.tag_resource()
        .resource_arn(gateway.gateway_arn())
        .tags("team", "agents")
        .send()
        .await
        .expect("tag gateway");
    let tags = ac
        .list_tags_for_resource()
        .resource_arn(gateway.gateway_arn())
        .send()
        .await
        .expect("list tags");
    assert_eq!(
        tags.tags().and_then(|t| t.get("team")).map(String::as_str),
        Some("agents")
    );

    // ---- memory with a semantic strategy ---------------------------------
    let memory = ac
        .create_memory()
        .name("e2e_memory")
        .event_expiry_duration(30)
        .memory_strategies(MemoryStrategyInput::SemanticMemoryStrategy(
            SemanticMemoryStrategyInput::builder()
                .name("facts")
                .build()
                .unwrap(),
        ))
        .send()
        .await
        .expect("create memory");
    let memory_id = memory
        .memory()
        .map(|m| m.id().to_string())
        .expect("memory id");
    let fetched = ac
        .get_memory()
        .memory_id(&memory_id)
        .send()
        .await
        .expect("get memory");
    let fetched = fetched.memory().expect("memory");
    assert_eq!(fetched.status(), &MemoryStatus::Active);
    assert_eq!(fetched.strategies().len(), 1);
    assert_eq!(fetched.strategies()[0].name(), "facts");

    // ---- delete the runtime -> not found ---------------------------------
    ac.delete_agent_runtime()
        .agent_runtime_id(&runtime_id)
        .send()
        .await
        .expect("delete agent runtime");
    let gone = ac
        .get_agent_runtime()
        .agent_runtime_id(&runtime_id)
        .send()
        .await
        .expect_err("runtime is gone");
    assert!(
        gone.as_service_error()
            .is_some_and(|e| e.is_resource_not_found_exception()),
        "{gone:?}"
    );
}
