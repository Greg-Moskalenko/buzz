use crate::managed_agents::{
    resolve_provider_binary, validate_heartbeat_preflight_configuration, validate_provider_config,
    BackendKind, CreateManagedAgentRequest, RelayMeshConfig, DEFAULT_ACP_COMMAND,
};

/// Validate all create-time settings that depend on the newly minted agent
/// identity before auth, profile, store, or process side effects begin.
pub(super) fn validate_create_configuration(
    input: &CreateManagedAgentRequest,
    agent_pubkey: &str,
) -> Result<Option<RelayMeshConfig>, String> {
    let acp_command = input
        .acp_command
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_ACP_COMMAND);
    validate_heartbeat_preflight_configuration(
        input.heartbeat_preflight.as_ref(),
        &input.backend,
        acp_command,
        agent_pubkey,
    )?;

    if let BackendKind::Provider { ref config, ref id } = input.backend {
        validate_provider_config(config)?;
        // Validate via discovered candidates — not raw resolve_command.
        resolve_provider_binary(id)?;
    }
    normalize_relay_mesh(input.relay_mesh.as_ref(), &input.backend)
}

pub(super) fn normalize_relay_mesh(
    config: Option<&RelayMeshConfig>,
    backend: &BackendKind,
) -> Result<Option<RelayMeshConfig>, String> {
    let Some(config) = config else {
        return Ok(None);
    };

    let model_ref = config.model_ref.trim();
    if model_ref.is_empty() {
        return Err("Buzz shared compute model is required".to_string());
    }
    if backend != &BackendKind::Local {
        return Err("Buzz shared compute agents must use the local backend".to_string());
    }

    Ok(Some(RelayMeshConfig {
        model_ref: model_ref.to_string(),
    }))
}
