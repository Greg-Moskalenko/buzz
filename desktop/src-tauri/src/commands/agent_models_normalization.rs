use std::collections::HashSet;

use crate::managed_agents::{AgentModelInfo, AgentModelsResponse};

/// Normalize raw `buzz-acp models --json` output into a typed frontend DTO.
/// Stable model options take precedence over duplicate unstable entries.
pub(in crate::commands) fn normalize_agent_models(
    raw: &serde_json::Value,
    persisted_model: Option<String>,
) -> AgentModelsResponse {
    let agent_name = raw["agent"]["name"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let agent_version = raw["agent"]["version"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();

    let mut models = Vec::new();
    let mut seen_ids = HashSet::new();
    if let Some(config_options) = raw["stable"]["configOptions"].as_array() {
        for option in config_options {
            if option.get("category").and_then(|value| value.as_str()) != Some("model") {
                continue;
            }
            if let Some(options) = option.get("options").and_then(|value| value.as_array()) {
                for model in options {
                    if let Some(value) = model.get("value").and_then(|value| value.as_str()) {
                        if seen_ids.insert(value.to_string()) {
                            models.push(AgentModelInfo {
                                id: value.to_string(),
                                name: model
                                    .get("displayName")
                                    .and_then(|value| value.as_str())
                                    .map(str::to_string),
                                description: None,
                            });
                        }
                    }
                }
            }
        }
    }

    let mut agent_default_model = None;
    if let Some(unstable) = raw.get("unstable") {
        agent_default_model = unstable["currentModelId"].as_str().map(str::to_string);
        if let Some(available) = unstable["availableModels"].as_array() {
            for model in available {
                if let Some(id) = model.get("modelId").and_then(|value| value.as_str()) {
                    if seen_ids.insert(id.to_string()) {
                        models.push(AgentModelInfo {
                            id: id.to_string(),
                            name: model
                                .get("name")
                                .and_then(|value| value.as_str())
                                .map(str::to_string),
                            description: model
                                .get("description")
                                .and_then(|value| value.as_str())
                                .map(str::to_string),
                        });
                    }
                }
            }
        }
    }

    AgentModelsResponse {
        agent_name,
        agent_version,
        supports_switching: !models.is_empty(),
        models,
        agent_default_model,
        selected_model: persisted_model,
    }
}
