use serde::{Deserialize, Serialize};

/// Typed relay-mesh configuration carried on a managed-agent record.
///
/// Feature-independent so saved agents round-trip identically whether or not
/// the `mesh-llm` feature is compiled in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayMeshConfig {
    /// Served model id. The camelCase alias is used by nested TypeScript create
    /// requests while persisted records retain the snake_case field name.
    #[serde(alias = "modelRef")]
    pub model_ref: String,
}
