//! Shared minimal managed-agent fixture for unit tests that only exercise a
//! small projection of the record. Serde defaults keep schema additions from
//! forcing one-line churn across every large test module.

use super::ManagedAgentRecord;

pub(crate) fn managed_agent_record(pubkey: &str) -> ManagedAgentRecord {
    serde_json::from_value(serde_json::json!({
        "pubkey": pubkey,
        "name": "test-agent",
        "private_key_nsec": "nsec1test",
        "relay_url": "",
        "acp_command": "buzz-acp",
        "agent_command": "buzz-agent",
        "agent_args": [],
        "mcp_command": "",
        "turn_timeout_seconds": 320,
        "system_prompt": null,
        "model": null,
        "provider": null,
        "env_vars": {},
        "created_at": "",
        "updated_at": "",
        "last_started_at": null,
        "last_stopped_at": null,
        "last_exit_code": null,
        "last_error": null
    }))
    .expect("shared minimal managed-agent fixture must deserialize")
}
