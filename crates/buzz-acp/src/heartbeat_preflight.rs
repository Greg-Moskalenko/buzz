//! Trusted, fail-closed preflight for scheduled heartbeat prompts.
//!
//! The preflight process is configured by the owner/supervisor, runs before
//! any heartbeat ACP interaction, and receives a harness-minted request over
//! stdin. Its stdout is never forwarded verbatim: only a strictly validated,
//! typed result is reserialized into the heartbeat prompt.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
#[cfg(test)]
use uuid::Uuid;

/// Legacy owner-controlled environment/CLI setting containing an inline
/// versioned JSON preflight configuration. New managed agents use the durable,
/// per-agent policy-file authority below.
pub(crate) const HEARTBEAT_PREFLIGHT_CONFIG_ENV: &str = "BUZZ_ACP_HEARTBEAT_PREFLIGHT_CONFIG";
pub(crate) const HEARTBEAT_PREFLIGHT_REQUIRED_ENV: &str = "BUZZ_ACP_HEARTBEAT_PREFLIGHT_REQUIRED";
pub(crate) const HEARTBEAT_PREFLIGHT_POLICY_FILE_ENV: &str =
    "BUZZ_ACP_HEARTBEAT_PREFLIGHT_POLICY_FILE";
pub(crate) const HEARTBEAT_PREFLIGHT_POLICY_SHA256_ENV: &str =
    "BUZZ_ACP_HEARTBEAT_PREFLIGHT_POLICY_SHA256";
pub(crate) const HEARTBEAT_INTERVAL_ENV: &str = "BUZZ_ACP_HEARTBEAT_INTERVAL";

const PROTOCOL_VERSION: u32 = 1;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_REQUIRED_SOURCES: usize = 64;
const MAX_ARGS: usize = 64;
const MAX_ARG_BYTES: usize = 4096;
const MAX_FORWARDED_ENV: usize = 32;
const MAX_TOKEN_BYTES: usize = 256;
const MIN_REQUIRED_HEARTBEAT_INTERVAL_SECONDS: u64 = 10;
const MAX_REQUIRED_HEARTBEAT_INTERVAL_SECONDS: u64 = 86_400;
const SAFE_FORWARDED_ENV_KEYS: &[&str] = &[
    "BUZZ_HEARTBEAT_GATEWAY_SOCKET",
    "BUZZ_HEARTBEAT_GATEWAY_PIPE",
    "BUZZ_HEARTBEAT_GATEWAY_ENDPOINT",
    "BUZZ_HEARTBEAT_GATEWAY_CLIENT_ID",
];

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

fn default_max_output_bytes() -> usize {
    DEFAULT_MAX_OUTPUT_BYTES
}

/// Strict owner/supervisor configuration for a heartbeat preflight process.
///
/// `program` is invoked directly; no shell is involved. `forward_env` is an
/// explicit allowlist. The child otherwise receives an empty environment.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeartbeatPreflightConfig {
    pub version: u32,
    /// Exact managed-agent public key this policy applies to.
    pub target_agent_pubkey: String,
    /// Owner-pinned cadence for durably designated agents. Legacy inline
    /// policies may omit it to preserve existing unprotected deployments.
    #[serde(default)]
    pub heartbeat_interval_seconds: Option<u64>,
    pub program: String,
    /// Owner-pinned SHA-256 of the executable bytes.
    pub program_sha256: String,
    /// macOS code-signing requirement; mandatory in production macOS builds.
    #[serde(default)]
    pub macos_designated_requirement: Option<String>,
    /// macOS signing team identifier; mandatory in production macOS builds.
    #[serde(default)]
    pub macos_team_identifier: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    pub required_sources: Vec<RequiredSourceScope>,
    pub ledger_instance_id: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub forward_env: Vec<String>,
}

impl HeartbeatPreflightConfig {
    /// Parse and validate an owner-provided JSON config.
    pub(crate) fn parse(raw: &str) -> Result<Self, HeartbeatPreflightError> {
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "config exceeds 64 KiB".into(),
            ));
        }
        let config: Self = serde_json::from_str(raw)
            .map_err(|error| HeartbeatPreflightError::InvalidConfig(error.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Parse a legacy global owner policy only for its exact target identity.
    /// Durable per-agent designations never use this fail-open selector.
    pub(crate) fn parse_for_agent(
        raw: &str,
        agent_pubkey: &str,
    ) -> Result<Option<Self>, HeartbeatPreflightError> {
        #[derive(Deserialize)]
        struct TargetSelector {
            target_agent_pubkey: String,
        }

        if raw.len() > MAX_CONFIG_BYTES {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "config exceeds 64 KiB".into(),
            ));
        }
        let selector: TargetSelector = serde_json::from_str(raw)
            .map_err(|error| HeartbeatPreflightError::InvalidConfig(error.to_string()))?;
        if !is_lower_hex(&selector.target_agent_pubkey, 64) {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "target_agent_pubkey must be exactly 64 lowercase hex characters".into(),
            ));
        }
        if selector.target_agent_pubkey != agent_pubkey {
            return Ok(None);
        }
        Self::parse(raw).map(Some)
    }

    fn validate(&self) -> Result<(), HeartbeatPreflightError> {
        if self.version != PROTOCOL_VERSION {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "unsupported config version {}",
                self.version
            )));
        }
        if !is_lower_hex(&self.target_agent_pubkey, 64) {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "target_agent_pubkey must be exactly 64 lowercase hex characters".into(),
            ));
        }
        if self.heartbeat_interval_seconds.is_some_and(|seconds| {
            !(MIN_REQUIRED_HEARTBEAT_INTERVAL_SECONDS..=MAX_REQUIRED_HEARTBEAT_INTERVAL_SECONDS)
                .contains(&seconds)
        }) {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "heartbeat_interval_seconds must be between {MIN_REQUIRED_HEARTBEAT_INTERVAL_SECONDS} and {MAX_REQUIRED_HEARTBEAT_INTERVAL_SECONDS}"
            )));
        }
        if self.program.as_bytes().contains(&0) || !Path::new(&self.program).is_absolute() {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "program must be an absolute path without NUL bytes".into(),
            ));
        }
        if !is_lower_hex(&self.program_sha256, 64) {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "program_sha256 must be exactly 64 lowercase hex characters".into(),
            ));
        }
        for (field, value) in [
            (
                "macos_designated_requirement",
                self.macos_designated_requirement.as_deref(),
            ),
            (
                "macos_team_identifier",
                self.macos_team_identifier.as_deref(),
            ),
        ] {
            if value.is_some_and(|value| {
                value.is_empty()
                    || value.len() > MAX_TOKEN_BYTES
                    || value.chars().any(char::is_control)
            }) {
                return Err(HeartbeatPreflightError::InvalidConfig(format!(
                    "{field} must be non-empty, bounded, and contain no control characters"
                )));
            }
        }
        self.validate_macos_identity_pins(cfg!(all(target_os = "macos", not(test))))?;
        if self.args.len() > MAX_ARGS
            || self
                .args
                .iter()
                .any(|arg| arg.len() > MAX_ARG_BYTES || arg.as_bytes().contains(&0))
        {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "args must contain at most {MAX_ARGS} entries of at most {MAX_ARG_BYTES} bytes without NULs"
            )));
        }
        validate_manifest(&self.required_sources)
            .map_err(HeartbeatPreflightError::InvalidConfig)?;
        if !is_token(&self.ledger_instance_id) {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "ledger_instance_id is not a valid bounded token".into(),
            ));
        }
        if !(100..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "timeout_ms must be between 100 and {MAX_TIMEOUT_MS}"
            )));
        }
        if !(256..=MAX_OUTPUT_BYTES).contains(&self.max_output_bytes) {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "max_output_bytes must be between 256 and {MAX_OUTPUT_BYTES}"
            )));
        }
        if self.forward_env.len() > MAX_FORWARDED_ENV {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "forward_env must contain at most {MAX_FORWARDED_ENV} keys"
            )));
        }
        let mut forwarded = HashSet::new();
        for key in &self.forward_env {
            if !is_env_key(key) {
                return Err(HeartbeatPreflightError::InvalidConfig(format!(
                    "forward_env contains malformed key {key:?}"
                )));
            }
            if key.eq_ignore_ascii_case(HEARTBEAT_PREFLIGHT_CONFIG_ENV) {
                return Err(HeartbeatPreflightError::InvalidConfig(
                    "forward_env cannot include the preflight config itself".into(),
                ));
            }
            if is_hard_denied_env_key(key) || !is_safe_forwarded_env_key(key) {
                return Err(HeartbeatPreflightError::InvalidConfig(format!(
                    "forward_env key {key:?} is not an explicitly safe gateway IPC variable"
                )));
            }
            if !forwarded.insert(key.to_ascii_uppercase()) {
                return Err(HeartbeatPreflightError::InvalidConfig(format!(
                    "forward_env contains duplicate key {key:?}"
                )));
            }
        }
        Ok(())
    }

    fn validate_macos_identity_pins(&self, required: bool) -> Result<(), HeartbeatPreflightError> {
        if required
            && (self.macos_designated_requirement.is_none() || self.macos_team_identifier.is_none())
        {
            return Err(HeartbeatPreflightError::InvalidConfig(
                "macOS production preflight requires designated-requirement and team-identifier pins"
                    .into(),
            ));
        }
        Ok(())
    }

    fn validate_for_agent(&self, agent_pubkey: &str) -> Result<(), HeartbeatPreflightError> {
        self.validate()?;
        if self.target_agent_pubkey != agent_pubkey {
            return Err(HeartbeatPreflightError::TargetAgentMismatch);
        }
        Ok(())
    }

    /// Environment keys that must also be removed from the model subprocess.
    pub(crate) fn scrubbed_agent_env_keys(&self) -> impl Iterator<Item = &str> {
        self.forward_env.iter().map(String::as_str)
    }
}

/// Owner-pinned identity of one source obligation. A bare connector name is
/// insufficient: the same connector can expose several accounts, scopes, and
/// policies with different freshness guarantees.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequiredSourceScope {
    /// Connector/source family.
    pub source: String,
    /// Owner-pinned account identity within the connector.
    pub account: String,
    /// Exact query/coverage scope.
    pub scope: String,
    /// Source-witness policy identifier executed by the trusted gateway.
    pub policy_id: String,
}

impl RequiredSourceScope {
    fn validate(&self) -> Result<(), String> {
        if !is_source_id(&self.source) {
            return Err(format!("invalid source id {:?}", self.source));
        }
        for (field, value) in [
            ("account", self.account.as_str()),
            ("scope", self.scope.as_str()),
            ("policy_id", self.policy_id.as_str()),
        ] {
            if !is_bounded_line(value) {
                return Err(format!(
                    "required source {field} must be a non-empty bounded single line"
                ));
            }
        }
        Ok(())
    }
}

/// Source of heartbeat-preflight policy. `RequiredFile` is the managed-agent
/// contract: the exact file is re-opened and re-hashed for every heartbeat.
/// `LegacyInline` preserves existing unprotected deployments only.
#[derive(Clone, Debug)]
pub(crate) enum HeartbeatPreflightAuthority {
    LegacyInline(HeartbeatPreflightConfig),
    RequiredFile {
        path: PathBuf,
        sha256: String,
        heartbeat_interval_seconds: u64,
    },
}

impl HeartbeatPreflightAuthority {
    pub(crate) fn required_file(
        path: PathBuf,
        sha256: String,
        agent_pubkey: &str,
        heartbeat_interval_seconds: u64,
    ) -> Result<Self, HeartbeatPreflightError> {
        validate_policy_path_and_digest(&path, &sha256)?;
        if !(MIN_REQUIRED_HEARTBEAT_INTERVAL_SECONDS..=MAX_REQUIRED_HEARTBEAT_INTERVAL_SECONDS)
            .contains(&heartbeat_interval_seconds)
        {
            return Err(HeartbeatPreflightError::InvalidConfig(format!(
                "required heartbeat interval must be between {MIN_REQUIRED_HEARTBEAT_INTERVAL_SECONDS} and {MAX_REQUIRED_HEARTBEAT_INTERVAL_SECONDS} seconds"
            )));
        }
        let authority = Self::RequiredFile {
            path,
            sha256,
            heartbeat_interval_seconds,
        };
        // Startup is fail-closed, but this is not the only check: `load_for_run`
        // repeats the read and hash immediately before every heartbeat.
        authority.load_for_run(agent_pubkey)?;
        Ok(authority)
    }

    pub(crate) fn legacy_inline(config: HeartbeatPreflightConfig) -> Self {
        Self::LegacyInline(config)
    }

    fn load_for_run(
        &self,
        agent_pubkey: &str,
    ) -> Result<HeartbeatPreflightConfig, HeartbeatPreflightError> {
        match self {
            Self::LegacyInline(config) => {
                config.validate_for_agent(agent_pubkey)?;
                Ok(config.clone())
            }
            Self::RequiredFile {
                path,
                sha256,
                heartbeat_interval_seconds,
            } => {
                let raw = read_pinned_policy(path, sha256)?;
                let config = HeartbeatPreflightConfig::parse(&raw)?;
                config.validate_for_agent(agent_pubkey)?;
                if config.heartbeat_interval_seconds != Some(*heartbeat_interval_seconds) {
                    return Err(HeartbeatPreflightError::InvalidConfig(
                        "required policy cadence does not match the Desktop designation".into(),
                    ));
                }
                Ok(config)
            }
        }
    }
}

pub(crate) trait HeartbeatPreflightPolicyProvider {
    fn load_for_run(
        &self,
        agent_pubkey: &str,
    ) -> Result<HeartbeatPreflightConfig, HeartbeatPreflightError>;
}

impl HeartbeatPreflightPolicyProvider for HeartbeatPreflightAuthority {
    fn load_for_run(
        &self,
        agent_pubkey: &str,
    ) -> Result<HeartbeatPreflightConfig, HeartbeatPreflightError> {
        HeartbeatPreflightAuthority::load_for_run(self, agent_pubkey)
    }
}

impl HeartbeatPreflightPolicyProvider for HeartbeatPreflightConfig {
    fn load_for_run(
        &self,
        agent_pubkey: &str,
    ) -> Result<HeartbeatPreflightConfig, HeartbeatPreflightError> {
        self.validate_for_agent(agent_pubkey)?;
        Ok(self.clone())
    }
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_git_oid(value: &str) -> bool {
    is_lower_hex(value, 40) || is_lower_hex(value, 64)
}

fn is_safe_forwarded_env_key(key: &str) -> bool {
    SAFE_FORWARDED_ENV_KEYS.contains(&key)
}

fn is_hard_denied_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "BUZZ_PRIVATE_KEY"
            | "NOSTR_PRIVATE_KEY"
            | "BUZZ_AUTH_TAG"
            | "BUZZ_API_TOKEN"
            | "BUZZ_ACP_PRIVATE_KEY"
            | "BUZZ_ACP_API_TOKEN"
            | "BUZZ_RELAY_URL"
            | "BUZZ_ACP_HEARTBEAT_PREFLIGHT_CONFIG"
            | "BUZZ_ACP_HEARTBEAT_PREFLIGHT_REQUIRED"
            | "BUZZ_ACP_HEARTBEAT_PREFLIGHT_POLICY_FILE"
            | "BUZZ_ACP_HEARTBEAT_PREFLIGHT_POLICY_SHA256"
            | "BUZZ_ACP_HEARTBEAT_INTERVAL"
    ) || [
        "API_KEY",
        "TOKEN",
        "SECRET",
        "PRIVATE_KEY",
        "PASSWORD",
        "CREDENTIAL",
    ]
    .iter()
    .any(|marker| upper.contains(marker))
}

fn is_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn is_source_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
}

fn is_bounded_line(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_BYTES
        && !value.chars().any(|character| character.is_control())
}

fn validate_manifest(sources: &[RequiredSourceScope]) -> Result<(), String> {
    if sources.is_empty() || sources.len() > MAX_REQUIRED_SOURCES {
        return Err(format!(
            "required_sources must contain between 1 and {MAX_REQUIRED_SOURCES} entries"
        ));
    }
    let mut seen = HashSet::new();
    for source in sources {
        source.validate()?;
        let identity = (
            source.source.as_str(),
            source.account.as_str(),
            source.scope.as_str(),
            source.policy_id.as_str(),
        );
        if !seen.insert(identity) {
            return Err(format!("duplicate required source scope {source:?}"));
        }
    }
    Ok(())
}

fn validate_policy_path_and_digest(
    path: &Path,
    sha256: &str,
) -> Result<(), HeartbeatPreflightError> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(HeartbeatPreflightError::InvalidConfig(
            "required policy file must be an absolute path without NUL bytes".into(),
        ));
    }
    if !is_lower_hex(sha256, 64) {
        return Err(HeartbeatPreflightError::InvalidConfig(
            "required policy sha256 must be exactly 64 lowercase hex characters".into(),
        ));
    }
    Ok(())
}

fn read_pinned_policy(
    path: &Path,
    expected_sha256: &str,
) -> Result<String, HeartbeatPreflightError> {
    validate_policy_path_and_digest(path, expected_sha256)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        HeartbeatPreflightError::PolicyUnavailable(format!("{}: {error}", path.display()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(HeartbeatPreflightError::PolicyUnavailable(format!(
            "{} is not a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(HeartbeatPreflightError::PolicyUnavailable(format!(
                "{} is group/world-writable",
                path.display()
            )));
        }
    }
    let bytes = std::fs::read(path).map_err(|error| {
        HeartbeatPreflightError::PolicyUnavailable(format!("{}: {error}", path.display()))
    })?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(HeartbeatPreflightError::InvalidConfig(
            "config exceeds 64 KiB".into(),
        ));
    }
    if hex::encode(Sha256::digest(&bytes)) != expected_sha256 {
        return Err(HeartbeatPreflightError::PolicyDigestMismatch);
    }
    String::from_utf8(bytes).map_err(|error| {
        HeartbeatPreflightError::InvalidConfig(format!("policy file is not UTF-8: {error}"))
    })
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatPreflightRequest<'a> {
    version: u32,
    kind: &'static str,
    turn_id: &'a str,
    /// Harness-minted identity of this exact heartbeat. The current turn UUID
    /// is reused for idempotent retries of the same turn and never across turns.
    invocation_id: &'a str,
    target_agent_pubkey: &'a str,
    requested_at: String,
    required_sources: &'a [RequiredSourceScope],
    ledger_instance_id: &'a str,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceStatus {
    Checked,
    Blocked,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceOutcome {
    pub required_source: RequiredSourceScope,
    pub status: SourceStatus,
    pub checked_at: String,
    pub receipt_id: String,
    /// Gateway/witness-store identity. Buzz validates its shape and exact
    /// invocation binding; the pinned gateway must back it with the durable
    /// AcceptanceStore rather than accepting this value as self-assertion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeartbeatPreflightResult {
    pub version: u32,
    pub turn_id: String,
    pub invocation_id: String,
    pub target_agent_pubkey: String,
    pub required_sources: Vec<RequiredSourceScope>,
    pub ledger_instance_id: String,
    pub authority_commit: String,
    pub remote_readback_commit: String,
    pub outcomes: Vec<SourceOutcome>,
}

impl HeartbeatPreflightResult {
    fn validate(
        &self,
        config: &HeartbeatPreflightConfig,
        turn_id: &str,
        invocation_id: &str,
        requested_at: DateTime<Utc>,
    ) -> Result<(), HeartbeatPreflightError> {
        if self.version != PROTOCOL_VERSION {
            return Err(HeartbeatPreflightError::InvalidResult(format!(
                "unsupported result version {}",
                self.version
            )));
        }
        if self.turn_id != turn_id || self.invocation_id != invocation_id {
            return Err(HeartbeatPreflightError::InvalidResult(
                "result identity does not match the harness request".into(),
            ));
        }
        if self.target_agent_pubkey != config.target_agent_pubkey {
            return Err(HeartbeatPreflightError::InvalidResult(
                "result agent identity does not match owner policy".into(),
            ));
        }
        if self.required_sources != config.required_sources {
            return Err(HeartbeatPreflightError::InvalidResult(
                "required-source manifest does not match owner config".into(),
            ));
        }
        if self.ledger_instance_id != config.ledger_instance_id
            || !is_token(&self.ledger_instance_id)
        {
            return Err(HeartbeatPreflightError::InvalidResult(
                "ledger instance does not match owner config".into(),
            ));
        }
        if !is_git_oid(&self.authority_commit)
            || !is_git_oid(&self.remote_readback_commit)
            || self.remote_readback_commit != self.authority_commit
        {
            return Err(HeartbeatPreflightError::InvalidResult(
                "authority and remote-readback commits must be valid and exactly equal".into(),
            ));
        }
        if self.outcomes.len() != config.required_sources.len() {
            return Err(HeartbeatPreflightError::InvalidResult(
                "result is missing one or more required-source outcomes".into(),
            ));
        }
        let mut blocked_sources = Vec::new();
        let mut witness_runs = HashSet::new();
        let mut receipt_digests = HashSet::new();
        for (expected, outcome) in config.required_sources.iter().zip(&self.outcomes) {
            if &outcome.required_source != expected {
                return Err(HeartbeatPreflightError::InvalidResult(
                    "source outcomes must match the complete owner-pinned scope manifest in order"
                        .into(),
                ));
            }
            let checked_at = DateTime::parse_from_rfc3339(&outcome.checked_at)
                .map_err(|_| {
                    HeartbeatPreflightError::InvalidResult(format!(
                        "source {:?} has an invalid checked_at timestamp",
                        expected.source
                    ))
                })?
                .with_timezone(&Utc);
            if checked_at < requested_at || checked_at > Utc::now() + chrono::Duration::minutes(5) {
                return Err(HeartbeatPreflightError::InvalidResult(format!(
                    "source {:?} proof is not fresh for this invocation",
                    expected.source
                )));
            }
            match outcome.status {
                SourceStatus::Checked
                    if outcome.item_count.is_some() && outcome.reason_code.is_none() =>
                {
                    let witness_run_id =
                        outcome.witness_run_id.as_deref().filter(|id| is_token(id));
                    let receipt_digest = outcome
                        .receipt_digest
                        .as_deref()
                        .filter(|digest| is_lower_hex(digest, 64));
                    let (Some(witness_run_id), Some(receipt_digest)) =
                        (witness_run_id, receipt_digest)
                    else {
                        return Err(HeartbeatPreflightError::InvalidResult(format!(
                                "source {:?} lacks a valid witness receipt accepted under this invocation",
                                expected.source
                            )));
                    };
                    if !is_token(&outcome.receipt_id)
                        || outcome.acceptance_context.as_deref() != Some(invocation_id)
                    {
                        return Err(HeartbeatPreflightError::InvalidResult(format!(
                                "source {:?} lacks a valid witness receipt accepted under this invocation",
                                expected.source
                            )));
                    }
                    if !witness_runs.insert(witness_run_id)
                        || !receipt_digests.insert(receipt_digest)
                    {
                        return Err(HeartbeatPreflightError::InvalidResult(
                            "each required source must carry a distinct witness run and receipt"
                                .into(),
                        ));
                    }
                }
                SourceStatus::Blocked
                    if outcome.item_count.is_none()
                        && outcome.reason_code.as_deref().is_some_and(is_token) =>
                {
                    if let Some(reason_code) = outcome.reason_code.as_deref() {
                        blocked_sources.push(format!("{}:{reason_code}", expected.source));
                    }
                }
                SourceStatus::Checked => {
                    return Err(HeartbeatPreflightError::InvalidResult(format!(
                        "checked source {:?} requires item_count and forbids reason_code",
                        expected.source
                    )));
                }
                SourceStatus::Blocked => {
                    return Err(HeartbeatPreflightError::InvalidResult(format!(
                        "blocked source {:?} requires reason_code and forbids item_count",
                        expected.source
                    )));
                }
            }
        }
        if !blocked_sources.is_empty() {
            return Err(HeartbeatPreflightError::IncompleteSweep(
                blocked_sources.join(","),
            ));
        }
        Ok(())
    }

    /// Render only the typed, validated fields. Raw process output never
    /// crosses the prompt boundary.
    pub(crate) fn prompt_section(&self) -> Result<String, HeartbeatPreflightError> {
        // `validate` is the primary trust boundary. Keep this second gate so a
        // future caller cannot render a manually constructed blocked result
        // into an otherwise normal heartbeat prompt.
        if self
            .outcomes
            .iter()
            .any(|outcome| outcome.status != SourceStatus::Checked)
        {
            return Err(HeartbeatPreflightError::IncompleteSweep(
                "one or more required sources are blocked".into(),
            ));
        }
        let json = serde_json::to_string(self).map_err(|error| {
            HeartbeatPreflightError::InvalidResult(format!(
                "failed to serialize trusted result: {error}"
            ))
        })?;
        Ok(format!(
            "[Trusted Heartbeat Preflight]\n\
             This JSON was produced and validated by the harness before this heartbeat. \
             A blocked source is not current and must not be described as checked.\n{json}"
        ))
    }
}

#[derive(Debug, Error)]
pub(crate) enum HeartbeatPreflightError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("required heartbeat-preflight policy is unavailable: {0}")]
    PolicyUnavailable(String),
    #[error("required heartbeat-preflight policy does not match its owner-pinned digest")]
    PolicyDigestMismatch,
    #[error("preflight policy target does not match this agent identity")]
    TargetAgentMismatch,
    #[error("required forwarded environment key is missing: {0}")]
    MissingForwardedEnv(String),
    #[error("preflight executable path is unsafe: {0}")]
    UnsafeProgram(String),
    #[error("preflight executable identity does not match owner pin")]
    ProgramIdentityMismatch,
    #[error("preflight executable code identity is invalid: {0}")]
    InvalidCodeIdentity(String),
    #[error("failed to start preflight process: {0}")]
    Spawn(std::io::Error),
    #[error("preflight process I/O failed: {0}")]
    Io(std::io::Error),
    #[error("preflight timed out after {0} ms")]
    Timeout(u64),
    #[error("preflight output exceeded configured limit")]
    OutputTooLarge,
    #[error("preflight exited unsuccessfully")]
    UnsuccessfulExit,
    #[error("preflight returned malformed JSON")]
    MalformedResult,
    #[error("invalid preflight result: {0}")]
    InvalidResult(String),
    #[error("preflight sweep did not check every required source: {0}")]
    IncompleteSweep(String),
}

async fn read_bounded<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut bytes = Vec::with_capacity(max_bytes.min(8192));
    let mut limited = reader.take(max_bytes.saturating_add(1) as u64);
    limited.read_to_end(&mut bytes).await?;
    let oversized = bytes.len() > max_bytes;
    Ok((bytes, oversized))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: metadata.len(),
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: metadata.len(),
            }
        }
    }
}

fn validate_program_path(path: &Path) -> Result<FileIdentity, HeartbeatPreflightError> {
    validate_program_path_with_ownership(path, cfg!(all(unix, not(test))))
}

fn validate_program_path_with_ownership(
    path: &Path,
    require_root_owner: bool,
) -> Result<FileIdentity, HeartbeatPreflightError> {
    #[cfg(not(unix))]
    let _ = require_root_owner;

    if !path.is_absolute() {
        return Err(HeartbeatPreflightError::UnsafeProgram(
            "path is not absolute".into(),
        ));
    }

    let mut current = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(Path::new(std::path::MAIN_SEPARATOR_STR)),
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir => {
                return Err(HeartbeatPreflightError::UnsafeProgram(
                    "path contains a relative traversal component".into(),
                ));
            }
        }

        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            HeartbeatPreflightError::UnsafeProgram(format!(
                "cannot inspect path component {}: {error}",
                current.display()
            ))
        })?;
        if metadata.file_type().is_symlink() {
            return Err(HeartbeatPreflightError::UnsafeProgram(format!(
                "path component {} is a symlink",
                current.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::fs::PermissionsExt;
            if require_root_owner && metadata.uid() != 0 {
                return Err(HeartbeatPreflightError::UnsafeProgram(format!(
                    "path component {} is not root-owned",
                    current.display()
                )));
            }
            if metadata.permissions().mode() & 0o022 != 0 {
                return Err(HeartbeatPreflightError::UnsafeProgram(format!(
                    "path component {} is group/world writable",
                    current.display()
                )));
            }
        }

        if index + 1 == components.len() {
            if !metadata.is_file() {
                return Err(HeartbeatPreflightError::UnsafeProgram(
                    "program is not a regular file".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o111 == 0 {
                    return Err(HeartbeatPreflightError::UnsafeProgram(
                        "program is not executable".into(),
                    ));
                }
            }
            return Ok(FileIdentity::from_metadata(&metadata));
        }
    }

    Err(HeartbeatPreflightError::UnsafeProgram(
        "program path has no file component".into(),
    ))
}

fn hash_file(mut file: &std::fs::File) -> Result<String, HeartbeatPreflightError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(HeartbeatPreflightError::Io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn codesign_requirement_arg(requirement: &str) -> String {
    // `codesign -R` accepts one requirement expression. `designated =>` is a
    // requirement-set label used by `codesign -r`, and prepending it here
    // makes an otherwise valid test requirement fail to compile.
    format!("-R={requirement}")
}

#[cfg(target_os = "macos")]
fn verify_macos_code_identity(
    path: &Path,
    config: &HeartbeatPreflightConfig,
) -> Result<(), HeartbeatPreflightError> {
    if let Some(requirement) = config.macos_designated_requirement.as_deref() {
        let status = std::process::Command::new("/usr/bin/codesign")
            .arg("--verify")
            .arg("--strict")
            .arg(codesign_requirement_arg(requirement))
            .arg(path)
            .status()
            .map_err(|error| HeartbeatPreflightError::InvalidCodeIdentity(error.to_string()))?;
        if !status.success() {
            return Err(HeartbeatPreflightError::InvalidCodeIdentity(
                "designated requirement mismatch".into(),
            ));
        }
    }

    if let Some(expected_team) = config.macos_team_identifier.as_deref() {
        let output = std::process::Command::new("/usr/bin/codesign")
            .args(["-d", "--verbose=4"])
            .arg(path)
            .output()
            .map_err(|error| HeartbeatPreflightError::InvalidCodeIdentity(error.to_string()))?;
        if !output.status.success() || output.stderr.len() > 64 * 1024 {
            return Err(HeartbeatPreflightError::InvalidCodeIdentity(
                "unable to read bounded signing identity".into(),
            ));
        }
        let details = String::from_utf8_lossy(&output.stderr);
        let actual_team = details
            .lines()
            .find_map(|line| line.strip_prefix("TeamIdentifier="));
        if actual_team != Some(expected_team) {
            return Err(HeartbeatPreflightError::InvalidCodeIdentity(
                "team identifier mismatch".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn verify_macos_code_identity(
    _path: &Path,
    config: &HeartbeatPreflightConfig,
) -> Result<(), HeartbeatPreflightError> {
    if config.macos_designated_requirement.is_some() || config.macos_team_identifier.is_some() {
        return Err(HeartbeatPreflightError::InvalidCodeIdentity(
            "macOS code identity pins cannot be verified on this platform".into(),
        ));
    }
    Ok(())
}

/// Immutable identity captured from the owner-installed executable. Production
/// Unix policy admits only all-root-owned paths, so an already-running model
/// process cannot replace the named executable between the final recheck and
/// `spawn()`.
struct VerifiedProgram {
    path: PathBuf,
    identity: FileIdentity,
}

impl VerifiedProgram {
    fn new(config: &HeartbeatPreflightConfig) -> Result<Self, HeartbeatPreflightError> {
        let path = Path::new(&config.program);
        let checked_identity = validate_program_path(path)?;
        verify_macos_code_identity(path, config)?;

        let source = std::fs::File::open(path).map_err(HeartbeatPreflightError::Io)?;
        let opened_identity =
            FileIdentity::from_metadata(&source.metadata().map_err(HeartbeatPreflightError::Io)?);
        if opened_identity != checked_identity
            || hash_file(&source)? != config.program_sha256
            || validate_program_path(path)? != checked_identity
        {
            return Err(HeartbeatPreflightError::ProgramIdentityMismatch);
        }
        verify_macos_code_identity(path, config)?;

        Ok(Self {
            path: path.to_path_buf(),
            identity: checked_identity,
        })
    }

    /// Repeat path-component, inode, digest, and code-identity validation at
    /// the last possible point before spawning the same root-owned path.
    fn recheck_before_exec(
        &self,
        config: &HeartbeatPreflightConfig,
    ) -> Result<(), HeartbeatPreflightError> {
        let named_identity = validate_program_path(&self.path)?;
        if named_identity != self.identity {
            return Err(HeartbeatPreflightError::ProgramIdentityMismatch);
        }

        let source = std::fs::File::open(&self.path).map_err(HeartbeatPreflightError::Io)?;
        let opened_identity =
            FileIdentity::from_metadata(&source.metadata().map_err(HeartbeatPreflightError::Io)?);
        if opened_identity != self.identity
            || hash_file(&source)? != config.program_sha256
            || validate_program_path(&self.path)? != self.identity
        {
            return Err(HeartbeatPreflightError::ProgramIdentityMismatch);
        }
        verify_macos_code_identity(&self.path, config)
    }

    /// Unit-test-only injection point for deterministic replacement between
    /// initial verification and the immediate pre-exec recheck. No runtime
    /// flag or environment value exposes this path in production.
    #[cfg(test)]
    fn recheck_before_exec_with_hook<F>(
        &self,
        config: &HeartbeatPreflightConfig,
        hook: F,
    ) -> Result<(), HeartbeatPreflightError>
    where
        F: FnOnce(),
    {
        hook();
        self.recheck_before_exec(config)
    }
}

fn verify_program(
    config: &HeartbeatPreflightConfig,
) -> Result<VerifiedProgram, HeartbeatPreflightError> {
    VerifiedProgram::new(config)
}

#[cfg(unix)]
async fn kill_preflight_tree(child: &mut tokio::process::Child, process_group_id: Option<u32>) {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;

    // Keep the PGID captured immediately after spawn. `Child::id()` becomes
    // `None` once the direct child is reaped, even though a descendant may
    // still hold stdout/stderr open and be the reason the operation timed out.
    if let Some(pgid) = process_group_id {
        let _ = killpg(Pid::from_raw(pgid as i32), Signal::SIGKILL);
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

#[cfg(not(unix))]
async fn kill_preflight_tree(child: &mut tokio::process::Child, _process_group_id: Option<u32>) {
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

/// Execute the configured preflight once for a heartbeat turn.
pub(crate) async fn run_heartbeat_preflight<P: HeartbeatPreflightPolicyProvider>(
    authority: &P,
    agent_pubkey: &str,
    turn_id: &str,
) -> Result<HeartbeatPreflightResult, HeartbeatPreflightError> {
    // Required policies are re-opened and re-hashed at every heartbeat. A
    // deleted, unreadable, replaced, or mistargeted policy cannot downgrade a
    // designated agent into the ordinary heartbeat path.
    let config = authority.load_for_run(agent_pubkey)?;

    // `turn_id` is minted as a UUID by the harness before this task is
    // dispatched. It is the acceptance context: retries of this exact turn are
    // idempotent, while another turn necessarily has another identity.
    let invocation_id = turn_id;
    let requested_at = Utc::now();
    let request = HeartbeatPreflightRequest {
        version: PROTOCOL_VERSION,
        kind: "buzz_heartbeat_preflight",
        turn_id,
        invocation_id,
        target_agent_pubkey: agent_pubkey,
        requested_at: requested_at.to_rfc3339(),
        required_sources: &config.required_sources,
        ledger_instance_id: &config.ledger_instance_id,
    };
    let request_bytes = serde_json::to_vec(&request).map_err(|error| {
        HeartbeatPreflightError::InvalidConfig(format!(
            "failed to serialize preflight request: {error}"
        ))
    })?;

    let mut forwarded_env = BTreeMap::new();
    for key in &config.forward_env {
        let value = std::env::var_os(key)
            .ok_or_else(|| HeartbeatPreflightError::MissingForwardedEnv(key.clone()))?;
        forwarded_env.insert(key, value);
    }

    let verified_program = verify_program(&config)?;
    let mut command = Command::new(&verified_program.path);
    command
        .args(&config.args)
        .env_clear()
        .envs(forwarded_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    verified_program.recheck_before_exec(&config)?;
    let mut child = command.spawn().map_err(HeartbeatPreflightError::Spawn)?;
    let process_group_id = child.id();
    let mut stdin = child.stdin.take().ok_or_else(|| {
        HeartbeatPreflightError::Io(std::io::Error::other("preflight stdin unavailable"))
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        HeartbeatPreflightError::Io(std::io::Error::other("preflight stdout unavailable"))
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        HeartbeatPreflightError::Io(std::io::Error::other("preflight stderr unavailable"))
    })?;

    let execution = async {
        stdin.write_all(&request_bytes).await?;
        stdin.write_all(b"\n").await?;
        stdin.shutdown().await?;
        drop(stdin);

        let (status, stdout, stderr) = tokio::join!(
            child.wait(),
            read_bounded(stdout, config.max_output_bytes),
            read_bounded(stderr, config.max_output_bytes),
        );
        Ok::<_, std::io::Error>((status?, stdout?, stderr?))
    };

    let (status, (stdout, stdout_oversized), (_stderr, stderr_oversized)) =
        match tokio::time::timeout(Duration::from_millis(config.timeout_ms), execution).await {
            Ok(result) => result.map_err(HeartbeatPreflightError::Io)?,
            Err(_) => {
                kill_preflight_tree(&mut child, process_group_id).await;
                return Err(HeartbeatPreflightError::Timeout(config.timeout_ms));
            }
        };

    if stdout_oversized || stderr_oversized {
        return Err(HeartbeatPreflightError::OutputTooLarge);
    }
    if !status.success() {
        return Err(HeartbeatPreflightError::UnsuccessfulExit);
    }

    let result: HeartbeatPreflightResult =
        serde_json::from_slice(&stdout).map_err(|_| HeartbeatPreflightError::MalformedResult)?;
    result.validate(&config, turn_id, invocation_id, requested_at)?;
    Ok(result)
}

/// Remove preflight control-plane configuration and explicitly forwarded
/// credential keys from the model subprocess environment.
pub(crate) fn scrub_agent_subprocess_env(command: &mut Command) {
    let always_scrubbed = [
        HEARTBEAT_PREFLIGHT_CONFIG_ENV,
        HEARTBEAT_PREFLIGHT_REQUIRED_ENV,
        HEARTBEAT_PREFLIGHT_POLICY_FILE_ENV,
        HEARTBEAT_PREFLIGHT_POLICY_SHA256_ENV,
        HEARTBEAT_INTERVAL_ENV,
    ];
    let mut candidate_keys: Vec<_> = std::env::vars_os().map(|(key, _)| key).collect();
    candidate_keys.extend(
        command
            .as_std()
            .get_envs()
            .map(|(key, _)| key.to_os_string()),
    );
    for key in candidate_keys {
        if key.to_str().is_some_and(|key| {
            always_scrubbed
                .iter()
                .chain(SAFE_FORWARDED_ENV_KEYS)
                .any(|reserved| reserved.eq_ignore_ascii_case(key))
        }) {
            command.env_remove(key);
        }
    }
    for key in always_scrubbed {
        command.env_remove(key);
    }
    // These are preflight-only IPC capabilities. Never let ambient parent
    // state expose them to the model process, even if the current policy is
    // absent, malformed, or targets another managed agent.
    for key in SAFE_FORWARDED_ENV_KEYS {
        command.env_remove(key);
    }
    let Ok(raw) = std::env::var(HEARTBEAT_PREFLIGHT_CONFIG_ENV) else {
        return;
    };
    let Ok(config) = HeartbeatPreflightConfig::parse(&raw) else {
        return;
    };
    for key in config.scrubbed_agent_env_keys() {
        command.env_remove(key);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TARGET_AGENT_PUBKEY: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn config(program: String, args: Vec<String>) -> HeartbeatPreflightConfig {
        let program_sha256 =
            hash_file(&std::fs::File::open(&program).expect("open helper for owner pin"))
                .expect("hash helper");
        HeartbeatPreflightConfig {
            version: 1,
            target_agent_pubkey: TARGET_AGENT_PUBKEY.into(),
            heartbeat_interval_seconds: Some(3_600),
            program,
            program_sha256,
            macos_designated_requirement: None,
            macos_team_identifier: None,
            args,
            required_sources: vec![
                RequiredSourceScope {
                    source: "gmail".into(),
                    account: "owner@example.com".into(),
                    scope: "inbox".into(),
                    policy_id: "gmail.required".into(),
                },
                RequiredSourceScope {
                    source: "slack".into(),
                    account: "owner-workspace".into(),
                    scope: "inbox".into(),
                    policy_id: "slack.required".into(),
                },
            ],
            ledger_instance_id: "ledger-primary".into(),
            timeout_ms: 10_000,
            max_output_bytes: 4096,
            forward_env: vec![],
        }
    }

    fn temp_script(name: &str, body: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let directory = std::env::current_dir()
            .expect("current directory")
            .join("target")
            .join("heartbeat-preflight-tests")
            .join(format!("{}-{}", name, Uuid::new_v4()));
        std::fs::create_dir_all(&directory).expect("create test directory");
        let mut directory_permissions = std::fs::metadata(&directory)
            .expect("directory metadata")
            .permissions();
        directory_permissions.set_mode(0o700);
        std::fs::set_permissions(&directory, directory_permissions).expect("secure test directory");
        let path = directory.join(format!("helper;{name} script"));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write helper");
        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&path, permissions).expect("make helper executable");
        (directory, path)
    }

    fn echo_result_body(status: &str, status_fields: &str) -> String {
        format!(
            r#"IFS= read -r request
turn=${{request#*\"turn_id\":\"}}
turn=${{turn%%\"*}}
invocation=${{request#*\"invocation_id\":\"}}
invocation=${{invocation%%\"*}}
requested=${{request#*\"requested_at\":\"}}
requested=${{requested%%\"*}}
printf '{{\"version\":1,\"turn_id\":\"%s\",\"invocation_id\":\"%s\",\"target_agent_pubkey\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"required_sources\":[{{\"source\":\"gmail\",\"account\":\"owner@example.com\",\"scope\":\"inbox\",\"policy_id\":\"gmail.required\"}},{{\"source\":\"slack\",\"account\":\"owner-workspace\",\"scope\":\"inbox\",\"policy_id\":\"slack.required\"}}],\"ledger_instance_id\":\"ledger-primary\",\"authority_commit\":\"1111111111111111111111111111111111111111\",\"remote_readback_commit\":\"1111111111111111111111111111111111111111\",\"outcomes\":[{{\"required_source\":{{\"source\":\"gmail\",\"account\":\"owner@example.com\",\"scope\":\"inbox\",\"policy_id\":\"gmail.required\"}},\"status\":\"checked\",\"checked_at\":\"%s\",\"receipt_id\":\"gmail:receipt\",\"witness_run_id\":\"gmail-run-%s\",\"receipt_digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"acceptance_context\":\"%s\",\"item_count\":0}},{{\"required_source\":{{\"source\":\"slack\",\"account\":\"owner-workspace\",\"scope\":\"inbox\",\"policy_id\":\"slack.required\"}},\"status\":\"{status}\",\"checked_at\":\"%s\",\"receipt_id\":\"slack:receipt\",\"witness_run_id\":\"slack-run-%s\",\"receipt_digest\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"acceptance_context\":\"%s\",{status_fields}}}]}}\n' "$turn" "$invocation" "$requested" "$invocation" "$invocation" "$requested" "$invocation" "$invocation""#
        )
    }

    #[tokio::test]
    async fn blocked_manifest_is_visible_and_fails_closed() {
        for reason_code in ["upstream_blocked", "not_configured", "failed", "missing"] {
            let (directory, path) = temp_script(
                reason_code,
                &echo_result_body("blocked", &format!("\"reason_code\":\"{reason_code}\"")),
            );
            let error = run_heartbeat_preflight(
                &config(path.to_string_lossy().into_owned(), vec![]),
                TARGET_AGENT_PUBKEY,
                "turn-1",
            )
            .await
            .expect_err("a blocked required source must suppress the heartbeat");
            assert!(matches!(
                &error,
                HeartbeatPreflightError::IncompleteSweep(blocked)
                    if blocked == &format!("slack:{reason_code}")
            ));
            assert!(
                error.to_string().contains(&format!("slack:{reason_code}")),
                "the blocked source and reason must remain visible"
            );
            std::fs::remove_dir_all(directory).expect("remove test directory");
        }
    }

    #[tokio::test]
    async fn required_policy_is_reread_and_loss_fails_closed_before_gateway() {
        let (directory, program) = temp_script(
            "required-policy",
            &echo_result_body("checked", "\"item_count\":0"),
        );
        let policy = config(program.to_string_lossy().into_owned(), vec![]);
        let policy_path = directory.join("owner-policy.json");
        let policy_bytes = serde_json::to_vec(&policy).expect("serialize owner policy");
        std::fs::write(&policy_path, &policy_bytes).expect("write owner policy");
        std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o600))
            .expect("secure owner policy");
        let authority = HeartbeatPreflightAuthority::required_file(
            policy_path.clone(),
            hex::encode(Sha256::digest(&policy_bytes)),
            TARGET_AGENT_PUBKEY,
            3_600,
        )
        .expect("valid required policy");

        run_heartbeat_preflight(&authority, TARGET_AGENT_PUBKEY, "required-turn-1")
            .await
            .expect("first current policy run");
        std::fs::write(&policy_path, b"{}").expect("replace owner policy");
        assert!(matches!(
            run_heartbeat_preflight(&authority, TARGET_AGENT_PUBKEY, "required-turn-2").await,
            Err(HeartbeatPreflightError::PolicyDigestMismatch)
        ));
        std::fs::remove_file(&policy_path).expect("remove owner policy");
        assert!(matches!(
            run_heartbeat_preflight(&authority, TARGET_AGENT_PUBKEY, "required-turn-3").await,
            Err(HeartbeatPreflightError::PolicyUnavailable(_))
        ));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn same_invocation_retry_is_idempotent_but_prior_context_replay_is_rejected() {
        let (directory, path) =
            temp_script("same-run", &echo_result_body("checked", "\"item_count\":0"));
        let config = config(path.to_string_lossy().into_owned(), vec![]);

        let first = run_heartbeat_preflight(&config, TARGET_AGENT_PUBKEY, "same-turn")
            .await
            .expect("first attempt");
        let retry = run_heartbeat_preflight(&config, TARGET_AGENT_PUBKEY, "same-turn")
            .await
            .expect("same invocation retry");
        assert_eq!(first.invocation_id, retry.invocation_id);
        assert_eq!(
            first.outcomes[0].witness_run_id,
            retry.outcomes[0].witness_run_id
        );

        let mut replay = retry;
        replay.turn_id = "different-turn".into();
        replay.invocation_id = "different-turn".into();
        let requested_at = Utc::now() - chrono::Duration::seconds(1);
        let error = replay
            .validate(&config, "different-turn", "different-turn", requested_at)
            .expect_err("a result carrying prior acceptance contexts must not cross runs");
        assert!(matches!(error, HeartbeatPreflightError::InvalidResult(_)));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn required_policy_target_mismatch_is_not_treated_as_absent() {
        let (directory, program) = temp_script("required-target", "exit 0");
        let mut policy = config(program.to_string_lossy().into_owned(), vec![]);
        policy.target_agent_pubkey = "b".repeat(64);
        let policy_path = directory.join("owner-policy.json");
        let policy_bytes = serde_json::to_vec(&policy).expect("serialize owner policy");
        std::fs::write(&policy_path, &policy_bytes).expect("write owner policy");
        let error = HeartbeatPreflightAuthority::required_file(
            policy_path,
            hex::encode(Sha256::digest(&policy_bytes)),
            TARGET_AGENT_PUBKEY,
            3_600,
        )
        .expect_err("mistargeted required policy must fail startup");
        assert!(matches!(
            error,
            HeartbeatPreflightError::TargetAgentMismatch
        ));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn required_policy_must_carry_the_exact_positive_owner_cadence() {
        let (directory, program) = temp_script("required-cadence", "exit 0");
        let policy_path = directory.join("owner-policy.json");
        let mut policy = config(program.to_string_lossy().into_owned(), vec![]);
        for (policy_cadence, designation_cadence) in [(None, 3_600), (Some(60), 3_600)] {
            policy.heartbeat_interval_seconds = policy_cadence;
            let bytes = serde_json::to_vec(&policy).expect("serialize owner policy");
            std::fs::write(&policy_path, &bytes).expect("write owner policy");
            let error = HeartbeatPreflightAuthority::required_file(
                policy_path.clone(),
                hex::encode(Sha256::digest(&bytes)),
                TARGET_AGENT_PUBKEY,
                designation_cadence,
            )
            .expect_err("missing or mismatched required cadence must fail startup");
            assert!(matches!(error, HeartbeatPreflightError::InvalidConfig(_)));
        }
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn omitted_required_source_fails_closed() {
        let body = r#"IFS= read -r request
turn=${request#*\"turn_id\":\"}; turn=${turn%%\"*}
invocation=${request#*\"invocation_id\":\"}; invocation=${invocation%%\"*}
requested=${request#*\"requested_at\":\"}; requested=${requested%%\"*}
printf '{\"version\":1,\"turn_id\":\"%s\",\"invocation_id\":\"%s\",\"target_agent_pubkey\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"required_sources\":[{\"source\":\"gmail\",\"account\":\"owner@example.com\",\"scope\":\"inbox\",\"policy_id\":\"gmail.required\"},{\"source\":\"slack\",\"account\":\"owner-workspace\",\"scope\":\"inbox\",\"policy_id\":\"slack.required\"}],\"ledger_instance_id\":\"ledger-primary\",\"authority_commit\":\"1111111111111111111111111111111111111111\",\"remote_readback_commit\":\"1111111111111111111111111111111111111111\",\"outcomes\":[{\"required_source\":{\"source\":\"gmail\",\"account\":\"owner@example.com\",\"scope\":\"inbox\",\"policy_id\":\"gmail.required\"},\"status\":\"checked\",\"checked_at\":\"%s\",\"receipt_id\":\"gmail:receipt\",\"witness_run_id\":\"gmail-run-%s\",\"receipt_digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"acceptance_context\":\"%s\",\"item_count\":0}]}\n' "$turn" "$invocation" "$requested" "$invocation" "$invocation""#;
        let (directory, path) = temp_script("partial", body);
        let error = run_heartbeat_preflight(
            &config(path.to_string_lossy().into_owned(), vec![]),
            TARGET_AGENT_PUBKEY,
            "turn-1",
        )
        .await
        .expect_err("partial manifest must fail");
        assert!(matches!(error, HeartbeatPreflightError::InvalidResult(_)));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn timeout_malformed_and_oversized_output_fail_closed() {
        let (timeout_dir, timeout_path) = temp_script("timeout", "/bin/sleep 2");
        let mut timeout_config = config(timeout_path.to_string_lossy().into_owned(), vec![]);
        timeout_config.timeout_ms = 100;
        assert!(matches!(
            run_heartbeat_preflight(&timeout_config, TARGET_AGENT_PUBKEY, "turn-timeout").await,
            Err(HeartbeatPreflightError::Timeout(100))
        ));

        let (malformed_dir, malformed_path) = temp_script("malformed", "printf 'not-json'");
        assert!(matches!(
            run_heartbeat_preflight(
                &config(malformed_path.to_string_lossy().into_owned(), vec![]),
                TARGET_AGENT_PUBKEY,
                "turn-malformed"
            )
            .await,
            Err(HeartbeatPreflightError::MalformedResult)
        ));

        let (oversized_dir, oversized_path) =
            temp_script("oversized", "/usr/bin/head -c 5000 /dev/zero");
        let oversized = config(oversized_path.to_string_lossy().into_owned(), vec![]);
        assert!(matches!(
            run_heartbeat_preflight(&oversized, TARGET_AGENT_PUBKEY, "turn-oversized").await,
            Err(HeartbeatPreflightError::OutputTooLarge)
        ));

        for directory in [timeout_dir, malformed_dir, oversized_dir] {
            std::fs::remove_dir_all(directory).expect("remove test directory");
        }
    }

    #[tokio::test]
    async fn executable_path_and_args_are_literal_and_invocation_ids_are_unique() {
        let body = format!(
            "[ \"$1\" = 'arg;touch should-not-exist' ] || exit 9\n{}",
            echo_result_body("checked", "\"item_count\":3")
        );
        let (directory, path) = temp_script("literal", &body);
        let config = config(
            path.to_string_lossy().into_owned(),
            vec!["arg;touch should-not-exist".into()],
        );
        let first = run_heartbeat_preflight(&config, TARGET_AGENT_PUBKEY, "turn-1")
            .await
            .expect("first run");
        let second = run_heartbeat_preflight(&config, TARGET_AGENT_PUBKEY, "turn-2")
            .await
            .expect("second run");
        assert_ne!(first.invocation_id, second.invocation_id);
        assert!(!directory.join("should-not-exist").exists());
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn consecutive_runs_accept_distinct_equal_authority_and_readback_commits() {
        let body = r#"state=$1
if [ -e "$state" ]; then
  commit=2222222222222222222222222222222222222222
else
  : > "$state"
  commit=1111111111111111111111111111111111111111
fi
IFS= read -r request
turn=${request#*\"turn_id\":\"}; turn=${turn%%\"*}
invocation=${request#*\"invocation_id\":\"}; invocation=${invocation%%\"*}
requested=${request#*\"requested_at\":\"}; requested=${requested%%\"*}
printf '{"version":1,"turn_id":"%s","invocation_id":"%s","target_agent_pubkey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","required_sources":[{"source":"gmail","account":"owner@example.com","scope":"inbox","policy_id":"gmail.required"},{"source":"slack","account":"owner-workspace","scope":"inbox","policy_id":"slack.required"}],"ledger_instance_id":"ledger-primary","authority_commit":"%s","remote_readback_commit":"%s","outcomes":[{"required_source":{"source":"gmail","account":"owner@example.com","scope":"inbox","policy_id":"gmail.required"},"status":"checked","checked_at":"%s","receipt_id":"gmail:receipt","witness_run_id":"gmail-run-%s","receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","acceptance_context":"%s","item_count":0},{"required_source":{"source":"slack","account":"owner-workspace","scope":"inbox","policy_id":"slack.required"},"status":"checked","checked_at":"%s","receipt_id":"slack:receipt","witness_run_id":"slack-run-%s","receipt_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","acceptance_context":"%s","item_count":0}]}\n' "$turn" "$invocation" "$commit" "$commit" "$requested" "$invocation" "$invocation" "$requested" "$invocation" "$invocation""#;
        let (directory, path) = temp_script("moving-commit", body);
        let state_path = directory.join("run-state");
        let config = config(
            path.to_string_lossy().into_owned(),
            vec![state_path.to_string_lossy().into_owned()],
        );

        let first = run_heartbeat_preflight(&config, TARGET_AGENT_PUBKEY, "turn-commit-1")
            .await
            .expect("first committed sweep");
        let second = run_heartbeat_preflight(&config, TARGET_AGENT_PUBKEY, "turn-commit-2")
            .await
            .expect("second committed sweep");

        assert_eq!(
            first.authority_commit,
            "1111111111111111111111111111111111111111"
        );
        assert_eq!(first.remote_readback_commit, first.authority_commit);
        assert_eq!(
            second.authority_commit,
            "2222222222222222222222222222222222222222"
        );
        assert_eq!(second.remote_readback_commit, second.authority_commit);
        assert_ne!(first.authority_commit, second.authority_commit);
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn config_is_strict_and_requires_absolute_program() {
        let raw =
            r#"{"version":1,"program":"relative","required_sources":["gmail"],"unknown":true}"#;
        assert!(HeartbeatPreflightConfig::parse(raw).is_err());

        let raw = r#"{"version":1,"program":"relative","required_sources":["gmail"]}"#;
        assert!(HeartbeatPreflightConfig::parse(raw).is_err());
    }

    #[test]
    fn production_macos_policy_requires_both_code_identity_pins() {
        let (directory, path) = temp_script("code-identity-config", "exit 0");
        let mut candidate = config(path.to_string_lossy().into_owned(), vec![]);
        assert!(candidate.validate_macos_identity_pins(true).is_err());

        candidate.macos_designated_requirement = Some("identifier com.example.gateway".into());
        assert!(candidate.validate_macos_identity_pins(true).is_err());
        candidate.macos_team_identifier = Some("TEAMIDENTIFIER".into());
        candidate
            .validate_macos_identity_pins(true)
            .expect("both pins satisfy the production config gate");
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn codesign_test_requirement_is_passed_as_one_expression() {
        assert_eq!(
            codesign_requirement_arg("identifier \"com.example.gateway\" and anchor apple generic"),
            "-R=identifier \"com.example.gateway\" and anchor apple generic"
        );
    }

    #[test]
    fn production_path_policy_rejects_non_root_owned_components() {
        use std::os::unix::fs::MetadataExt;

        let (directory, path) = temp_script("root-owner", "exit 0");
        if std::fs::metadata(&path).expect("helper metadata").uid() != 0 {
            let error = validate_program_path_with_ownership(&path, true)
                .expect_err("production path must be all-root-owned");
            assert!(matches!(error, HeartbeatPreflightError::UnsafeProgram(_)));
        }
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn policy_activates_only_for_exact_target_pubkey() {
        let (directory, path) = temp_script("target", "exit 0");
        let owner_pin =
            hash_file(&std::fs::File::open(&path).expect("open helper")).expect("hash helper");
        let raw = serde_json::json!({
            "version": 1,
            "target_agent_pubkey": "a".repeat(64),
            "program": path,
            "program_sha256": owner_pin,
            "required_sources": [{
                "source": "gmail",
                "account": "owner@example.com",
                "scope": "inbox",
                "policy_id": "gmail.required"
            }],
            "ledger_instance_id": "ledger-primary",
        })
        .to_string();

        assert!(
            HeartbeatPreflightConfig::parse_for_agent(&raw, &"b".repeat(64))
                .expect("other target is valid")
                .is_none()
        );
        assert!(
            HeartbeatPreflightConfig::parse_for_agent(&raw, &"a".repeat(64))
                .expect("target config parses")
                .is_some()
        );

        let malformed_for_target = serde_json::json!({
            "target_agent_pubkey": "a".repeat(64),
            "program": "not-an-absolute-program",
        })
        .to_string();
        assert!(
            HeartbeatPreflightConfig::parse_for_agent(&malformed_for_target, &"b".repeat(64))
                .expect("another agent must ignore non-target policy details")
                .is_none()
        );
        assert!(
            HeartbeatPreflightConfig::parse_for_agent(&malformed_for_target, &"a".repeat(64))
                .is_err()
        );
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn forwarding_denies_all_secrets_and_allows_only_gateway_ipc_metadata() {
        let (directory, path) = temp_script("env", "exit 0");
        let base = config(path.to_string_lossy().into_owned(), vec![]);
        for denied in [
            "BUZZ_PRIVATE_KEY",
            "NOSTR_PRIVATE_KEY",
            "BUZZ_AUTH_TAG",
            "BUZZ_RELAY_URL",
            "BUZZ_RELAY_TOKEN",
            "BUZZ_AUTH_SECRET",
            "BUZZ_ACP_HEARTBEAT_PREFLIGHT_CONFIG",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "PROVIDER_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "SOME_PASSWORD",
        ] {
            let mut candidate = base.clone();
            candidate.forward_env = vec![denied.into()];
            assert!(candidate.validate().is_err(), "{denied} must be denied");
        }

        for allowed in SAFE_FORWARDED_ENV_KEYS {
            let mut candidate = base.clone();
            candidate.forward_env = vec![(*allowed).into()];
            candidate.validate().expect("safe IPC metadata key");

            let mut wrong_case = base.clone();
            wrong_case.forward_env = vec![allowed.to_ascii_lowercase()];
            assert!(wrong_case.validate().is_err());
        }
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn model_env_scrub_removes_ambient_and_explicit_case_variants() {
        let mut command = Command::new("ignored");
        command
            .env("buzz_heartbeat_gateway_socket", "agent-controlled")
            .env("buzz_acp_heartbeat_interval", "1");
        scrub_agent_subprocess_env(&mut command);

        let env: BTreeMap<_, _> = command
            .as_std()
            .get_envs()
            .map(|(key, value)| (key.to_os_string(), value.map(ToOwned::to_owned)))
            .collect();
        assert_eq!(
            env.get(std::ffi::OsStr::new("buzz_heartbeat_gateway_socket")),
            Some(&None)
        );
        assert_eq!(
            env.get(std::ffi::OsStr::new("buzz_acp_heartbeat_interval")),
            Some(&None)
        );
    }

    #[tokio::test]
    async fn execution_revalidates_target_and_rejects_constructed_denied_env() {
        let (directory, path) = temp_script("execution-revalidation", "exit 99");
        let base = config(path.to_string_lossy().into_owned(), vec![]);

        assert!(matches!(
            run_heartbeat_preflight(&base, &"b".repeat(64), "turn-wrong-target").await,
            Err(HeartbeatPreflightError::TargetAgentMismatch)
        ));

        let mut denied = base;
        denied.forward_env = vec!["BUZZ_PRIVATE_KEY".into()];
        assert!(matches!(
            run_heartbeat_preflight(&denied, TARGET_AGENT_PUBKEY, "turn-denied-env").await,
            Err(HeartbeatPreflightError::InvalidConfig(_))
        ));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn replacement_symlink_and_unsafe_modes_are_rejected() {
        use std::os::unix::fs::symlink;

        let (replacement_dir, replacement_path) = temp_script(
            "replacement",
            &echo_result_body("checked", "\"item_count\":0"),
        );
        let replacement_config = config(replacement_path.to_string_lossy().into_owned(), vec![]);
        let replacement = replacement_dir.join("replacement-helper");
        std::fs::write(&replacement, "#!/bin/sh\nexit 0\n").expect("write replacement");
        let mut permissions = std::fs::metadata(&replacement)
            .expect("replacement metadata")
            .permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&replacement, permissions).expect("replacement mode");
        std::fs::rename(&replacement, &replacement_path).expect("replace executable path");
        assert!(matches!(
            run_heartbeat_preflight(&replacement_config, TARGET_AGENT_PUBKEY, "turn-replaced")
                .await,
            Err(HeartbeatPreflightError::ProgramIdentityMismatch)
        ));

        let (symlink_dir, symlink_target) = temp_script("symlink", "exit 0");
        let symlink_path = symlink_dir.join("linked-helper");
        symlink(&symlink_target, &symlink_path).expect("create symlink");
        let mut symlink_config = config(symlink_target.to_string_lossy().into_owned(), vec![]);
        symlink_config.program = symlink_path.to_string_lossy().into_owned();
        assert!(matches!(
            run_heartbeat_preflight(&symlink_config, TARGET_AGENT_PUBKEY, "turn-symlink").await,
            Err(HeartbeatPreflightError::UnsafeProgram(_))
        ));

        let symlinked_parent = symlink_dir.join("linked-parent");
        symlink(&symlink_dir, &symlinked_parent).expect("create parent-component symlink");
        let mut component_config = config(symlink_target.to_string_lossy().into_owned(), vec![]);
        component_config.program = symlinked_parent
            .join(symlink_target.file_name().expect("helper filename"))
            .to_string_lossy()
            .into_owned();
        assert!(matches!(
            run_heartbeat_preflight(
                &component_config,
                TARGET_AGENT_PUBKEY,
                "turn-component-symlink"
            )
            .await,
            Err(HeartbeatPreflightError::UnsafeProgram(_))
        ));

        let (mode_dir, mode_path) = temp_script("mode", "exit 0");
        let mode_config = config(mode_path.to_string_lossy().into_owned(), vec![]);
        let mut mode_permissions = std::fs::metadata(&mode_path)
            .expect("mode metadata")
            .permissions();
        mode_permissions.set_mode(0o722);
        std::fs::set_permissions(&mode_path, mode_permissions).expect("unsafe executable mode");
        assert!(matches!(
            run_heartbeat_preflight(&mode_config, TARGET_AGENT_PUBKEY, "turn-mode").await,
            Err(HeartbeatPreflightError::UnsafeProgram(_))
        ));

        let (parent_dir, parent_path) = temp_script("parent-mode", "exit 0");
        let parent_config = config(parent_path.to_string_lossy().into_owned(), vec![]);
        let mut parent_permissions = std::fs::metadata(&parent_dir)
            .expect("parent metadata")
            .permissions();
        parent_permissions.set_mode(0o777);
        std::fs::set_permissions(&parent_dir, parent_permissions).expect("unsafe parent mode");
        assert!(matches!(
            run_heartbeat_preflight(&parent_config, TARGET_AGENT_PUBKEY, "turn-parent-mode").await,
            Err(HeartbeatPreflightError::UnsafeProgram(_))
        ));

        // Restore directory/file modes so cleanup is deterministic.
        std::fs::set_permissions(&parent_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore parent mode");
        std::fs::set_permissions(&mode_path, std::fs::Permissions::from_mode(0o700))
            .expect("restore executable mode");
        for directory in [replacement_dir, symlink_dir, mode_dir, parent_dir] {
            std::fs::remove_dir_all(directory).expect("remove test directory");
        }
    }

    #[test]
    fn immediate_pre_exec_recheck_detects_toctou_replacement() {
        let (directory, path) =
            temp_script("toctou", &echo_result_body("checked", "\"item_count\":0"));
        let config = config(path.to_string_lossy().into_owned(), vec![]);
        let verified = verify_program(&config).expect("initial program verification");

        let replacement = directory.join("toctou-replacement");
        assert!(matches!(
            verified.recheck_before_exec_with_hook(&config, || {
                std::fs::write(&replacement, "#!/bin/sh\nexit 0\n")
                    .expect("write TOCTOU replacement");
                std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700))
                    .expect("secure replacement mode");
                std::fs::rename(&replacement, &path).expect("replace after initial verification");
            }),
            Err(HeartbeatPreflightError::ProgramIdentityMismatch)
        ));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn commit_mismatch_fails_closed() {
        let body = echo_result_body("checked", "\"item_count\":0").replace(
            "\\\"remote_readback_commit\\\":\\\"1111111111111111111111111111111111111111\\\"",
            "\\\"remote_readback_commit\\\":\\\"2222222222222222222222222222222222222222\\\"",
        );
        let (directory, path) = temp_script("commit-mismatch", &body);
        assert!(matches!(
            run_heartbeat_preflight(
                &config(path.to_string_lossy().into_owned(), vec![]),
                TARGET_AGENT_PUBKEY,
                "turn-commit"
            )
            .await,
            Err(HeartbeatPreflightError::InvalidResult(_))
        ));
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn invalid_or_omitted_commit_fields_fail_closed() {
        let valid = echo_result_body("checked", "\"item_count\":0");
        let invalid_authority = valid.replacen(
            "\\\"authority_commit\\\":\\\"1111111111111111111111111111111111111111\\\"",
            "\\\"authority_commit\\\":\\\"not-an-object-id\\\"",
            1,
        );
        let (invalid_dir, invalid_path) = temp_script("invalid-commit", &invalid_authority);
        assert!(matches!(
            run_heartbeat_preflight(
                &config(invalid_path.to_string_lossy().into_owned(), vec![]),
                TARGET_AGENT_PUBKEY,
                "turn-invalid-commit"
            )
            .await,
            Err(HeartbeatPreflightError::InvalidResult(_))
        ));

        let omitted_readback = valid.replace(
            ",\\\"remote_readback_commit\\\":\\\"1111111111111111111111111111111111111111\\\"",
            "",
        );
        let (omitted_dir, omitted_path) = temp_script("omitted-commit", &omitted_readback);
        assert!(matches!(
            run_heartbeat_preflight(
                &config(omitted_path.to_string_lossy().into_owned(), vec![]),
                TARGET_AGENT_PUBKEY,
                "turn-omitted-commit"
            )
            .await,
            Err(HeartbeatPreflightError::MalformedResult)
        ));

        let unknown_field = valid.replacen(
            "\\\"version\\\":1",
            "\\\"version\\\":1,\\\"unexpected\\\":true",
            1,
        );
        let (unknown_dir, unknown_path) = temp_script("unknown-result-field", &unknown_field);
        assert!(matches!(
            run_heartbeat_preflight(
                &config(unknown_path.to_string_lossy().into_owned(), vec![]),
                TARGET_AGENT_PUBKEY,
                "turn-unknown-field"
            )
            .await,
            Err(HeartbeatPreflightError::MalformedResult)
        ));

        for directory in [invalid_dir, omitted_dir, unknown_dir] {
            std::fs::remove_dir_all(directory).expect("remove test directory");
        }
    }

    #[tokio::test]
    async fn timeout_kills_descendant_process_group() {
        use nix::sys::signal::kill;
        use nix::unistd::Pid;

        let (directory, path) = temp_script(
            "descendant",
            "/bin/sleep 30 &\nprintf '%s' \"$!\" > \"$1\"\nexit 0",
        );
        let pid_path = directory.join("descendant.pid");
        let mut timeout_config = config(
            path.to_string_lossy().into_owned(),
            vec![pid_path.to_string_lossy().into_owned()],
        );
        timeout_config.timeout_ms = 3_000;
        assert!(matches!(
            run_heartbeat_preflight(&timeout_config, TARGET_AGENT_PUBKEY, "turn-descendant").await,
            Err(HeartbeatPreflightError::Timeout(3_000))
        ));
        let pid: i32 = std::fs::read_to_string(&pid_path)
            .expect("descendant pid")
            .parse()
            .expect("numeric descendant pid");
        let mut gone = false;
        for _ in 0..80 {
            if kill(Pid::from_raw(pid), None).is_err() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(gone, "preflight descendant {pid} survived timeout");
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }
}
