//! Fail-closed evidence collection for source queries performed during an ACP turn.
//!
//! This module deliberately observes only ACP `session/update` notifications. Text
//! emitted by the model, including text printed by a shell tool, is never parsed as
//! evidence. Runtime integration is intentionally separate: the harness owns the
//! collector, mints turn identifiers, and feeds it top-level wire notifications.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// The terminal state reported by an ACP `tool_call_update`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolTerminalStatus {
    /// The MCP call completed. An empty result is still a completed call.
    Completed,
    /// The MCP call failed.
    Failed,
    /// The MCP call was cancelled.
    Cancelled,
}

impl ToolTerminalStatus {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// An exact MCP server/tool identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolIdentity {
    /// Configured MCP server name.
    pub server: String,
    /// Configured bare MCP tool name.
    pub tool: String,
}

impl ToolIdentity {
    /// Construct a validated identity.
    pub fn new(
        server: impl Into<String>,
        tool: impl Into<String>,
    ) -> Result<Self, AttestationError> {
        let server = server.into();
        let tool = tool.into();
        if server.is_empty() || tool.is_empty() {
            return Err(AttestationError::InvalidPolicy(
                "tool server and name must be non-empty".to_owned(),
            ));
        }
        Ok(Self { server, tool })
    }

    fn from_acp_title(title: &str) -> Option<Self> {
        let parsed = title
            .strip_prefix("mcp.")
            .and_then(|name| name.split_once('.'))
            .or_else(|| title.split_once("__"));
        let (server, tool) = parsed?;
        if server.is_empty() || tool.is_empty() || tool.contains("__") {
            return None;
        }
        Some(Self {
            server: server.to_owned(),
            tool: tool.to_owned(),
        })
    }
}

/// How a required source query matches the arguments from `rawInput`.
#[derive(Clone, Debug, PartialEq)]
pub enum ArgumentMatcher {
    /// Require the complete JSON value to be equal.
    Exact(Value),
    /// Require every field/value in this object to appear recursively in the call.
    ObjectSubset(Value),
}

impl ArgumentMatcher {
    fn matches(&self, actual: &Value) -> bool {
        match self {
            Self::Exact(expected) => expected == actual,
            Self::ObjectSubset(expected) => json_subset(expected, actual),
        }
    }
}

/// One source query that must complete before a turn may be called current.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceRequirement {
    /// Stable human-readable requirement name, such as `gmail-primary`.
    pub name: String,
    /// Exact MCP destination required for this source.
    pub identity: ToolIdentity,
    /// Required argument shape.
    pub arguments: ArgumentMatcher,
}

impl SourceRequirement {
    /// Construct a source requirement.
    pub fn new(
        name: impl Into<String>,
        identity: ToolIdentity,
        arguments: ArgumentMatcher,
    ) -> Result<Self, AttestationError> {
        let name = name.into();
        if name.is_empty() {
            return Err(AttestationError::InvalidPolicy(
                "source requirement name must be non-empty".to_owned(),
            ));
        }
        if !matches!(arguments_value(&arguments), Value::Object(_)) {
            return Err(AttestationError::InvalidPolicy(format!(
                "source requirement '{name}' arguments must be an object"
            )));
        }
        Ok(Self {
            name,
            identity,
            arguments,
        })
    }
}

fn arguments_value(matcher: &ArgumentMatcher) -> &Value {
    match matcher {
        ArgumentMatcher::Exact(value) | ArgumentMatcher::ObjectSubset(value) => value,
    }
}

/// Trusted configuration used to resolve ACP titles and match required queries.
#[derive(Clone, Debug)]
pub struct SourceQueryPolicy {
    routes: HashMap<String, ToolIdentity>,
    requirements: Vec<SourceRequirement>,
    not_configured_sources: Vec<String>,
}

impl SourceQueryPolicy {
    /// Build and validate a policy.
    ///
    /// `routes` maps an exact ACP tool title to the exact MCP server/tool pair.
    /// Buzz-qualified titles (`server__tool`) are also resolved without an
    /// explicit route.
    pub fn new(
        routes: impl IntoIterator<Item = (String, ToolIdentity)>,
        requirements: Vec<SourceRequirement>,
    ) -> Result<Self, AttestationError> {
        if requirements.is_empty() {
            return Err(AttestationError::InvalidPolicy(
                "at least one source requirement is required".to_owned(),
            ));
        }

        let mut route_map = HashMap::new();
        for (title, identity) in routes {
            if title.is_empty() {
                return Err(AttestationError::InvalidPolicy(
                    "ACP tool title must be non-empty".to_owned(),
                ));
            }
            if let Some(existing) = route_map.get(&title) {
                if existing != &identity {
                    return Err(AttestationError::InvalidPolicy(format!(
                        "conflicting ACP tool route '{title}'"
                    )));
                }
            } else {
                route_map.insert(title, identity);
            }
        }

        let mut names = HashSet::new();
        for requirement in &requirements {
            if !names.insert(requirement.name.clone()) {
                return Err(AttestationError::InvalidPolicy(format!(
                    "duplicate source requirement '{}'",
                    requirement.name
                )));
            }
        }

        Ok(Self {
            routes: route_map,
            requirements,
            not_configured_sources: Vec::new(),
        })
    }

    /// Parse a strict harness-owned heartbeat source policy document.
    ///
    /// The JSON is runtime configuration, never model output. Unknown fields,
    /// unsupported versions, incomplete requirements, and duplicate names fail
    /// closed at startup.
    pub fn from_json(json: &str) -> Result<Self, AttestationError> {
        let document: SourcePolicyDocument = serde_json::from_str(json)
            .map_err(|error| AttestationError::InvalidPolicy(error.to_string()))?;
        if document.version != 1 {
            return Err(AttestationError::InvalidPolicy(format!(
                "unsupported heartbeat source policy version {}",
                document.version
            )));
        }
        if document.sources.is_empty() {
            return Err(AttestationError::InvalidPolicy(
                "at least one configured source is required".to_owned(),
            ));
        }

        let mut routes = Vec::new();
        let mut requirements = Vec::new();
        let mut not_configured_sources = Vec::new();
        let mut names = HashSet::new();
        for source in document.sources {
            let name = source.name().to_owned();
            if name.is_empty() || !names.insert(name.clone()) {
                return Err(AttestationError::InvalidPolicy(format!(
                    "source name must be non-empty and unique: '{name}'"
                )));
            }
            match source {
                SourcePolicyEntry::Required {
                    name,
                    server,
                    tool,
                    arguments,
                    argument_match,
                    titles,
                } => {
                    let identity = ToolIdentity::new(server, tool)?;
                    for title in titles {
                        routes.push((title, identity.clone()));
                    }
                    let matcher = match argument_match {
                        PolicyArgumentMatch::Exact => ArgumentMatcher::Exact(arguments),
                        PolicyArgumentMatch::ObjectSubset => {
                            ArgumentMatcher::ObjectSubset(arguments)
                        }
                    };
                    requirements.push(SourceRequirement::new(name, identity, matcher)?);
                }
                SourcePolicyEntry::NotConfigured { name } => {
                    not_configured_sources.push(name);
                }
            }
        }

        let mut policy = if requirements.is_empty() {
            Self {
                routes: HashMap::new(),
                requirements,
                not_configured_sources: Vec::new(),
            }
        } else {
            Self::new(routes, requirements)?
        };
        policy.not_configured_sources = not_configured_sources;
        Ok(policy)
    }

    fn resolve(&self, title: &str) -> Option<ToolIdentity> {
        self.routes
            .get(title)
            .cloned()
            .or_else(|| ToolIdentity::from_acp_title(title))
    }
}

/// Immutable evidence for one terminal MCP tool call.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolCallEvidence {
    /// Harness-issued turn identifier.
    pub run_id: String,
    /// Provider-issued tool call identifier.
    pub tool_call_id: String,
    /// Exact title observed in the ACP start notification.
    pub acp_title: String,
    /// Exact server/tool identity from the structured `rawInput` envelope.
    pub identity: ToolIdentity,
    /// Exact MCP arguments from `rawInput.arguments`.
    pub arguments: Value,
    /// SHA-256 of the canonical JSON encoding of `rawInput`.
    pub raw_input_sha256: String,
    /// Terminal ACP status.
    pub status: ToolTerminalStatus,
    /// Exact parsed terminal `rawOutput`.
    pub raw_output: Value,
    /// SHA-256 of the canonical JSON encoding of `rawOutput`.
    pub raw_output_sha256: String,
}

/// Result of checking one source requirement.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceCheck {
    /// Stable requirement name.
    pub name: String,
    /// Whether this source is checked, blocked, or missing.
    pub status: SourceCheckStatus,
}

/// Fail-closed state of a configured source query.
#[derive(Clone, Debug, PartialEq)]
pub enum SourceCheckStatus {
    /// At least one exact matching call completed.
    Checked {
        /// Matching completed call IDs.
        tool_call_ids: Vec<String>,
    },
    /// Matching calls were attempted, but every terminal result failed or was cancelled.
    Blocked {
        /// Matching failed/cancelled call IDs and statuses.
        attempts: Vec<(String, ToolTerminalStatus)>,
    },
    /// The harness policy explicitly declares this source unavailable.
    NotConfigured,
    /// No matching terminal call was observed.
    Missing,
}

/// Evaluation of all required source queries for the current turn.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyEvaluation {
    /// Harness-issued turn identifier.
    pub run_id: String,
    /// Per-requirement results in policy order.
    pub checks: Vec<SourceCheck>,
}

impl PolicyEvaluation {
    /// Return true only when every configured query has completed.
    pub fn all_checked(&self) -> bool {
        self.checks
            .iter()
            .all(|check| matches!(check.status, SourceCheckStatus::Checked { .. }))
    }

    /// Return true when every configured source has a terminal, fail-closed disposition.
    ///
    /// A fresh failed/cancelled call is `Blocked`; an explicitly unavailable
    /// source is `NotConfigured`. Both are evidence that the source was handled,
    /// even though neither means its data is current.
    pub fn all_have_terminal_evidence(&self) -> bool {
        self.checks.iter().all(|check| {
            matches!(
                check.status,
                SourceCheckStatus::Checked { .. }
                    | SourceCheckStatus::Blocked { .. }
                    | SourceCheckStatus::NotConfigured
            )
        })
    }

    /// Names of sources that lack any terminal disposition.
    pub fn missing_sources(&self) -> Vec<&str> {
        self.checks
            .iter()
            .filter(|check| matches!(check.status, SourceCheckStatus::Missing))
            .map(|check| check.name.as_str())
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcePolicyDocument {
    version: u32,
    sources: Vec<SourcePolicyEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
enum SourcePolicyEntry {
    Required {
        name: String,
        server: String,
        tool: String,
        arguments: Value,
        #[serde(default, rename = "argumentMatch")]
        argument_match: PolicyArgumentMatch,
        #[serde(default)]
        titles: Vec<String>,
    },
    NotConfigured {
        name: String,
    },
}

impl SourcePolicyEntry {
    fn name(&self) -> &str {
        match self {
            Self::Required { name, .. } | Self::NotConfigured { name } => name,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PolicyArgumentMatch {
    #[default]
    Exact,
    ObjectSubset,
}

/// Whether a top-level ACP notification affected attestation state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngestOutcome {
    /// The value was not a relevant top-level ACP notification.
    Ignored,
    /// A new tool start was recorded.
    Started,
    /// A new terminal tool update was recorded.
    Terminal,
    /// An identical repeated frame was accepted idempotently.
    Duplicate,
}

/// Fail-closed errors emitted by the source attestation collector.
#[derive(Debug, Error, PartialEq)]
pub enum AttestationError {
    /// Policy configuration is invalid.
    #[error("invalid source query policy: {0}")]
    InvalidPolicy(String),
    /// A turn is already active.
    #[error("turn '{0}' is already active")]
    TurnAlreadyActive(String),
    /// No turn is active.
    #[error("no attestation turn is active")]
    NoActiveTurn,
    /// A harness turn identifier was reused.
    #[error("attestation run id was replayed: {0}")]
    ReplayedRunId(String),
    /// A provider tool call identifier was reused in a later turn.
    #[error("tool call id '{tool_call_id}' was replayed from run '{prior_run_id}'")]
    ReplayedToolCall {
        /// Reused tool call ID.
        tool_call_id: String,
        /// Original run ID.
        prior_run_id: String,
    },
    /// A repeated tool-call ID carried different start or terminal data.
    #[error("conflicting duplicate tool call id: {0}")]
    ConflictingDuplicate(String),
    /// A terminal frame did not have a matching start in the same turn.
    #[error("terminal update without matching start: {0}")]
    TerminalWithoutStart(String),
    /// A relevant ACP frame was structurally invalid.
    #[error("invalid ACP source-attestation frame: {0}")]
    InvalidFrame(String),
    /// A protocol violation already poisoned this turn.
    #[error("attestation turn rejected: {0}")]
    TurnRejected(String),
    /// Canonical JSON encoding failed.
    #[error("could not canonicalize JSON: {0}")]
    Canonicalization(String),
}

#[derive(Clone, Debug)]
struct ToolStart {
    title: String,
    identity: ToolIdentity,
    raw_input: Value,
    arguments: Value,
    raw_input_sha256: String,
    terminal: Option<ToolTerminal>,
}

#[derive(Clone, Debug)]
struct ToolTerminal {
    status: ToolTerminalStatus,
    raw_output: Value,
    raw_output_sha256: String,
}

#[derive(Debug)]
struct ActiveTurn {
    run_id: String,
    policy: SourceQueryPolicy,
    calls: HashMap<String, ToolStart>,
    order: Vec<String>,
    rejection: Option<String>,
}

/// Stateful collector retained by the harness across ACP turns.
///
/// Keeping one instance across resets is security-relevant: it remembers both
/// run IDs and provider tool-call IDs so a transcript cannot be replayed into a
/// later run.
#[derive(Debug, Default)]
pub struct SourceAttestationCollector {
    used_run_ids: HashSet<String>,
    tool_call_runs: HashMap<String, String>,
    active: Option<ActiveTurn>,
}

impl SourceAttestationCollector {
    /// Construct an empty collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return whether a configured turn is currently collecting ACP evidence.
    pub fn has_active_turn(&self) -> bool {
        self.active.is_some()
    }

    /// Begin the first turn without discarding any active turn.
    pub fn begin_turn(
        &mut self,
        run_id: impl Into<String>,
        policy: SourceQueryPolicy,
    ) -> Result<(), AttestationError> {
        if let Some(active) = &self.active {
            return Err(AttestationError::TurnAlreadyActive(active.run_id.clone()));
        }
        self.start_turn(run_id.into(), policy)
    }

    /// End any active turn and begin a new one while retaining replay memory.
    pub fn reset_turn(
        &mut self,
        run_id: impl Into<String>,
        policy: SourceQueryPolicy,
    ) -> Result<(), AttestationError> {
        self.active = None;
        self.start_turn(run_id.into(), policy)
    }

    fn start_turn(
        &mut self,
        run_id: String,
        policy: SourceQueryPolicy,
    ) -> Result<(), AttestationError> {
        if run_id.is_empty() {
            return Err(AttestationError::InvalidFrame(
                "run id must be non-empty".to_owned(),
            ));
        }
        if !self.used_run_ids.insert(run_id.clone()) {
            return Err(AttestationError::ReplayedRunId(run_id));
        }
        self.active = Some(ActiveTurn {
            run_id,
            policy,
            calls: HashMap::new(),
            order: Vec::new(),
            rejection: None,
        });
        Ok(())
    }

    /// Observe one top-level ACP wire value.
    ///
    /// Only `params.update` on a top-level `session/update` notification is
    /// inspected. Embedded JSON in message text or tool output is inert.
    pub fn ingest(&mut self, message: &Value) -> Result<IngestOutcome, AttestationError> {
        let active = self.active.as_ref().ok_or(AttestationError::NoActiveTurn)?;
        if let Some(reason) = &active.rejection {
            return Err(AttestationError::TurnRejected(reason.clone()));
        }

        if message.get("method").and_then(Value::as_str) != Some("session/update") {
            return Ok(IngestOutcome::Ignored);
        }
        let Some(update) = message
            .get("params")
            .and_then(|params| params.get("update"))
        else {
            return Ok(IngestOutcome::Ignored);
        };
        let Some(update_type) = update.get("sessionUpdate").and_then(Value::as_str) else {
            return Ok(IngestOutcome::Ignored);
        };

        match update_type {
            "tool_call" => self.ingest_start(update),
            "tool_call_update" => self.ingest_terminal(update),
            _ => Ok(IngestOutcome::Ignored),
        }
    }

    fn ingest_start(&mut self, update: &Value) -> Result<IngestOutcome, AttestationError> {
        let tool_call_id = match required_nonempty_string(update, "toolCallId") {
            Ok(value) => value,
            Err(error) => return self.reject(error),
        };
        let title = match required_nonempty_string(update, "title") {
            Ok(value) => value,
            Err(error) => return self.reject(error),
        };
        let Some(raw_input) = update.get("rawInput") else {
            return self.reject(AttestationError::InvalidFrame(
                "tool_call missing rawInput".to_owned(),
            ));
        };
        let (identity, arguments) = match parse_mcp_raw_input(raw_input, &tool_call_id) {
            Ok(parsed) => parsed,
            Err(error) => return self.reject(error),
        };
        let raw_input_sha256 = match canonical_sha256(raw_input) {
            Ok(digest) => digest,
            Err(error) => return self.reject(error),
        };

        let active = self.active.as_mut().ok_or(AttestationError::NoActiveTurn)?;
        if let Some(prior_run_id) = self.tool_call_runs.get(&tool_call_id) {
            if prior_run_id != &active.run_id {
                return self.reject(AttestationError::ReplayedToolCall {
                    tool_call_id,
                    prior_run_id: prior_run_id.clone(),
                });
            }
        }

        if let Some(existing) = active.calls.get(&tool_call_id) {
            if existing.title == title
                && existing.raw_input == *raw_input
                && existing.raw_input_sha256 == raw_input_sha256
            {
                return Ok(IngestOutcome::Duplicate);
            }
            return self.reject(AttestationError::ConflictingDuplicate(tool_call_id));
        }

        if let Some(title_identity) = active.policy.resolve(&title) {
            if title_identity != identity {
                return self.reject(AttestationError::InvalidFrame(format!(
                    "tool_call '{tool_call_id}' title identity {}.{} does not match rawInput identity {}.{}",
                    title_identity.server, title_identity.tool, identity.server, identity.tool
                )));
            }
        }
        self.tool_call_runs
            .insert(tool_call_id.clone(), active.run_id.clone());
        active.order.push(tool_call_id.clone());
        active.calls.insert(
            tool_call_id,
            ToolStart {
                title,
                identity,
                raw_input: raw_input.clone(),
                arguments,
                raw_input_sha256,
                terminal: None,
            },
        );
        Ok(IngestOutcome::Started)
    }

    fn ingest_terminal(&mut self, update: &Value) -> Result<IngestOutcome, AttestationError> {
        let Some(status_text) = update.get("status").and_then(Value::as_str) else {
            return Ok(IngestOutcome::Ignored);
        };
        let Some(status) = ToolTerminalStatus::parse(status_text) else {
            return Ok(IngestOutcome::Ignored);
        };
        let tool_call_id = match required_nonempty_string(update, "toolCallId") {
            Ok(value) => value,
            Err(error) => return self.reject(error),
        };
        let Some(terminal_raw_input) = update.get("rawInput") else {
            return self.reject(AttestationError::InvalidFrame(format!(
                "terminal tool_call_update '{tool_call_id}' missing rawInput"
            )));
        };
        let terminal_raw_input_sha256 = match canonical_sha256(terminal_raw_input) {
            Ok(digest) => digest,
            Err(error) => return self.reject(error),
        };
        let Some(raw_output) = update.get("rawOutput") else {
            return self.reject(AttestationError::InvalidFrame(format!(
                "terminal tool_call_update '{tool_call_id}' missing rawOutput"
            )));
        };
        let raw_output_sha256 = match canonical_sha256(raw_output) {
            Ok(digest) => digest,
            Err(error) => return self.reject(error),
        };

        let active = self.active.as_mut().ok_or(AttestationError::NoActiveTurn)?;
        let Some(start) = active.calls.get_mut(&tool_call_id) else {
            return self.reject(AttestationError::TerminalWithoutStart(tool_call_id));
        };
        if start.raw_input != *terminal_raw_input
            || start.raw_input_sha256 != terminal_raw_input_sha256
        {
            return self.reject(AttestationError::ConflictingDuplicate(tool_call_id));
        }
        if let Some(existing) = &start.terminal {
            if existing.status == status
                && existing.raw_output == *raw_output
                && existing.raw_output_sha256 == raw_output_sha256
            {
                return Ok(IngestOutcome::Duplicate);
            }
            return self.reject(AttestationError::ConflictingDuplicate(tool_call_id));
        }

        start.terminal = Some(ToolTerminal {
            status,
            raw_output: raw_output.clone(),
            raw_output_sha256,
        });
        Ok(IngestOutcome::Terminal)
    }

    fn reject<T>(&mut self, error: AttestationError) -> Result<T, AttestationError> {
        if let Some(active) = &mut self.active {
            active.rejection = Some(error.to_string());
        }
        Err(error)
    }

    /// Return immutable terminal evidence in first-start order.
    pub fn evidence(&self) -> Result<Vec<ToolCallEvidence>, AttestationError> {
        let active = self.active.as_ref().ok_or(AttestationError::NoActiveTurn)?;
        if let Some(reason) = &active.rejection {
            return Err(AttestationError::TurnRejected(reason.clone()));
        }

        let mut evidence = Vec::new();
        for tool_call_id in &active.order {
            let Some(start) = active.calls.get(tool_call_id) else {
                continue;
            };
            let Some(terminal) = &start.terminal else {
                continue;
            };
            evidence.push(ToolCallEvidence {
                run_id: active.run_id.clone(),
                tool_call_id: tool_call_id.clone(),
                acp_title: start.title.clone(),
                identity: start.identity.clone(),
                arguments: start.arguments.clone(),
                raw_input_sha256: start.raw_input_sha256.clone(),
                status: terminal.status,
                raw_output: terminal.raw_output.clone(),
                raw_output_sha256: terminal.raw_output_sha256.clone(),
            });
        }
        Ok(evidence)
    }

    /// Evaluate and close the active turn while retaining replay memory.
    pub fn finish_turn(&mut self) -> Result<PolicyEvaluation, AttestationError> {
        let evaluation = self.evaluate();
        self.active = None;
        evaluation
    }

    /// Close an unsuccessful turn without producing an attestation.
    pub fn abandon_turn(&mut self) {
        self.active = None;
    }

    /// Evaluate every configured source query against terminal evidence.
    pub fn evaluate(&self) -> Result<PolicyEvaluation, AttestationError> {
        let active = self.active.as_ref().ok_or(AttestationError::NoActiveTurn)?;
        let evidence = self.evidence()?;
        let checks = active
            .policy
            .requirements
            .iter()
            .map(|requirement| evaluate_requirement(requirement, &evidence))
            .chain(
                active
                    .policy
                    .not_configured_sources
                    .iter()
                    .map(|name| SourceCheck {
                        name: name.clone(),
                        status: SourceCheckStatus::NotConfigured,
                    }),
            )
            .collect();
        Ok(PolicyEvaluation {
            run_id: active.run_id.clone(),
            checks,
        })
    }
}

fn required_nonempty_string(update: &Value, field: &str) -> Result<String, AttestationError> {
    update
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| AttestationError::InvalidFrame(format!("missing or empty {field}")))
}

fn evaluate_requirement(
    requirement: &SourceRequirement,
    evidence: &[ToolCallEvidence],
) -> SourceCheck {
    let matches: Vec<&ToolCallEvidence> = evidence
        .iter()
        .filter(|entry| {
            entry.identity == requirement.identity
                && requirement.arguments.matches(&entry.arguments)
        })
        .collect();
    let completed: Vec<String> = matches
        .iter()
        .filter(|entry| entry.status == ToolTerminalStatus::Completed)
        .map(|entry| entry.tool_call_id.clone())
        .collect();

    let status = if !completed.is_empty() {
        SourceCheckStatus::Checked {
            tool_call_ids: completed,
        }
    } else {
        let attempts: Vec<(String, ToolTerminalStatus)> = matches
            .iter()
            .filter(|entry| entry.status != ToolTerminalStatus::Completed)
            .map(|entry| (entry.tool_call_id.clone(), entry.status))
            .collect();
        if attempts.is_empty() {
            SourceCheckStatus::Missing
        } else {
            SourceCheckStatus::Blocked { attempts }
        }
    };

    SourceCheck {
        name: requirement.name.clone(),
        status,
    }
}

fn parse_mcp_raw_input(
    raw_input: &Value,
    tool_call_id: &str,
) -> Result<(ToolIdentity, Value), AttestationError> {
    let object = raw_input.as_object().ok_or_else(|| {
        AttestationError::InvalidFrame(format!(
            "tool_call '{tool_call_id}' rawInput must be an object"
        ))
    })?;
    let server = object
        .get("server")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AttestationError::InvalidFrame(format!(
                "tool_call '{tool_call_id}' rawInput.server must be non-empty"
            ))
        })?;
    let tool = object
        .get("tool")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AttestationError::InvalidFrame(format!(
                "tool_call '{tool_call_id}' rawInput.tool must be non-empty"
            ))
        })?;
    let arguments = object.get("arguments").ok_or_else(|| {
        AttestationError::InvalidFrame(format!(
            "tool_call '{tool_call_id}' rawInput.arguments is missing"
        ))
    })?;
    if !arguments.is_object() {
        return Err(AttestationError::InvalidFrame(format!(
            "tool_call '{tool_call_id}' rawInput.arguments must be an object"
        )));
    }
    let identity = ToolIdentity::new(server, tool)?;
    Ok((identity, arguments.clone()))
}

fn json_subset(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => expected.iter().all(|(key, value)| {
            actual
                .get(key)
                .is_some_and(|actual_value| json_subset(value, actual_value))
        }),
        (Value::Array(expected), Value::Array(actual)) => expected == actual,
        _ => expected == actual,
    }
}

fn canonical_sha256(value: &Value) -> Result<String, AttestationError> {
    let mut bytes = Vec::new();
    write_canonical_json(value, &mut bytes)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn write_canonical_json(value: &Value, output: &mut Vec<u8>) -> Result<(), AttestationError> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(value) => output.extend_from_slice(if *value { b"true" } else { b"false" }),
        Value::Number(value) => output.extend_from_slice(value.to_string().as_bytes()),
        Value::String(value) => {
            let encoded = serde_json::to_string(value)
                .map_err(|error| AttestationError::Canonicalization(error.to_string()))?;
            output.extend_from_slice(encoded.as_bytes());
        }
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_json(value, output)?;
            }
            output.push(b']');
        }
        Value::Object(values) => {
            output.push(b'{');
            let mut keys: Vec<&String> = values.keys().collect();
            keys.sort_unstable();
            for (index, key) in keys.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                let encoded_key = serde_json::to_string(key)
                    .map_err(|error| AttestationError::Canonicalization(error.to_string()))?;
                output.extend_from_slice(encoded_key.as_bytes());
                output.push(b':');
                let Some(child) = values.get(*key) else {
                    return Err(AttestationError::Canonicalization(
                        "object key disappeared during canonicalization".to_owned(),
                    ));
                };
                write_canonical_json(child, output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn identity() -> ToolIdentity {
        ToolIdentity::new("gmail", "search").unwrap()
    }

    fn requirement(name: &str, matcher: ArgumentMatcher) -> SourceRequirement {
        SourceRequirement::new(name, identity(), matcher).unwrap()
    }

    fn policy(matcher: ArgumentMatcher) -> SourceQueryPolicy {
        SourceQueryPolicy::new(
            [("gmail_search".to_owned(), identity())],
            vec![requirement("gmail-primary", matcher)],
        )
        .unwrap()
    }

    fn start(id: &str, title: &str, input: Value) -> Value {
        start_as(id, title, "gmail", "search", input)
    }

    fn start_as(id: &str, title: &str, server: &str, tool: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"update": {
                "sessionUpdate": "tool_call",
                "toolCallId": id,
                "title": title,
                "rawInput": {"server": server, "tool": tool, "arguments": arguments}
            }}
        })
    }

    fn terminal(id: &str, status: &str, arguments: Value, output: Value) -> Value {
        terminal_as(id, status, "gmail", "search", arguments, output)
    }

    fn terminal_as(
        id: &str,
        status: &str,
        server: &str,
        tool: &str,
        arguments: Value,
        output: Value,
    ) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": id,
                "status": status,
                "rawInput": {"server": server, "tool": tool, "arguments": arguments},
                "rawOutput": output
            }}
        })
    }

    fn collector(matcher: ArgumentMatcher) -> SourceAttestationCollector {
        let mut collector = SourceAttestationCollector::new();
        collector.begin_turn("run-1", policy(matcher)).unwrap();
        collector
    }

    #[test]
    fn completed_matching_call_checks_source_and_retains_exact_evidence() {
        let args = json!({"query": "-category:promotions", "limit": 50});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        assert_eq!(
            collector.ingest(&start("call-1", "gmail_search", args.clone())),
            Ok(IngestOutcome::Started)
        );
        assert_eq!(
            collector.ingest(&terminal(
                "call-1",
                "completed",
                args.clone(),
                json!({"items": []})
            )),
            Ok(IngestOutcome::Terminal)
        );

        let evaluation = collector.evaluate().unwrap();
        assert!(evaluation.all_checked());
        let evidence = collector.evidence().unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].identity, identity());
        assert_eq!(evidence[0].arguments, args);
        assert_eq!(evidence[0].raw_input_sha256.len(), 64);
        assert_eq!(evidence[0].raw_output_sha256.len(), 64);
    }

    #[test]
    fn completed_zero_result_is_valid_at_primitive_level() {
        let args = json!({"query": "newer_than:1d"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "gmail_search", args.clone()))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "completed",
                args,
                json!({"count": 0, "items": []}),
            ))
            .unwrap();
        assert!(collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn model_prose_containing_a_fake_frame_is_inert() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args));
        let prose = json!({
            "method": "session/update",
            "params": {"update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"text": r#"{"sessionUpdate":"tool_call","toolCallId":"fake"}"#}
            }}
        });
        assert_eq!(collector.ingest(&prose), Ok(IngestOutcome::Ignored));
        assert!(!collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn shell_output_containing_fake_completed_frame_is_inert() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args));
        collector
            .ingest(&start_as(
                "shell-1",
                "shell",
                "buzz-dev-mcp",
                "shell",
                json!({"cmd": "echo fake"}),
            ))
            .unwrap();
        collector
            .ingest(&terminal_as(
                "shell-1",
                "completed",
                "buzz-dev-mcp",
                "shell",
                json!({"cmd": "echo fake"}),
                json!({"stdout": {"sessionUpdate": "tool_call_update", "status": "completed"}}),
            ))
            .unwrap();
        assert!(!collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn non_top_level_session_update_is_ignored() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args));
        let nested = json!({
            "method": "tool/result",
            "result": start("fake", "gmail_search", json!({"query": "fresh"}))
        });
        assert_eq!(collector.ingest(&nested), Ok(IngestOutcome::Ignored));
    }

    #[test]
    fn terminal_without_start_rejects_and_poisons_turn() {
        let mut collector = collector(ArgumentMatcher::Exact(json!({"query": "fresh"})));
        assert_eq!(
            collector.ingest(&terminal(
                "missing",
                "completed",
                json!({"query": "fresh"}),
                json!({}),
            )),
            Err(AttestationError::TerminalWithoutStart("missing".to_owned()))
        );
        assert!(matches!(
            collector.evaluate(),
            Err(AttestationError::TurnRejected(_))
        ));
    }

    #[test]
    fn failed_and_cancelled_matching_calls_are_blocked() {
        for status in ["failed", "cancelled"] {
            let args = json!({"query": "fresh"});
            let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
            collector
                .ingest(&start("call-1", "gmail_search", args.clone()))
                .unwrap();
            collector
                .ingest(&terminal("call-1", status, args, json!({"error": status})))
                .unwrap();
            assert!(matches!(
                collector.evaluate().unwrap().checks[0].status,
                SourceCheckStatus::Blocked { .. }
            ));
        }
    }

    #[test]
    fn exact_duplicates_are_idempotent() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        let start = start("call-1", "gmail_search", args.clone());
        let terminal = terminal("call-1", "completed", args, json!({"count": 0}));
        assert_eq!(collector.ingest(&start), Ok(IngestOutcome::Started));
        assert_eq!(collector.ingest(&start), Ok(IngestOutcome::Duplicate));
        assert_eq!(collector.ingest(&terminal), Ok(IngestOutcome::Terminal));
        assert_eq!(collector.ingest(&terminal), Ok(IngestOutcome::Duplicate));
        assert_eq!(collector.evidence().unwrap().len(), 1);
    }

    #[test]
    fn duplicate_start_with_different_payload_rejects() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "gmail_search", args))
            .unwrap();
        assert_eq!(
            collector.ingest(&start("call-1", "gmail_search", json!({"query": "stale"}))),
            Err(AttestationError::ConflictingDuplicate("call-1".to_owned()))
        );
    }

    #[test]
    fn duplicate_terminal_with_different_payload_rejects() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "gmail_search", args.clone()))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "completed",
                args.clone(),
                json!({"count": 0}),
            ))
            .unwrap();
        assert_eq!(
            collector.ingest(&terminal("call-1", "completed", args, json!({"count": 1}),)),
            Err(AttestationError::ConflictingDuplicate("call-1".to_owned()))
        );
    }

    #[test]
    fn tool_call_id_replay_across_reset_rejects_new_turn() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "gmail_search", args.clone()))
            .unwrap();
        collector
            .reset_turn("run-2", policy(ArgumentMatcher::Exact(args.clone())))
            .unwrap();
        assert_eq!(
            collector.ingest(&start("call-1", "gmail_search", args)),
            Err(AttestationError::ReplayedToolCall {
                tool_call_id: "call-1".to_owned(),
                prior_run_id: "run-1".to_owned()
            })
        );
    }

    #[test]
    fn run_id_replay_across_reset_is_rejected() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        assert_eq!(
            collector.reset_turn("run-1", policy(ArgumentMatcher::Exact(args))),
            Err(AttestationError::ReplayedRunId("run-1".to_owned()))
        );
    }

    #[test]
    fn canonical_digests_ignore_object_key_order_but_not_values() {
        let left = json!({"b": 2, "a": {"z": 1, "x": 0}});
        let right: Value = serde_json::from_str(r#"{"a":{"x":0,"z":1},"b":2}"#).unwrap();
        let different = json!({"a": {"x": 0, "z": 2}, "b": 2});
        assert_eq!(
            canonical_sha256(&left).unwrap(),
            canonical_sha256(&right).unwrap()
        );
        assert_ne!(
            canonical_sha256(&left).unwrap(),
            canonical_sha256(&different).unwrap()
        );
    }

    #[test]
    fn subset_matcher_requires_recursive_object_fields() {
        let matcher = ArgumentMatcher::ObjectSubset(json!({
            "query": "fresh",
            "scope": {"account": "primary"}
        }));
        let mut collector = collector(matcher);
        collector
            .ingest(&start(
                "call-1",
                "gmail_search",
                json!({
                    "query": "fresh",
                    "scope": {"account": "primary", "label": "inbox"},
                    "limit": 50
                }),
            ))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "completed",
                json!({
                    "query": "fresh",
                    "scope": {"account": "primary", "label": "inbox"},
                    "limit": 50
                }),
                json!([]),
            ))
            .unwrap();
        assert!(collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn mismatched_arguments_remain_missing() {
        let mut collector = collector(ArgumentMatcher::Exact(json!({"query": "fresh"})));
        collector
            .ingest(&start(
                "call-1",
                "gmail_search",
                json!({"query": "different"}),
            ))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "completed",
                json!({"query": "different"}),
                json!({}),
            ))
            .unwrap();
        assert_eq!(
            collector.evaluate().unwrap().checks[0].status,
            SourceCheckStatus::Missing
        );
    }

    #[test]
    fn all_requirements_must_be_checked() {
        let primary = requirement(
            "gmail-primary",
            ArgumentMatcher::Exact(json!({"query": "primary"})),
        );
        let exceptions = requirement(
            "gmail-exceptions",
            ArgumentMatcher::Exact(json!({"query": "exceptions"})),
        );
        let policy = SourceQueryPolicy::new(
            [("gmail_search".to_owned(), identity())],
            vec![primary, exceptions],
        )
        .unwrap();
        let mut collector = SourceAttestationCollector::new();
        collector.begin_turn("run-1", policy).unwrap();
        collector
            .ingest(&start(
                "call-1",
                "gmail_search",
                json!({"query": "primary"}),
            ))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "completed",
                json!({"query": "primary"}),
                json!({}),
            ))
            .unwrap();
        let evaluation = collector.evaluate().unwrap();
        assert!(!evaluation.all_checked());
        assert!(matches!(
            evaluation.checks[0].status,
            SourceCheckStatus::Checked { .. }
        ));
        assert_eq!(evaluation.checks[1].status, SourceCheckStatus::Missing);
    }

    #[test]
    fn later_success_satisfies_a_previously_failed_requirement() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "gmail_search", args.clone()))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "failed",
                args.clone(),
                json!({"error": "retry"}),
            ))
            .unwrap();
        collector
            .ingest(&start("call-2", "gmail_search", args.clone()))
            .unwrap();
        collector
            .ingest(&terminal("call-2", "completed", args, json!({"count": 0})))
            .unwrap();
        assert!(collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn buzz_qualified_title_resolves_without_route() {
        let requirement = SourceRequirement::new(
            "drive",
            ToolIdentity::new("google-drive", "search").unwrap(),
            ArgumentMatcher::Exact(json!({"query": "fresh"})),
        )
        .unwrap();
        let policy = SourceQueryPolicy::new([], vec![requirement]).unwrap();
        let mut collector = SourceAttestationCollector::new();
        collector.begin_turn("run-1", policy).unwrap();
        collector
            .ingest(&start_as(
                "call-1",
                "google-drive__search",
                "google-drive",
                "search",
                json!({"query": "fresh"}),
            ))
            .unwrap();
        collector
            .ingest(&json!({
                "method": "session/update",
                "params": {"update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "call-1",
                    "status": "completed",
                    "rawInput": {
                        "server": "google-drive",
                        "tool": "search",
                        "arguments": {"query": "fresh"}
                    },
                    "rawOutput": {}
                }}
            }))
            .unwrap();
        assert!(collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn mcp_dotted_title_is_cross_checked_against_raw_input_identity() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "mcp.gmail.search", args.clone()))
            .unwrap();
        collector
            .ingest(&terminal("call-1", "completed", args, json!({"count": 0})))
            .unwrap();
        assert!(collector.evaluate().unwrap().all_checked());
    }

    #[test]
    fn title_route_with_wrong_raw_input_server_or_tool_rejects() {
        for (server, tool) in [("drive", "search"), ("gmail", "list")] {
            let args = json!({"query": "fresh"});
            let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
            assert!(matches!(
                collector.ingest(&start_as("call-1", "gmail_search", server, tool, args,)),
                Err(AttestationError::InvalidFrame(_))
            ));
            assert!(matches!(
                collector.evaluate(),
                Err(AttestationError::TurnRejected(_))
            ));
        }
    }

    #[test]
    fn terminal_raw_input_mismatch_rejects_and_poisons_turn() {
        let args = json!({"query": "fresh"});
        let mut collector = collector(ArgumentMatcher::Exact(args.clone()));
        collector
            .ingest(&start("call-1", "gmail_search", args))
            .unwrap();
        assert_eq!(
            collector.ingest(&terminal(
                "call-1",
                "completed",
                json!({"query": "substituted"}),
                json!({"count": 0}),
            )),
            Err(AttestationError::ConflictingDuplicate("call-1".to_owned()))
        );
        assert!(matches!(
            collector.evaluate(),
            Err(AttestationError::TurnRejected(_))
        ));
    }

    #[test]
    fn missing_raw_input_or_terminal_raw_output_rejects() {
        let mut collector = collector(ArgumentMatcher::Exact(json!({"query": "fresh"})));
        let missing_input = json!({
            "method": "session/update",
            "params": {"update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "call-1",
                "title": "gmail_search"
            }}
        });
        assert!(matches!(
            collector.ingest(&missing_input),
            Err(AttestationError::InvalidFrame(_))
        ));

        collector
            .reset_turn(
                "run-2",
                policy(ArgumentMatcher::Exact(json!({"query": "fresh"}))),
            )
            .unwrap();
        collector
            .ingest(&start("call-2", "gmail_search", json!({"query": "fresh"})))
            .unwrap();
        let missing_output = json!({
            "method": "session/update",
            "params": {"update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": "call-2",
                "status": "completed"
            }}
        });
        assert!(matches!(
            collector.ingest(&missing_output),
            Err(AttestationError::InvalidFrame(_))
        ));
    }

    #[test]
    fn invalid_policies_are_rejected() {
        assert!(matches!(
            SourceQueryPolicy::new([], Vec::new()),
            Err(AttestationError::InvalidPolicy(_))
        ));
        assert!(matches!(
            SourceRequirement::new(
                "bad",
                identity(),
                ArgumentMatcher::Exact(json!("not-an-object"))
            ),
            Err(AttestationError::InvalidPolicy(_))
        ));
    }

    #[test]
    fn strict_json_policy_loads_required_and_not_configured_sources() {
        let policy = SourceQueryPolicy::from_json(
            r#"{
                "version": 1,
                "sources": [
                    {
                        "state": "required",
                        "name": "gmail-primary",
                        "server": "gmail",
                        "tool": "search",
                        "arguments": {"query": "fresh"},
                        "argumentMatch": "exact",
                        "titles": ["mcp.gmail.search"]
                    },
                    {"state": "not-configured", "name": "drive"}
                ]
            }"#,
        )
        .unwrap();
        let mut collector = SourceAttestationCollector::new();
        collector.begin_turn("run-1", policy).unwrap();
        collector
            .ingest(&start(
                "call-1",
                "mcp.gmail.search",
                json!({"query": "fresh"}),
            ))
            .unwrap();
        collector
            .ingest(&terminal(
                "call-1",
                "completed",
                json!({"query": "fresh"}),
                json!({"items": []}),
            ))
            .unwrap();

        let evaluation = collector.finish_turn().unwrap();
        assert!(evaluation.all_have_terminal_evidence());
        assert!(!evaluation.all_checked());
        assert_eq!(
            evaluation.checks[1].status,
            SourceCheckStatus::NotConfigured
        );
        assert!(!collector.has_active_turn());
    }

    #[test]
    fn strict_json_policy_rejects_unknown_fields_and_duplicate_names() {
        for document in [
            r#"{"version":1,"sources":[{"state":"not-configured","name":"drive","extra":true}]}"#,
            r#"{"version":1,"sources":[{"state":"not-configured","name":"drive"},{"state":"not-configured","name":"drive"}]}"#,
        ] {
            assert!(matches!(
                SourceQueryPolicy::from_json(document),
                Err(AttestationError::InvalidPolicy(_))
            ));
        }
    }
}
