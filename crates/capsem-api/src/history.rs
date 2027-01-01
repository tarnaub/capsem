use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HistoryLayer {
    Exec,
    Audit,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HistoryLayerFilter {
    #[default]
    All,
    Exec,
    Audit,
}

impl HistoryLayerFilter {
    pub fn includes(self, layer: HistoryLayer) -> bool {
        matches!(
            (self, layer),
            (Self::All, _) | (Self::Exec, HistoryLayer::Exec) | (Self::Audit, HistoryLayer::Audit)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecSource {
    Api,
    Cli,
    Mcp,
    Frontend,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExecHistoryDetails {
    pub source: ExecSource,
    pub trace_id: Option<String>,
    pub process_name: Option<String>,
    pub exec_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditHistoryDetails {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub exe: String,
    pub comm: Option<String>,
    pub cwd: Option<String>,
    pub tty: Option<String>,
    pub session_id: Option<u32>,
    pub audit_id: Option<String>,
    pub parent_exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum HistoryDetails {
    Exec(ExecHistoryDetails),
    Audit(AuditHistoryDetails),
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub layer: HistoryLayer,
    pub command: String,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    pub stdout_preview: Option<String>,
    pub stderr_preview: Option<String>,
    pub details: HistoryDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HistoryResponse {
    pub commands: Vec<HistoryEntry>,
    pub total: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    /// Maximum commands to return. Defaults to 500, capped at 2000.
    #[serde(default = "default_history_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
    /// Literal, case-sensitive search over commands, previews and details.
    pub search: Option<String>,
    #[serde(default)]
    pub layer: HistoryLayerFilter,
}

fn default_history_limit() -> usize {
    500
}

pub const DEFAULT_HISTORY_EVENTS_LIMIT: u16 = 100;
pub const MAX_HISTORY_EVENTS_LIMIT: u16 = 1000;

#[derive(Debug, Default, Clone, Serialize, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryEventsQuery {
    /// Maximum events to return (1..=1000, default 100).
    #[param(minimum = 1, maximum = 1000, default = 100)]
    pub limit: Option<usize>,
    /// Exclusive cursor (`event_id`, 12 lowercase hex characters) from the previous page.
    pub after: Option<String>,
    /// Exact `trace_id` filter.
    pub trace_id: Option<String>,
    /// Exact `turn_id` filter.
    pub turn_id: Option<String>,
    /// Inclusive lower bound on event `timestamp` (RFC 3339 / ISO 8601).
    pub since: Option<String>,
    /// Inclusive upper bound on event `timestamp` (RFC 3339 / ISO 8601).
    pub until: Option<String>,
}

impl HistoryEventsQuery {
    pub fn validated_limit(&self) -> Result<u16, &'static str> {
        let limit = self.limit.unwrap_or(usize::from(DEFAULT_HISTORY_EVENTS_LIMIT));
        if limit == 0 || limit > usize::from(MAX_HISTORY_EVENTS_LIMIT) {
            return Err("limit must be between 1 and 1000");
        }
        u16::try_from(limit).map_err(|_| "limit must be between 1 and 1000")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsHistoryEvent {
    pub event_id: String,
    pub timestamp: String,
    pub qname: String,
    pub qtype: u16,
    pub rcode: u16,
    pub answer_ip: Option<String>,
    pub decision: String,
    pub matched_rule: Option<String>,
    pub source_proto: Option<String>,
    pub process_name: Option<String>,
    pub upstream_resolver_ms: Option<i64>,
    pub policy_mode: Option<String>,
    pub policy_action: Option<String>,
    pub policy_rule: Option<String>,
    pub trace_id: Option<String>,
    pub turn_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsHistoryResponse {
    pub events: Vec<DnsHistoryEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<String>,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkHistoryEvent {
    pub event_id: String,
    pub timestamp: String,
    pub domain: String,
    pub port: u16,
    pub decision: String,
    pub process_name: Option<String>,
    pub pid: Option<i64>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status_code: Option<i64>,
    pub bytes_sent: i64,
    pub bytes_received: i64,
    pub duration_ms: i64,
    pub conn_type: Option<String>,
    pub matched_rule: Option<String>,
    pub policy_mode: Option<String>,
    pub policy_action: Option<String>,
    pub policy_rule: Option<String>,
    pub trace_id: Option<String>,
    pub turn_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkHistoryResponse {
    pub events: Vec<NetworkHistoryEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<String>,
    pub has_more: bool,
}
