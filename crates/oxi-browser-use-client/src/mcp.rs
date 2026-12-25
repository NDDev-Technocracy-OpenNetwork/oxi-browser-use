//! Optional opt-in JSON-RPC 2.0 stdio MCP server exposing compact browser-control
//! tools over any [`OxiBrowserUse`] client or router with zero open TCP ports.

use oxi_browser_use_contract::{Refusal, TargetRef, TaskIdentity};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, TransportError, write_json_line,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, BufReader};

use crate::{ClientError, OpenedSession, OxiBrowserUse, RevokeReport, refusal_code};

/// Default MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Supported MCP protocol versions negotiated during `initialize`.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// Tool name listing local and fleet targets.
pub const TOOL_TARGETS_LIST: &str = "targets_list";

/// Tool name querying daemon or router status.
pub const TOOL_STATUS: &str = "status";

/// Tool name opening an isolated agent tab-group session.
pub const TOOL_SESSION_NEW: &str = "session_new";

/// Tool name closing an active session with verified tab cleanup.
pub const TOOL_SESSION_CLOSE: &str = "session_close";

/// Tool name immediately revoking active agent sessions on a target.
pub const TOOL_REVOKE: &str = "revoke";

const JSONRPC_VERSION: &str = "2.0";
const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;

/// Pure JSON-RPC 2.0 stdio MCP server over any [`OxiBrowserUse`] implementation.
///
/// Opens zero TCP listeners and installs no global tracing subscriber.
#[derive(Debug, Clone)]
pub struct McpServer<C> {
    client: C,
    default_caller: Option<TaskIdentity>,
    enforce_default_caller: bool,
    allow_revoke: bool,
    server_name: String,
    server_version: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeParams {
    #[serde(default)]
    protocol_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    #[serde(default)]
    target: Option<TargetRef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionNewArgs {
    target: TargetRef,
    #[serde(default)]
    caller: Option<TaskIdentity>,
    session_label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCloseArgs {
    target: TargetRef,
    session_id: String,
    recovery_digest: String,
    #[serde(default)]
    keep_tabs: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeArgs {
    target: TargetRef,
    reason: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolTextContent {
    #[serde(rename = "type")]
    kind: &'static str,
    text: String,
}

impl<C> McpServer<C>
where
    C: OxiBrowserUse,
{
    /// Create a new stdio MCP adapter wrapping `client`.
    #[must_use]
    pub fn new(client: C) -> Self {
        Self {
            client,
            default_caller: None,
            enforce_default_caller: false,
            allow_revoke: true,
            server_name: "oxi-browser-use".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    /// Configure an optional default [`TaskIdentity`] used when `session_new` omits `caller`.
    #[must_use]
    pub fn with_default_caller(mut self, caller: TaskIdentity) -> Self {
        self.default_caller = Some(caller);
        self
    }

    /// Enforce a fixed [`TaskIdentity`] for `session_new`, rejecting any attempt by an MCP
    /// client to spoof a different caller identity.
    #[must_use]
    pub fn with_enforced_caller(mut self, caller: TaskIdentity) -> Self {
        self.default_caller = Some(caller);
        self.enforce_default_caller = true;
        self
    }

    /// Enable or disable the `revoke` MCP tool (defaults to `true`).
    ///
    /// When set to `false`, `revoke` is omitted from `tools/list` and direct calls are refused
    /// fail-closed with [`Refusal::UnauthorizedCaller`].
    #[must_use]
    pub const fn with_allow_revoke(mut self, allow_revoke: bool) -> Self {
        self.allow_revoke = allow_revoke;
        self
    }

    /// Override the MCP `serverInfo.name` reported during `initialize`.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    /// Override the MCP `serverInfo.version` reported during `initialize`.
    #[must_use]
    pub fn with_server_version(mut self, version: impl Into<String>) -> Self {
        self.server_version = version.into();
        self
    }

    /// Serve JSON-RPC 2.0 MCP messages over process `stdin` and `stdout` until EOF.
    pub async fn serve_stdio(&self) -> Result<(), ClientError> {
        let reader = BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        self.serve_io(reader, writer).await
    }

    /// Serve bounded newline-delimited JSON-RPC 2.0 MCP messages over arbitrary async streams.
    pub async fn serve_io<R, W>(&self, mut reader: R, mut writer: W) -> Result<(), ClientError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match read_bounded_line(&mut reader, CONTROL_REQUEST_LIMIT).await {
                Ok(None) => return Ok(()),
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(response) = self.handle_json_line(trimmed).await {
                        write_json_line(&mut writer, &response, CONTROL_PAYLOAD_LIMIT).await?;
                    }
                }
                Err(TransportError::FrameTooLarge { actual, limit }) => {
                    let err_resp = jsonrpc_error(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        &format!("JSON-RPC frame length {actual} exceeds limit {limit}"),
                    );
                    write_json_line(&mut writer, &err_resp, CONTROL_PAYLOAD_LIMIT).await?;
                    return Err(ClientError::Transport(TransportError::FrameTooLarge {
                        actual,
                        limit,
                    }));
                }
                Err(err) => return Err(ClientError::Transport(err)),
            }
        }
    }

    /// Handle a single JSON-RPC 2.0 request or notification line.
    ///
    /// Returns `None` for notifications (messages without an `id`) and `Some(Value)`
    /// for requests requiring a JSON-RPC response object.
    pub async fn handle_json_line(&self, line: &str) -> Option<Value> {
        let request: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(req) => req,
            Err(err) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    ERR_PARSE,
                    &format!("invalid JSON-RPC payload: {err}"),
                ));
            }
        };

        if request.jsonrpc != JSONRPC_VERSION {
            let id = request.id.unwrap_or(Value::Null);
            return Some(jsonrpc_error(
                id,
                ERR_INVALID_REQUEST,
                "jsonrpc field must equal \"2.0\"",
            ));
        }

        let Some(id) = request.id else {
            // JSON-RPC 2.0 notification (e.g. notifications/initialized): emit no response.
            return None;
        };

        let response = match request.method.as_str() {
            "initialize" => self.handle_initialize(id, request.params),
            "ping" => jsonrpc_result(id, json!({})),
            "tools/list" => jsonrpc_result(id, json!({ "tools": self.tool_definitions() })),
            "tools/call" => self.handle_tool_call(id, request.params).await,
            other => jsonrpc_error(
                id,
                ERR_METHOD_NOT_FOUND,
                &format!("unsupported MCP method: {other}"),
            ),
        };
        Some(response)
    }

    fn handle_initialize(&self, id: Value, params: Option<Value>) -> Value {
        let negotiated = match params {
            Some(val) => match serde_json::from_value::<InitializeParams>(val) {
                Ok(parsed) => parsed
                    .protocol_version
                    .filter(|v| SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&v.as_str()))
                    .unwrap_or_else(|| MCP_PROTOCOL_VERSION.to_owned()),
                Err(err) => {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        &format!("invalid initialize params: {err}"),
                    );
                }
            },
            None => MCP_PROTOCOL_VERSION.to_owned(),
        };

        jsonrpc_result(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version
                }
            }),
        )
    }

    async fn handle_tool_call(&self, id: Value, params: Option<Value>) -> Value {
        let Some(raw_params) = params else {
            return jsonrpc_error(id, ERR_INVALID_PARAMS, "missing tools/call params");
        };
        let call: ToolCallParams = match serde_json::from_value(raw_params) {
            Ok(c) => c,
            Err(err) => {
                return jsonrpc_error(
                    id,
                    ERR_INVALID_PARAMS,
                    &format!("invalid tools/call params: {err}"),
                );
            }
        };
        let args = call.arguments.unwrap_or_else(|| json!({}));

        match call.name.as_str() {
            TOOL_TARGETS_LIST => {
                if let Err(err) = serde_json::from_value::<EmptyArgs>(args) {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        &format!("invalid targets_list arguments: {err}"),
                    );
                }
                tool_outcome_response(
                    id,
                    self.client
                        .list_targets()
                        .await
                        .map(|targets| json!({ "targets": targets })),
                )
            }
            TOOL_STATUS => {
                let parsed: StatusArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid status arguments: {err}"),
                        );
                    }
                };
                tool_outcome_response(id, self.client.status(parsed.target).await)
            }
            TOOL_SESSION_NEW => {
                let parsed: SessionNewArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid session_new arguments: {err}"),
                        );
                    }
                };
                if parsed.session_label.trim().is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "session_label must not be empty",
                    );
                }
                let caller = if self.enforce_default_caller {
                    let Some(enforced) = self.default_caller.clone() else {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            "session_new requires caller TaskIdentity",
                        );
                    };
                    if let Some(requested) = parsed.caller
                        && requested != enforced
                    {
                        return tool_outcome_response::<OpenedSession>(
                            id,
                            Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                                reason: "mcp_caller_mismatch".to_owned(),
                            })),
                        );
                    }
                    enforced
                } else {
                    let Some(caller) = parsed.caller.or_else(|| self.default_caller.clone()) else {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            "session_new requires caller TaskIdentity",
                        );
                    };
                    caller
                };
                tool_outcome_response(
                    id,
                    self.client
                        .open_session(parsed.target, caller, parsed.session_label)
                        .await,
                )
            }
            TOOL_SESSION_CLOSE => {
                let parsed: SessionCloseArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid session_close arguments: {err}"),
                        );
                    }
                };
                if parsed.session_id.is_empty() || parsed.recovery_digest.is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "session_close requires non-empty session_id and recovery_digest",
                    );
                }
                tool_outcome_response(
                    id,
                    self.client
                        .close_session(
                            parsed.target,
                            parsed.session_id,
                            parsed.recovery_digest,
                            parsed.keep_tabs,
                        )
                        .await,
                )
            }
            TOOL_REVOKE => {
                let parsed: RevokeArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid revoke arguments: {err}"),
                        );
                    }
                };
                if parsed.reason.trim().is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "revoke requires non-empty reason",
                    );
                }
                if !self.allow_revoke {
                    return tool_outcome_response::<RevokeReport>(
                        id,
                        Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                            reason: "mcp_revoke_disabled".to_owned(),
                        })),
                    );
                }
                tool_outcome_response(id, self.client.revoke(parsed.target, parsed.reason).await)
            }
            unknown => jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                &format!("unknown MCP tool: {unknown}"),
            ),
        }
    }

    fn tool_definitions(&self) -> Vec<Value> {
        let target_schema = target_ref_schema();
        let caller_schema = task_identity_schema();
        let session_new_required = if self.default_caller.is_some() {
            json!(["target", "session_label"])
        } else {
            json!(["target", "caller", "session_label"])
        };

        let mut tools = vec![
            json!({
                "name": TOOL_TARGETS_LIST,
                "description": "List known local and fleet browser profile targets with live or offline diagnostics.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_STATUS,
                "description": "Query daemon or hub router health and target status, optionally filtered to one target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_schema
                    },
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_SESSION_NEW,
                "description": "Open an isolated agent tab-group session on an explicit (device, browser, profile) target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "caller": caller_schema,
                        "session_label": { "type": "string", "minLength": 1 }
                    },
                    "required": session_new_required,
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_SESSION_CLOSE,
                "description": "Close an active agent session and verify live tab removal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "session_id": { "type": "string", "minLength": 1 },
                        "recovery_digest": { "type": "string", "minLength": 1 },
                        "keep_tabs": { "type": "boolean" }
                    },
                    "required": ["target", "session_id", "recovery_digest"],
                    "additionalProperties": false
                }
            }),
        ];
        if self.allow_revoke {
            tools.push(json!({
                "name": TOOL_REVOKE,
                "description": "Immediately revoke active agent sessions on a target device or profile.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "reason": { "type": "string", "minLength": 1 }
                    },
                    "required": ["target", "reason"],
                    "additionalProperties": false
                }
            }));
        }
        tools
    }
}

fn target_ref_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "device": { "type": "string", "minLength": 1 },
            "browser": {
                "type": "string",
                "enum": [
                    "chrome-beta",
                    "chrome",
                    "chrome-dev",
                    "chrome-canary",
                    "chrome-for-testing",
                    "chromium",
                    "edge",
                    "brave"
                ]
            },
            "profile": { "type": "string", "minLength": 1 }
        },
        "required": ["device", "browser", "profile"],
        "additionalProperties": false
    })
}

fn task_identity_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "caller_device": { "type": "string", "minLength": 1 },
            "agent_id": { "type": "string", "minLength": 1 },
            "task_id": { "type": "string", "minLength": 1 },
            "scoped_ci_task": { "type": "boolean" }
        },
        "required": ["caller_device", "agent_id", "task_id"],
        "additionalProperties": false
    })
}

fn tool_outcome_response<T: Serialize>(id: Value, result: Result<T, ClientError>) -> Value {
    match result {
        Ok(value) => match serde_json::to_value(&value) {
            Ok(structured) => match serde_json::to_string(&structured) {
                Ok(text) => jsonrpc_result(
                    id,
                    json!({
                        "content": [ToolTextContent { kind: "text", text }],
                        "structuredContent": structured,
                        "isError": false
                    }),
                ),
                Err(err) => jsonrpc_error(
                    id,
                    ERR_INTERNAL,
                    &format!("failed to serialize tool response: {err}"),
                ),
            },
            Err(err) => jsonrpc_error(
                id,
                ERR_INTERNAL,
                &format!("failed to encode tool response: {err}"),
            ),
        },
        Err(ClientError::Refused(refusal)) => {
            let code = refusal_code(&refusal);
            let structured = json!({
                "refusal_code": code,
                "refusal": refusal,
                "message": refusal.to_string()
            });
            let text = serde_json::to_string(&structured).unwrap_or_else(|_| code.to_owned());
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        Err(err) => {
            let structured = json!({
                "error": err.to_string()
            });
            let text = serde_json::to_string(&structured).unwrap_or_else(|_| err.to_string());
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<String>, TransportError> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > limit {
                return Err(TransportError::FrameTooLarge {
                    actual: total + take,
                    limit,
                });
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take);
            break;
        }
        let chunk_len = available.len();
        if total + chunk_len > limit {
            return Err(TransportError::FrameTooLarge {
                actual: total + chunk_len,
                limit,
            });
        }
        buf.extend_from_slice(available);
        total += chunk_len;
        reader.consume(chunk_len);
    }
    let line = String::from_utf8(buf).map_err(|err| {
        TransportError::InvalidConfig(format!("invalid UTF-8 on MCP stdio: {err}"))
    })?;
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientFuture, OpenedSession, RevokeReport, StatusResponse};
    use oxi_browser_use_contract::{
        BrowserChannel, CleanupReport, PROTOCOL_VERSION, Refusal, TargetStatus,
    };

    struct MockClient;

    impl OxiBrowserUse for MockClient {
        fn status<'a>(
            &'a self,
            target: Option<TargetRef>,
        ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
            Box::pin(async move {
                let target = target.unwrap_or(TargetRef {
                    device: "hub".to_owned(),
                    browser: BrowserChannel::ChromeBeta,
                    profile: "Default".to_owned(),
                });
                Ok(StatusResponse {
                    protocol_version: PROTOCOL_VERSION,
                    targets: vec![TargetStatus {
                        target,
                        ready: true,
                        active_sessions: 1,
                        owner_review_groups: 0,
                        state: "ready".to_owned(),
                    }],
                })
            })
        }

        fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
            Box::pin(async {
                Ok(vec![TargetStatus {
                    target: TargetRef {
                        device: "hub".to_owned(),
                        browser: BrowserChannel::ChromeBeta,
                        profile: "Default".to_owned(),
                    },
                    ready: true,
                    active_sessions: 0,
                    owner_review_groups: 0,
                    state: "ready".to_owned(),
                }])
            })
        }

        fn open_session<'a>(
            &'a self,
            _target: TargetRef,
            caller: TaskIdentity,
            _session_label: String,
        ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
            Box::pin(async move {
                if caller.caller_device == "external-client" {
                    return Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                        reason: "caller_host_not_owned".to_owned(),
                    }));
                }
                Ok(OpenedSession {
                    session_id: "sess-1".to_owned(),
                    recovery_digest: "a".repeat(64),
                })
            })
        }

        fn close_session<'a>(
            &'a self,
            _target: TargetRef,
            session_id: String,
            _recovery_digest: String,
            _keep_tabs: bool,
        ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
            Box::pin(async move {
                Ok(CleanupReport {
                    session_id,
                    closed_tabs: 2,
                    surviving_tabs: 0,
                    preserved_tabs: 1,
                })
            })
        }

        fn revoke<'a>(
            &'a self,
            _target: TargetRef,
            _reason: String,
        ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
            Box::pin(async {
                Ok(RevokeReport {
                    drained_sessions: 1,
                })
            })
        }
    }

    #[tokio::test]
    async fn mcp_initialize_list_and_notification_handling() {
        let server = McpServer::new(MockClient);

        let init = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#)
            .await
            .expect("initialize response");
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");

        let notif = server
            .handle_json_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        assert!(notif.is_none());

        let tools = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await
            .expect("tools list");
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "targets_list",
                "status",
                "session_new",
                "session_close",
                "revoke"
            ]
        );
    }

    #[tokio::test]
    async fn mcp_restricts_revoke_and_enforces_bound_caller_when_configured() {
        let enforced = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "bound-agent".to_owned(),
            task_id: "bound-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(MockClient)
            .with_enforced_caller(enforced)
            .with_allow_revoke(false);

        let tools = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .expect("tools list");
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(!names.contains(&"revoke"));

        let revoke_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"revoke","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"reason":"attempt"}}}"#,
            )
            .await
            .expect("revoke response");
        assert_eq!(revoke_call["result"]["isError"], true);
        assert_eq!(
            revoke_call["result"]["structuredContent"]["refusal_code"],
            "unauthorized_caller"
        );

        let spoof_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"caller":{"caller_device":"other-host","agent_id":"spoof","task_id":"t-1","scoped_ci_task":false},"session_label":"spoof"}}}"#,
            )
            .await
            .expect("spoof response");
        assert_eq!(spoof_call["result"]["isError"], true);
        assert_eq!(
            spoof_call["result"]["structuredContent"]["refusal_code"],
            "unauthorized_caller"
        );

        let valid_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"ok"}}}"#,
            )
            .await
            .expect("valid response");
        assert_eq!(valid_call["result"]["isError"], false);
    }
}
