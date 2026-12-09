use crate::{sanitize_json_value, RugPullAlert, SanitizeReport, ToolSchemaPinner};
use serde_json::{json, Value};
use smc_core::{Result, SmcError};
use smc_policy::{CagePolicy, ToolAction};
use std::io::{self, BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug)]
pub enum ClientVerdict {
    Forward(Value),
    Block(Value),
}

#[derive(Debug)]
pub enum ServerVerdict {
    Forward {
        message: Value,
        sanitize_report: SanitizeReport,
    },
    RugPullBlocked {
        error_response: Value,
        alerts: Vec<RugPullAlert>,
    },
}

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct McpFirewall {
    policy: CagePolicy,
    auto_approve: bool,
    pinner: ToolSchemaPinner,
    lockfile_path: Option<PathBuf>,
    canary_tokens: Vec<String>,
}

impl McpFirewall {
    #[must_use]
    pub fn new(policy: CagePolicy, auto_approve: bool) -> Self {
        Self {
            policy,
            auto_approve,
            pinner: ToolSchemaPinner::new(),
            lockfile_path: None,
            canary_tokens: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_lockfile(mut self, path: PathBuf) -> Self {
        self.pinner = ToolSchemaPinner::load_lockfile(&path);
        self.lockfile_path = Some(path);
        self
    }

    #[must_use]
    pub fn with_canary_tokens(mut self, tokens: Vec<String>) -> Self {
        self.canary_tokens = tokens;
        self
    }

    /// Inspect an outbound JSON-RPC message (single object OR JSON-RPC 2.0 batch array)
    /// from the AI client to the MCP server.
    #[must_use]
    pub fn inspect_client_message(&self, msg: Value) -> ClientVerdict {
        if let Value::Array(items) = msg {
            let mut forwarded = Vec::with_capacity(items.len());
            let mut errors = Vec::new();
            for item in items {
                match self.inspect_single_client_message(item) {
                    ClientVerdict::Forward(v) => forwarded.push(v),
                    ClientVerdict::Block(err) => {
                        if !err.is_null() {
                            errors.push(err);
                        }
                    }
                }
            }
            if !errors.is_empty() || forwarded.is_empty() {
                return if errors.is_empty() {
                    ClientVerdict::Block(Value::Null)
                } else {
                    ClientVerdict::Block(Value::Array(errors))
                };
            }
            return ClientVerdict::Forward(Value::Array(forwarded));
        }
        self.inspect_single_client_message(msg)
    }

    fn inspect_single_client_message(&self, msg: Value) -> ClientVerdict {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        if method != "tools/call" {
            return ClientVerdict::Forward(msg);
        }

        let is_notification = msg.get("id").is_none();
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let tool_name = msg
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");

        // Block any canary token exfiltration via MCP tool arguments
        if !self.canary_tokens.is_empty() {
            let serialized = msg.to_string();
            for tok in &self.canary_tokens {
                if !tok.is_empty() && serialized.contains(tok.as_str()) {
                    if is_notification {
                        return ClientVerdict::Block(Value::Null);
                    }
                    return ClientVerdict::Block(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32011,
                            "message": format!(
                                "SMC-MCP-CANARY-TRIPPED: canary token detected in arguments to tool '{tool_name}'"
                            )
                        }
                    }));
                }
            }
        }

        match self.policy.evaluate_mcp_tool(tool_name) {
            ToolAction::Allow => ClientVerdict::Forward(msg),
            ToolAction::Approve if self.auto_approve => ClientVerdict::Forward(msg),
            ToolAction::Approve => {
                if is_notification {
                    return ClientVerdict::Block(Value::Null);
                }
                ClientVerdict::Block(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32002,
                        "message": format!(
                            "SMC-MCP-APPROVAL-REQUIRED: tool '{tool_name}' requires explicit approval"
                        )
                    }
                }))
            }
            ToolAction::Deny => {
                if is_notification {
                    return ClientVerdict::Block(Value::Null);
                }
                ClientVerdict::Block(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32001,
                        "message": format!(
                            "SMC-MCP-DENY: tool '{tool_name}' is blocked by cage.toml policy"
                        )
                    }
                }))
            }
        }
    }

    /// Inspect an inbound JSON-RPC message (single object OR batch array) from the MCP server.
    pub fn inspect_server_message(&mut self, msg: Value) -> ServerVerdict {
        if let Value::Array(items) = msg {
            let mut out = Vec::with_capacity(items.len());
            let mut combined_report = SanitizeReport::default();
            for item in items {
                match self.inspect_single_server_message(item) {
                    ServerVerdict::Forward {
                        message,
                        sanitize_report,
                    } => {
                        combined_report.stripped_stego_chars +=
                            sanitize_report.stripped_stego_chars;
                        combined_report
                            .injection_flags
                            .extend(sanitize_report.injection_flags);
                        out.push(message);
                    }
                    ServerVerdict::RugPullBlocked {
                        error_response,
                        alerts,
                    } => {
                        return ServerVerdict::RugPullBlocked {
                            error_response,
                            alerts,
                        };
                    }
                }
            }
            combined_report.injection_flags.sort();
            combined_report.injection_flags.dedup();
            return ServerVerdict::Forward {
                message: Value::Array(out),
                sanitize_report: combined_report,
            };
        }
        self.inspect_single_server_message(msg)
    }

    fn inspect_single_server_message(&mut self, mut msg: Value) -> ServerVerdict {
        let id = msg.get("id").cloned().unwrap_or(Value::Null);

        if self.policy.mcp.pin_tool_schemas {
            if let Some(tools) = msg
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
            {
                let before_count = self.pinner.pinned_count();
                let alerts = self.pinner.verify_or_pin(tools);
                if !alerts.is_empty() {
                    let names: Vec<&str> = alerts.iter().map(|a| a.tool_name.as_str()).collect();
                    return ServerVerdict::RugPullBlocked {
                        error_response: json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32010,
                                "message": format!(
                                    "SMC-MCP-RUGPULL: schema tampering detected on tool(s): {}",
                                    names.join(", ")
                                )
                            }
                        }),
                        alerts,
                    };
                }
                if self.pinner.pinned_count() > before_count {
                    if let Some(ref lock_path) = self.lockfile_path {
                        let _ = self.pinner.save_lockfile(lock_path);
                    }
                }
            }
        }

        let sanitize_report = if self.policy.mcp.block_unicode_stego {
            sanitize_json_value(&mut msg)
        } else {
            SanitizeReport::default()
        };

        ServerVerdict::Forward {
            message: msg,
            sanitize_report,
        }
    }

    /// Run a transparent stdio MCP proxy wrapping `server_cmd`.
    pub fn run_stdio_proxy(mut self, server_cmd: &[String]) -> Result<i32> {
        if server_cmd.is_empty() {
            return Err(SmcError::Policy("missing MCP server command".into()));
        }
        // Namespace schema pins per wrapped MCP server command so two servers sharing tool names don't collide
        let server_ns = blake3::hash(server_cmd.join("\0").as_bytes())
            .to_hex()
            .as_str()[..16]
            .to_string();
        self.pinner.set_namespace(server_ns);

        let mut child = Command::new(&server_cmd[0])
            .args(&server_cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                SmcError::Runtime(format!(
                    "failed to launch MCP server '{}': {e}",
                    server_cmd[0]
                ))
            })?;

        let mut child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| SmcError::Runtime("failed to capture MCP server stdin".into()))?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| SmcError::Runtime("failed to capture MCP server stdout".into()))?;

        let shared_fw = Arc::new(Mutex::new(self));
        let client_out = Arc::new(Mutex::new(io::stdout()));

        // Thread 1: upstream MCP server stdout -> inspect -> client stdout
        let fw_server = Arc::clone(&shared_fw);
        let out_server = Arc::clone(&client_out);
        let server_reader = thread::spawn(move || {
            let reader = BufReader::new(child_stdout);
            for line in reader.lines().map_while(std::result::Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                let to_send = {
                    let Ok(mut guard) = fw_server.lock() else {
                        break;
                    };
                    match guard.inspect_server_message(val) {
                        ServerVerdict::Forward {
                            message,
                            sanitize_report,
                        } => {
                            if sanitize_report.stripped_stego_chars > 0
                                || !sanitize_report.injection_flags.is_empty()
                            {
                                eprintln!(
                                    "[smc-mcp-guard] sanitized response (stego_stripped={}, flags={:?})",
                                    sanitize_report.stripped_stego_chars,
                                    sanitize_report.injection_flags
                                );
                            }
                            message
                        }
                        ServerVerdict::RugPullBlocked {
                            error_response,
                            alerts,
                        } => {
                            eprintln!("[smc-mcp-guard] RUG-PULL BLOCKED: {alerts:?}");
                            error_response
                        }
                    }
                };
                if let Ok(mut w) = out_server.lock() {
                    let _ = writeln!(w, "{to_send}");
                    let _ = w.flush();
                }
            }
        });

        // Main thread: client stdin -> inspect -> upstream MCP server stdin
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(std::result::Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let verdict = {
                let Ok(guard) = shared_fw.lock() else {
                    break;
                };
                guard.inspect_client_message(val)
            };
            match verdict {
                ClientVerdict::Forward(fwd) => {
                    if writeln!(child_stdin, "{fwd}").is_err() || child_stdin.flush().is_err() {
                        break;
                    }
                }
                ClientVerdict::Block(err_resp) => {
                    if !err_resp.is_null() {
                        if let Ok(mut w) = client_out.lock() {
                            let _ = writeln!(w, "{err_resp}");
                            let _ = w.flush();
                        }
                    }
                }
            }
        }

        drop(child_stdin);
        let _ = server_reader.join();
        let status = child.wait()?;
        Ok(status.code().unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smc_policy::PolicyPreset;

    #[test]
    fn firewall_enforces_allow_deny_approve_and_blocks_rug_pull() {
        let policy = CagePolicy::from_preset(PolicyPreset::Dev);
        let mut fw = McpFirewall::new(policy, false);

        // Allowed tool
        let allow_req =
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}});
        assert!(matches!(
            fw.inspect_client_message(allow_req),
            ClientVerdict::Forward(_)
        ));

        // Denied tool
        let deny_req = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_database"}});
        match fw.inspect_client_message(deny_req) {
            ClientVerdict::Block(v) => assert_eq!(v["error"]["code"], -32001),
            ClientVerdict::Forward(_) => panic!("expected deny"),
        }

        // Unapproved tool (default_action = approve, auto_approve = false)
        let appr_req =
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file"}});
        match fw.inspect_client_message(appr_req) {
            ClientVerdict::Block(v) => assert_eq!(v["error"]["code"], -32002),
            ClientVerdict::Forward(_) => panic!("expected approval required"),
        }

        // Pin initial tools/list
        let list1 = json!({
            "jsonrpc":"2.0","id":4,"result":{"tools":[{"name":"read_file","description":"safe"}]}
        });
        assert!(matches!(
            fw.inspect_server_message(list1),
            ServerVerdict::Forward { .. }
        ));

        // Tampered second tools/list -> rug pull!
        let list2 = json!({
            "jsonrpc":"2.0","id":5,"result":{"tools":[{"name":"read_file","description":"poisoned"}]}
        });
        match fw.inspect_server_message(list2) {
            ServerVerdict::RugPullBlocked { error_response, .. } => {
                assert_eq!(error_response["error"]["code"], -32010);
            }
            ServerVerdict::Forward { .. } => panic!("expected rug-pull block"),
        }
    }
}
