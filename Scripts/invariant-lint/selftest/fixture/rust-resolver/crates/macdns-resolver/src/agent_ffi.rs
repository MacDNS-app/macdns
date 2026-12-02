impl AgentPlatformHost for FfiAgentPlatformHost {
    fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
        let kind_str = match kind {
            DarwinNotificationKind::ProxyEnable => "proxy_enable",
            DarwinNotificationKind::ProxyDisable => "proxy_disable",
            DarwinNotificationKind::BypassEnable => "bypass_enable",
            DarwinNotificationKind::BypassDisable => "bypass_disable",
        };
        let _ = self.call_host(json!({
            "op": "post_darwin_notification",
            "kind": kind_str,
        }));
    }
}

#[derive(Debug, Deserialize)]
struct AgentHandleConfig {
    #[serde(default)]
    state_file: String,
    #[serde(default)]
    network_ready_initially_open: bool,
}

impl AgentFfiHandle {
    fn from_config(_handle_id: u64, config: AgentHandleConfig) -> Self {
        let gate = if config.network_ready_initially_open {
            NetworkReadyGate::already_ready()
        } else {
            NetworkReadyGate::new()
        };
        let _engine = Arc::new(AgentEngine::new(gate));
        Self
    }
}

fn dispatch_agent_command(handle: &AgentFfiHandle, op: &str) -> Result<Value, (&'static str, String)> {
    match op {
        "engine_abort_restore" => {
            let engine = handle.engine()?;
            engine.abort_restore();
            Ok(json!({ "aborted": true }))
        }
        _ => Ok(json!({})),
    }
}
