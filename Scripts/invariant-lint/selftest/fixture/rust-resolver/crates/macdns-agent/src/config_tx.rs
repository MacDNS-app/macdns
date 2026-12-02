struct PreparedTxGuard {
    tx_id: String,
}

impl Drop for PreparedTxGuard {
    fn drop(&mut self) {
        let meta = json!({
            "op": "discard_full_config_tx",
            "tx_id": self.tx_id,
        })
        .to_string();
        let _ = config_abi::store_json(meta.as_bytes());
    }
}

impl AgentEngine {
    // NEGATIVE CONTROL for J07: a second holder of state.json.lock in the
    // same file must not satisfy save_full_config's lock check.
    fn sync_allowlist_locked(&self) {
        let _lock = file_lock::acquire(&self.config.state_file).ok();
    }

    pub fn save_full_config(&self, payload_bytes: &[u8]) -> FullConfigSaveResponse {
        let _state_lock = match file_lock::acquire(&self.config.state_file) {
            Ok(guard) => guard,
            Err(_) => return FullConfigSaveResponse::rejected(),
        };
        self.save_full_config_locked(payload_bytes)
    }

    fn save_full_config_locked(&self, payload_bytes: &[u8]) -> FullConfigSaveResponse {
        let meta = json!({
            "op": "prepare_full_config_save",
            "state_path": self.state_file_str,
        })
        .to_string();
        let data = config_abi::store_json(meta.as_bytes(), payload_bytes);
        if let Some(tx_id) = data["tx_id"].as_str() {
            let _tx_guard = PreparedTxGuard {
                tx_id: tx_id.to_owned(),
            };
            return self.save_full_config_prepared(&data, tx_id);
        }
        FullConfigSaveResponse::rejected()
    }

    fn save_full_config_prepared(&self, data: &Value, tx_id: &str) -> FullConfigSaveResponse {
        let previous_policy = match self.build_runtime_policy_snapshot_with_host(&old_config) {
            Ok(snapshot) => Some(snapshot),
            Err(_) => None,
        };
        let candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config) {
            Ok(snapshot) => Some(snapshot),
            Err(_) => None,
        };
        let applied_policy = candidate_policy
            .as_deref()
            .is_some_and(|snapshot| self.publish_policy_snapshot(snapshot));
        if !applied_policy {
            let _ = previous_policy;
            return FullConfigSaveResponse::rejected();
        }
        FullConfigSaveResponse::committed(tx_id)
    }
}
