pub struct LifecycleState {
    pub is_starting_services: bool,
    pub is_stopping_services: bool,
    pub is_restoring_services: bool,
    pub is_in_forwarding_mode: bool,
}

pub(crate) enum LifecycleFlag {
    Starting,
    Stopping,
    Restoring,
}

pub(crate) struct LifecycleTransitionGuard<'a> {
    mu: &'a Mutex<LifecycleState>,
    cv: &'a Condvar,
    flag: LifecycleFlag,
    disarmed: bool,
}

impl Drop for LifecycleTransitionGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        {
            let mut state = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            match self.flag {
                LifecycleFlag::Starting => state.is_starting_services = false,
                LifecycleFlag::Stopping => state.is_stopping_services = false,
                LifecycleFlag::Restoring => state.is_restoring_services = false,
            }
        }
        self.cv.notify_all();
    }
}

impl AgentEngine {
    pub(crate) fn apply_overrides_and_zones(&self, config: &JsonObject) -> bool {
        match self.build_runtime_policy_snapshot_with_host(config) {
            Ok(snapshot) => self.publish_policy_snapshot(&snapshot),
            Err(_) => false,
        }
    }

    pub(crate) fn publish_policy_snapshot(&self, snapshot: &[u8]) -> bool {
        self.resolver.apply_policy_snapshot(snapshot).is_ok()
    }

    pub fn start_services(&self, keep_proxy_bypass: bool) -> bool {
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.is_starting_services = true;
        }
        let _start_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Starting,
        );

        log::debug!("Starting services");

        if self.resolver.start(self.config.resolver_port, &options).is_err() {
            self.stop_all_services(false);
            return false;
        }

        self.schedule_gated_blocklist_scheduler(session_generation);

        if !self.apply_overrides_and_zones(&startup_config) {
            self.stop_all_services(false);
            return false;
        }

        if !self.apply_proxy_readiness_actions(&policies::proxy_readiness_start_actions(
            keep_proxy_bypass,
        )) {
            self.stop_all_services(false);
            return false;
        }

        true
    }

    fn schedule_gated_blocklist_scheduler(&self, expected_session: u64) {
        let gate = self.network_ready_gate.clone();
        let resolver = Arc::clone(&self.resolver);
        handle.spawn(async move {
            gate.run(|| async move {
                let _ = resolver.start_blocklist_scheduler(expected_session);
            })
            .await;
        });
    }

    pub fn stop_all_services(&self, force: bool) -> bool {
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.is_stopping_services = true;
            state.is_in_forwarding_mode = false;
        }
        let _stop_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Stopping,
        );

        log::debug!("Stopping services");

        let _ = self.apply_proxy_readiness_actions(&policies::proxy_readiness_stop_actions());
        self.resolver.stop(force, None)
    }

    pub fn apply_proxy_readiness_actions(&self, actions: &[ProxyReadinessAction]) -> bool {
        let mut succeeded = true;
        for &action in actions {
            match action {
                ProxyReadinessAction::SetBypassRequested(requested) => {
                    if !self.resolver.set_proxy_bypass_requested(requested) {
                        succeeded = false;
                    }
                }
                ProxyReadinessAction::NotifyProxyEnable => {
                    self.host
                        .post_darwin_notification(DarwinNotificationKind::ProxyEnable);
                }
                ProxyReadinessAction::NotifyProxyDisable => {
                    self.host
                        .post_darwin_notification(DarwinNotificationKind::ProxyDisable);
                }
                ProxyReadinessAction::WakeBypassProbe => {
                    if actions.contains(&ProxyReadinessAction::SetBypassRequested(true)) {
                        self.host
                            .post_darwin_notification(DarwinNotificationKind::BypassEnable);
                    } else {
                        self.host
                            .post_darwin_notification(DarwinNotificationKind::BypassDisable);
                    }
                }
            }
        }
        succeeded
    }

    pub fn begin_restore_if_enabled(&self) -> Option<RestoreSession> {
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.is_restoring_services = true;
        }
        let mut guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );
        guard.disarm();
        Some(RestoreSession)
    }

    pub fn finish_restore_after_license_check(
        &self,
        _session: RestoreSession,
        license_allowed: bool,
    ) -> bool {
        let _restore_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );
        if !license_allowed {
            self.stop_all_services(false);
            return false;
        }
        self.start_services(false)
    }

    pub fn abort_restore(&self) {
        let _restore_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );
    }
}
