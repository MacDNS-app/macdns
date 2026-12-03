// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Doubles shared by the integration tests of this crate.

#![allow(dead_code)]

use macdns_agent::license_orch::fail_closed_license_info_json;
use macdns_agent::traits::{
    BoxFuture, LicenseAdmission, UpdateHttpError, UpdateHttpResponse, UpdateHttpTransport,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Update transport for engines whose update checker is off.
pub struct NoUpdateTransport;

impl UpdateHttpTransport for NoUpdateTransport {
    fn get<'a>(
        &'a self,
        _url: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<UpdateHttpResponse, UpdateHttpError>> {
        Box::pin(async {
            Err(UpdateHttpError::Transport(
                "no transport in tests".to_owned(),
            ))
        })
    }
}

pub type RunningHook = Arc<dyn Fn(bool) + Send + Sync>;

/// In-memory license verdict that records every call into a shared event log.
pub struct TestLicense {
    pub allowed: AtomicBool,
    pub services_running: Mutex<Vec<bool>>,
    pub on_set_services_running: Mutex<Option<RunningHook>>,
    pub reconcile_calls: AtomicUsize,
    events: Option<Arc<Mutex<Vec<String>>>>,
}

impl TestLicense {
    pub fn new(allowed: bool) -> Self {
        Self {
            allowed: AtomicBool::new(allowed),
            services_running: Mutex::new(Vec::new()),
            on_set_services_running: Mutex::new(None),
            reconcile_calls: AtomicUsize::new(0),
            events: None,
        }
    }

    pub fn recording(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events: Some(events),
            ..Self::new(true)
        }
    }

    fn record(&self, event: String) {
        if let Some(events) = &self.events {
            events.lock().unwrap().push(event);
        }
    }
}

impl LicenseAdmission for TestLicense {
    fn initialize(&self) -> BoxFuture<'_, ()> {
        self.record("license.initialize".to_owned());
        Box::pin(async {})
    }

    fn cached_service_allowed(&self) -> bool {
        self.allowed.load(Ordering::SeqCst)
    }

    fn ensure_valid(&self) -> BoxFuture<'_, bool> {
        self.record("license.ensure_valid".to_owned());
        Box::pin(async move { self.allowed.load(Ordering::SeqCst) })
    }

    fn set_services_running(&self, running: bool) {
        self.record(format!("license.set_services_running({running})"));
        self.services_running.lock().unwrap().push(running);
        let hook = self.on_set_services_running.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(running);
        }
    }

    fn reconcile_after_wake(&self) {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        self.record("license.reconcile_after_wake".to_owned());
    }

    fn info_json(&self) -> BoxFuture<'_, String> {
        Box::pin(async { fail_closed_license_info_json() })
    }

    fn validate_json(&self) -> BoxFuture<'_, String> {
        Box::pin(async { fail_closed_license_info_json() })
    }

    fn activate_json<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, String> {
        Box::pin(async { fail_closed_license_info_json() })
    }

    fn shutdown(&self) {}
}
