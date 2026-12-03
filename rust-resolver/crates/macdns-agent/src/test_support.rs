// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Doubles shared by the unit tests of this crate.

use crate::license_orch::fail_closed_license_info_json;
use crate::traits::{
    BoxFuture, LicenseAdmission, UpdateHttpError, UpdateHttpResponse, UpdateHttpTransport,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// Update transport for engines whose update checker is off.
pub(crate) struct NoUpdateTransport;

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

/// In-memory license verdict that records the periodic-validation switch.
pub(crate) struct TestLicense {
    pub(crate) allowed: AtomicBool,
    pub(crate) set_running_calls: AtomicUsize,
    pub(crate) reconcile_calls: AtomicUsize,
}

impl TestLicense {
    pub(crate) fn new(allowed: bool) -> Self {
        Self {
            allowed: AtomicBool::new(allowed),
            set_running_calls: AtomicUsize::new(0),
            reconcile_calls: AtomicUsize::new(0),
        }
    }
}

impl LicenseAdmission for TestLicense {
    fn initialize(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn cached_service_allowed(&self) -> bool {
        self.allowed.load(Ordering::SeqCst)
    }

    fn ensure_valid(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.allowed.load(Ordering::SeqCst) })
    }

    fn set_services_running(&self, _running: bool) {
        self.set_running_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn reconcile_after_wake(&self) {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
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
