// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Allowlist classification (via `macdns-config`) and strict atomic LMDB sync.

use crate::traits::AllowlistResolverBackend;
use macdns_config::json_codec::JsonObject;
use macdns_config::normalization::{self, AllowedDomain, Allowlist};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Classification of the `allowlist` key in a `state.json` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistClassification {
    /// No `allowlist` key present (pre-allowlist `state.json`).
    Missing,
    /// Every entry passed `macdns_config::normalization::allowlist`.
    Valid(Vec<AllowedDomain>),
    /// Non-array or malformed entry. LMDB must not be touched.
    Invalid,
}

/// Classifies `allowlist` in `config` using `macdns-config` (single source of truth).
pub fn classify_allowlist(config: &JsonObject) -> AllowlistClassification {
    match normalization::allowlist(config) {
        Allowlist::Missing => AllowlistClassification::Missing,
        Allowlist::Valid(domains) => AllowlistClassification::Valid(domains),
        Allowlist::Invalid => AllowlistClassification::Invalid,
    }
}

/// One allowlist domain entry handed to [`AllowlistOrchestrator::sync_to_lmdb_strict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistEntry {
    pub domain: String,
    pub enabled: bool,
}

impl AllowlistEntry {
    pub fn new(domain: impl Into<String>, enabled: bool) -> Self {
        Self {
            domain: domain.into(),
            enabled,
        }
    }
}

impl From<&AllowedDomain> for AllowlistEntry {
    fn from(domain: &AllowedDomain) -> Self {
        Self {
            domain: domain.domain.clone(),
            enabled: domain.enabled,
        }
    }
}

/// Result of [`AllowlistOrchestrator::sync_to_lmdb_strict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistSyncResult {
    pub success: bool,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// Coordinates strict atomic allowlist publication and boot sync from `state.json`.
pub struct AllowlistOrchestrator {
    resolver: Arc<dyn AllowlistResolverBackend>,
}

impl AllowlistOrchestrator {
    pub fn new(resolver: Arc<dyn AllowlistResolverBackend>) -> Self {
        Self { resolver }
    }

    /// Publishes the authoritative enabled allowlist in one atomic replacement.
    ///
    /// Aborts before any mutation if listing the current LMDB set fails. The
    /// returned `added` / `removed` diffs are sorted and reported only on success.
    pub fn sync_to_lmdb_strict(&self, domains: &[AllowlistEntry]) -> AllowlistSyncResult {
        let current_lmdb_domains: BTreeSet<String> = match self.resolver.list_allowed_domains() {
            Ok(listed) => listed.into_iter().collect(),
            Err(_) => {
                return AllowlistSyncResult {
                    success: false,
                    added: Vec::new(),
                    removed: Vec::new(),
                };
            }
        };

        let enabled_domains: BTreeSet<String> = domains
            .iter()
            .filter(|entry| entry.enabled)
            .map(|entry| entry.domain.clone())
            .collect();

        let replacement: Vec<String> = enabled_domains.iter().cloned().collect();
        if !self.resolver.replace_allowed_domains(&replacement) {
            return AllowlistSyncResult {
                success: false,
                added: Vec::new(),
                removed: Vec::new(),
            };
        }

        let added: Vec<String> = enabled_domains
            .difference(&current_lmdb_domains)
            .cloned()
            .collect();
        let removed: Vec<String> = current_lmdb_domains
            .difference(&enabled_domains)
            .cloned()
            .collect();

        if !added.is_empty() || !removed.is_empty() {
            log::info!(
                "Synced allowlist to LMDB: added {}, removed {}",
                added.len(),
                removed.len()
            );
        }

        AllowlistSyncResult {
            success: true,
            added,
            removed,
        }
    }

    /// Reconciles the allowlist in `state.json` into LMDB at agent boot.
    pub fn sync_boot_from_state(&self, state_file: &str) -> bool {
        self.resolver.sync_allowlist_from_state(state_file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::AllowlistListError;
    use macdns_config::json_codec;
    use std::sync::Mutex;

    struct RecordingAllowlistResolver {
        list_result: Result<Vec<String>, AllowlistListError>,
        replace_succeeds: bool,
        boot_sync_succeeds: bool,
        replace_calls: Mutex<Vec<Vec<String>>>,
        boot_sync_paths: Mutex<Vec<String>>,
    }

    impl RecordingAllowlistResolver {
        fn new(
            list_result: Result<Vec<String>, AllowlistListError>,
            replace_succeeds: bool,
        ) -> Self {
            Self {
                list_result,
                replace_succeeds,
                boot_sync_succeeds: true,
                replace_calls: Mutex::new(Vec::new()),
                boot_sync_paths: Mutex::new(Vec::new()),
            }
        }

        fn replace_call_count(&self) -> usize {
            self.replace_calls.lock().unwrap().len()
        }

        fn last_replaced_domains(&self) -> Vec<String> {
            self.replace_calls
                .lock()
                .unwrap()
                .last()
                .cloned()
                .unwrap_or_default()
        }
    }

    impl AllowlistResolverBackend for RecordingAllowlistResolver {
        fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
            self.list_result.clone()
        }

        fn replace_allowed_domains(&self, domains: &[String]) -> bool {
            self.replace_calls.lock().unwrap().push(domains.to_vec());
            self.replace_succeeds
        }

        fn sync_allowlist_from_state(&self, state_file: &str) -> bool {
            self.boot_sync_paths
                .lock()
                .unwrap()
                .push(state_file.to_owned());
            self.boot_sync_succeeds
        }
    }

    // --- 4 cases ported from AllowlistStrictSyncTests.swift ---

    #[test]
    fn list_failure_aborts_before_any_mutation() {
        let resolver = Arc::new(RecordingAllowlistResolver::new(
            Err(AllowlistListError::FfiFailure),
            true,
        ));
        let orch =
            AllowlistOrchestrator::new(Arc::clone(&resolver) as Arc<dyn AllowlistResolverBackend>);

        let result = orch.sync_to_lmdb_strict(&[AllowlistEntry::new("allowed.example", true)]);

        assert!(!result.success);
        assert!(result.added.is_empty());
        assert!(result.removed.is_empty());
        assert_eq!(resolver.replace_call_count(), 0);
    }

    #[test]
    fn sync_replaces_entire_allowlist_in_one_call() {
        let resolver = Arc::new(RecordingAllowlistResolver::new(
            Ok(vec!["stale.example".to_owned(), "kept.example".to_owned()]),
            true,
        ));
        let orch =
            AllowlistOrchestrator::new(Arc::clone(&resolver) as Arc<dyn AllowlistResolverBackend>);

        let result = orch.sync_to_lmdb_strict(&[
            AllowlistEntry::new("kept.example", true),
            AllowlistEntry::new("fresh.example", true),
            AllowlistEntry::new("disabled.example", false),
        ]);

        assert!(result.success);
        assert_eq!(resolver.replace_call_count(), 1);
        assert_eq!(
            resolver.last_replaced_domains(),
            vec!["fresh.example".to_owned(), "kept.example".to_owned()]
        );
        assert_eq!(result.added, vec!["fresh.example".to_owned()]);
        assert_eq!(result.removed, vec!["stale.example".to_owned()]);
    }

    #[test]
    fn replacement_failure_reports_failure_without_partial_counts() {
        let resolver = Arc::new(RecordingAllowlistResolver::new(
            Ok(vec!["stale.example".to_owned()]),
            false,
        ));
        let orch =
            AllowlistOrchestrator::new(Arc::clone(&resolver) as Arc<dyn AllowlistResolverBackend>);

        let result = orch.sync_to_lmdb_strict(&[AllowlistEntry::new("fresh.example", true)]);

        assert!(!result.success);
        assert!(result.added.is_empty());
        assert!(result.removed.is_empty());
        assert_eq!(resolver.replace_call_count(), 1);
    }

    #[test]
    fn unchanged_allowlist_still_publishes_authoritative_set() {
        let resolver = Arc::new(RecordingAllowlistResolver::new(
            Ok(vec!["kept.example".to_owned()]),
            true,
        ));
        let orch =
            AllowlistOrchestrator::new(Arc::clone(&resolver) as Arc<dyn AllowlistResolverBackend>);

        let result = orch.sync_to_lmdb_strict(&[AllowlistEntry::new("kept.example", true)]);

        assert!(result.success);
        assert_eq!(resolver.replace_call_count(), 1);
        assert!(result.added.is_empty());
        assert!(result.removed.is_empty());
    }

    #[test]
    fn classify_allowlist_delegates_to_macdns_config() {
        let missing = json_codec::parse("{}", 8).unwrap();
        assert_eq!(
            classify_allowlist(missing.as_object().unwrap()),
            AllowlistClassification::Missing
        );

        let invalid = json_codec::parse(r#"{"allowlist":"not-an-array"}"#, 8).unwrap();
        assert_eq!(
            classify_allowlist(invalid.as_object().unwrap()),
            AllowlistClassification::Invalid
        );

        let valid = json_codec::parse(
            r#"{"allowlist":[{"id":"550e8400-e29b-41d4-a716-446655440000","domain":"example.com","enabled":true}]}"#,
            8,
        )
        .unwrap();
        match classify_allowlist(valid.as_object().unwrap()) {
            AllowlistClassification::Valid(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].domain, "example.com");
                assert!(entries[0].enabled);
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn sync_boot_from_state_forwards_state_path() {
        let resolver = Arc::new(RecordingAllowlistResolver::new(Ok(Vec::new()), true));
        let orch =
            AllowlistOrchestrator::new(Arc::clone(&resolver) as Arc<dyn AllowlistResolverBackend>);
        assert!(orch.sync_boot_from_state("/tmp/macdns/state.json"));
        assert_eq!(
            resolver.boot_sync_paths.lock().unwrap().as_slice(),
            ["/tmp/macdns/state.json"]
        );
    }
}
