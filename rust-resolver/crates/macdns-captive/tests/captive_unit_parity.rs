// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Behavioral parity tests ported from the deleted Swift unit suites
//! (`CaptiveConnectivityPolicyTests`, `CaptivePortalPollingPolicyTests`, and
//! the tracker/polling progression in `Fatia20CaptiveAcceptanceTests`).

use macdns_captive::connectivity::{
    CaptiveConnectivityConfirmationTracker, CaptiveConnectivityConfirmationUpdate,
    CaptiveConnectivityDecision, CaptiveConnectivityOutcome, CaptiveConnectivityPolicy,
    CaptiveHttpProbeEvidence, CaptivePortalStatus, DirectDoHProbeEvidence, NetworkDnsProbeEvidence,
    ResolverProbeAvailability,
};
use macdns_captive::detector::CaptivePortalConfig;
use macdns_captive::polling::{CaptivePollingDecision, CaptivePollingPhase};

#[test]
fn captive_http_evidence_wins_without_doh() {
    assert_eq!(
        CaptiveConnectivityPolicy::decide(
            CaptiveHttpProbeEvidence::Captive,
            DirectDoHProbeEvidence::NotRun,
            NetworkDnsProbeEvidence::NotRun,
            ResolverProbeAvailability::Unavailable,
        ),
        CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::Captive)
    );
}

#[test]
fn healthy_requires_http_normal_and_direct_doh_success() {
    assert_eq!(
        CaptiveConnectivityPolicy::decide(
            CaptiveHttpProbeEvidence::Normal,
            DirectDoHProbeEvidence::Success,
            NetworkDnsProbeEvidence::NotRun,
            ResolverProbeAvailability::Available { warming_up: false },
        ),
        CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::Healthy)
    );
    assert_eq!(
        CaptiveConnectivityPolicy::decide(
            CaptiveHttpProbeEvidence::Normal,
            DirectDoHProbeEvidence::Failure,
            NetworkDnsProbeEvidence::Answered,
            ResolverProbeAvailability::Available { warming_up: false },
        ),
        CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        })
    );
}

#[test]
fn direct_doh_success_cannot_clear_uncertain_portal_evidence() {
    for http in [
        CaptiveHttpProbeEvidence::Inconclusive,
        CaptiveHttpProbeEvidence::Error,
    ] {
        assert_eq!(
            CaptiveConnectivityPolicy::decide(
                http,
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
            CaptiveConnectivityDecision::Retry
        );
    }
}

#[test]
fn post_warmup_direct_failure_selects_scoped_compatibility() {
    for http in [
        CaptiveHttpProbeEvidence::Inconclusive,
        CaptiveHttpProbeEvidence::Error,
    ] {
        assert_eq!(
            CaptiveConnectivityPolicy::decide(
                http,
                DirectDoHProbeEvidence::Failure,
                NetworkDnsProbeEvidence::Answered,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
            CaptiveConnectivityDecision::Candidate(
                CaptiveConnectivityOutcome::CompatibilityRequired {
                    portal_cleared: false,
                }
            )
        );
    }
}

#[test]
fn compatibility_requires_an_answering_network_resolver() {
    for http in [
        CaptiveHttpProbeEvidence::Normal,
        CaptiveHttpProbeEvidence::Inconclusive,
        CaptiveHttpProbeEvidence::Error,
    ] {
        for network_dns in [
            NetworkDnsProbeEvidence::NotRun,
            NetworkDnsProbeEvidence::Unanswered,
        ] {
            assert_eq!(
                CaptiveConnectivityPolicy::decide(
                    http,
                    DirectDoHProbeEvidence::Failure,
                    network_dns,
                    ResolverProbeAvailability::Available { warming_up: false },
                ),
                CaptiveConnectivityDecision::Retry
            );
        }
    }
}

#[test]
fn network_dns_probe_runs_only_when_compatibility_is_the_candidate() {
    assert!(CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Error,
        DirectDoHProbeEvidence::Failure,
        ResolverProbeAvailability::Available { warming_up: false },
    ));
    assert!(CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Normal,
        DirectDoHProbeEvidence::Failure,
        ResolverProbeAvailability::Available { warming_up: false },
    ));
    assert!(!CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Normal,
        DirectDoHProbeEvidence::Success,
        ResolverProbeAvailability::Available { warming_up: false },
    ));
    assert!(!CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Error,
        DirectDoHProbeEvidence::Failure,
        ResolverProbeAvailability::Available { warming_up: true },
    ));
    assert!(!CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Captive,
        DirectDoHProbeEvidence::NotRun,
        ResolverProbeAvailability::Unavailable,
    ));
}

#[test]
fn warmup_failure_is_retryable_but_warmup_success_counts() {
    assert_eq!(
        CaptiveConnectivityPolicy::decide(
            CaptiveHttpProbeEvidence::Normal,
            DirectDoHProbeEvidence::Failure,
            NetworkDnsProbeEvidence::NotRun,
            ResolverProbeAvailability::Available { warming_up: true },
        ),
        CaptiveConnectivityDecision::Retry
    );
    assert_eq!(
        CaptiveConnectivityPolicy::decide(
            CaptiveHttpProbeEvidence::Normal,
            DirectDoHProbeEvidence::Success,
            NetworkDnsProbeEvidence::NotRun,
            ResolverProbeAvailability::Available { warming_up: true },
        ),
        CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::Healthy)
    );
}

#[test]
fn unavailable_resolver_requests_preparation_without_publishing_health() {
    for http in [
        CaptiveHttpProbeEvidence::Normal,
        CaptiveHttpProbeEvidence::Inconclusive,
        CaptiveHttpProbeEvidence::Error,
    ] {
        assert_eq!(
            CaptiveConnectivityPolicy::decide(
                http,
                DirectDoHProbeEvidence::NotRun,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Unavailable,
            ),
            CaptiveConnectivityDecision::PrepareResolver
        );
    }
}

#[test]
fn compatibility_variants_map_to_the_same_external_status() {
    let cleared = CaptiveConnectivityOutcome::CompatibilityRequired {
        portal_cleared: true,
    };
    let not_cleared = CaptiveConnectivityOutcome::CompatibilityRequired {
        portal_cleared: false,
    };
    assert_eq!(cleared.status(), CaptivePortalStatus::DnsIntercepted);
    assert_eq!(not_cleared.status(), CaptivePortalStatus::DnsIntercepted);
    assert_ne!(cleared, not_cleared);
}

#[test]
fn tracker_requires_consecutive_identical_complete_candidates() {
    let mut tracker = CaptiveConnectivityConfirmationTracker::new(2).unwrap();
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::Healthy
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            }
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            }
        )),
        CaptiveConnectivityConfirmationUpdate::Confirmed {
            outcome: CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            },
            changed: true,
        }
    );
}

#[test]
fn tracker_retry_resets_partial_candidate_and_preserves_confirmed_outcome() {
    let mut tracker = CaptiveConnectivityConfirmationTracker::new(2).unwrap();
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::Healthy
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Retry),
        CaptiveConnectivityConfirmationUpdate::Retry
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::Healthy
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::Healthy
        )),
        CaptiveConnectivityConfirmationUpdate::Confirmed {
            outcome: CaptiveConnectivityOutcome::Healthy,
            changed: true,
        }
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: false,
            }
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Retry),
        CaptiveConnectivityConfirmationUpdate::Retry
    );
    assert_eq!(
        tracker.confirmed_outcome(),
        Some(CaptiveConnectivityOutcome::Healthy)
    );
}

#[test]
fn tracker_reports_compatibility_evidence_change_with_same_external_status() {
    let mut tracker = CaptiveConnectivityConfirmationTracker::new(2).unwrap();
    let _ = tracker.consume(CaptiveConnectivityDecision::Candidate(
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        },
    ));
    let _ = tracker.consume(CaptiveConnectivityDecision::Candidate(
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        },
    ));
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            }
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            }
        )),
        CaptiveConnectivityConfirmationUpdate::Confirmed {
            outcome: CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            },
            changed: true,
        }
    );
}

#[test]
fn tracker_network_invalidation_clears_confirmed_evidence() {
    let mut tracker = CaptiveConnectivityConfirmationTracker::new(2).unwrap();
    let _ = tracker.consume(CaptiveConnectivityDecision::Candidate(
        CaptiveConnectivityOutcome::Healthy,
    ));
    let _ = tracker.consume(CaptiveConnectivityDecision::Candidate(
        CaptiveConnectivityOutcome::Healthy,
    ));
    tracker.invalidate_network();
    assert_eq!(tracker.confirmed_outcome(), None);
    assert_eq!(
        tracker.consume(CaptiveConnectivityDecision::Candidate(
            CaptiveConnectivityOutcome::Healthy
        )),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
}

fn exhausted_polling(max_attempts: i64) -> CaptivePollingPhase {
    let mut polling = CaptivePollingPhase::new(max_attempts);
    let _ = polling.confirm_captive(true, false);
    for _ in 0..=max_attempts {
        let _ = polling.record_attempt();
    }
    assert!(polling.is_exhausted());
    polling
}

#[test]
fn persistent_captive_reaches_polling_timeout() {
    let max_attempts = 30;
    let mut polling = CaptivePollingPhase::new(max_attempts);
    assert_eq!(
        polling.confirm_captive(true, false),
        CaptivePollingDecision::EnterIntensivePolling
    );
    let mut tick = 0;
    let mut timed_out = false;
    while tick < 200 {
        tick += 1;
        if !polling.record_attempt() {
            timed_out = true;
            break;
        }
        if tick % 2 == 0 {
            assert_eq!(
                polling.confirm_captive(false, true),
                CaptivePollingDecision::ContinueIntensivePolling
            );
        }
    }
    assert!(timed_out);
    assert_eq!(tick, max_attempts + 1);
    assert!(polling.is_exhausted());
}

#[test]
fn exhausted_polling_stays_in_health_check_and_reenters_on_change_or_reset() {
    let mut polling = exhausted_polling(30);
    assert_eq!(
        polling.confirm_captive(false, false),
        CaptivePollingDecision::RemainInHealthCheck
    );
    assert_eq!(
        polling.confirm_captive(false, false),
        CaptivePollingDecision::RemainInHealthCheck
    );
    assert!(polling.is_exhausted());

    assert_eq!(
        polling.confirm_captive(true, false),
        CaptivePollingDecision::EnterIntensivePolling
    );
    assert!(!polling.is_exhausted());
    assert_eq!(polling.attempts(), 0);

    let mut polling2 = exhausted_polling(30);
    polling2.reset();
    assert_eq!(
        polling2.confirm_captive(false, false),
        CaptivePollingDecision::EnterIntensivePolling
    );
    assert!(!polling2.is_exhausted());
    assert_eq!(polling2.attempts(), 0);
}

#[test]
fn reconfirmation_while_polling_preserves_attempt_budget() {
    let mut polling = CaptivePollingPhase::new(30);
    let _ = polling.confirm_captive(true, false);
    assert!(polling.record_attempt());
    assert!(polling.record_attempt());
    assert_eq!(
        polling.confirm_captive(false, true),
        CaptivePollingDecision::ContinueIntensivePolling
    );
    assert_eq!(polling.attempts(), 2);
}

#[test]
fn end_to_end_wan_outage_to_captive_polling_to_healthy_progression() {
    let config = CaptivePortalConfig::default();
    assert_eq!(config.confirmations_required, 2);
    assert_eq!(config.max_captive_polling_attempts, 30);

    let max_attempts = i64::try_from(config.max_captive_polling_attempts).expect("fits i64");
    let mut tracker = CaptiveConnectivityConfirmationTracker::new(config.confirmations_required)
        .expect("tracker");
    let mut polling = CaptivePollingPhase::new(max_attempts);

    assert!(CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Error,
        DirectDoHProbeEvidence::Failure,
        ResolverProbeAvailability::Available { warming_up: false },
    ));
    for _ in 0..3 {
        let wan = CaptiveConnectivityPolicy::decide(
            CaptiveHttpProbeEvidence::Error,
            DirectDoHProbeEvidence::Failure,
            NetworkDnsProbeEvidence::Unanswered,
            ResolverProbeAvailability::Available { warming_up: false },
        );
        assert_eq!(wan, CaptiveConnectivityDecision::Retry);
        assert_eq!(
            tracker.consume(wan),
            CaptiveConnectivityConfirmationUpdate::Retry
        );
        assert_eq!(tracker.confirmed_outcome(), None);
    }

    let captive = CaptiveConnectivityPolicy::decide(
        CaptiveHttpProbeEvidence::Captive,
        DirectDoHProbeEvidence::NotRun,
        NetworkDnsProbeEvidence::NotRun,
        ResolverProbeAvailability::Unavailable,
    );
    assert_eq!(
        captive,
        CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::Captive)
    );
    assert_eq!(
        tracker.consume(captive),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(captive),
        CaptiveConnectivityConfirmationUpdate::Confirmed {
            outcome: CaptiveConnectivityOutcome::Captive,
            changed: true,
        }
    );
    assert_eq!(
        polling.confirm_captive(true, false),
        CaptivePollingDecision::EnterIntensivePolling
    );

    for tick in 1..=max_attempts {
        assert!(polling.record_attempt());
        assert_eq!(polling.attempts(), tick);
        assert!(!polling.is_exhausted());
        if tick == 10 {
            assert_eq!(
                tracker.consume(captive),
                CaptiveConnectivityConfirmationUpdate::Pending
            );
            assert_eq!(
                tracker.consume(captive),
                CaptiveConnectivityConfirmationUpdate::Confirmed {
                    outcome: CaptiveConnectivityOutcome::Captive,
                    changed: false,
                }
            );
            assert_eq!(
                polling.confirm_captive(false, true),
                CaptivePollingDecision::ContinueIntensivePolling
            );
            assert_eq!(polling.attempts(), tick);
        }
    }

    assert!(!polling.record_attempt());
    assert!(polling.is_exhausted());

    assert_eq!(
        tracker.consume(captive),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.consume(captive),
        CaptiveConnectivityConfirmationUpdate::Confirmed {
            outcome: CaptiveConnectivityOutcome::Captive,
            changed: false,
        }
    );
    assert_eq!(
        polling.confirm_captive(false, false),
        CaptivePollingDecision::RemainInHealthCheck
    );

    assert!(!CaptiveConnectivityPolicy::needs_network_dns_probe(
        CaptiveHttpProbeEvidence::Normal,
        DirectDoHProbeEvidence::Success,
        ResolverProbeAvailability::Available { warming_up: false },
    ));
    let healthy = CaptiveConnectivityPolicy::decide(
        CaptiveHttpProbeEvidence::Normal,
        DirectDoHProbeEvidence::Success,
        NetworkDnsProbeEvidence::NotRun,
        ResolverProbeAvailability::Available { warming_up: false },
    );
    assert_eq!(
        tracker.consume(healthy),
        CaptiveConnectivityConfirmationUpdate::Pending
    );
    assert_eq!(
        tracker.confirmed_outcome(),
        Some(CaptiveConnectivityOutcome::Captive)
    );
    assert_eq!(
        tracker.consume(healthy),
        CaptiveConnectivityConfirmationUpdate::Confirmed {
            outcome: CaptiveConnectivityOutcome::Healthy,
            changed: true,
        }
    );
    assert_eq!(
        tracker.confirmed_outcome(),
        Some(CaptiveConnectivityOutcome::Healthy)
    );
}
