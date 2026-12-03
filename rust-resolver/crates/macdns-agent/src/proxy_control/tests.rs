// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

const NOW: f64 = 1_778_307_200.0;

// ---- Persistent outage --------------------------------------------------------

fn outage(running: bool, failures: u32, elapsed: Option<f64>) -> bool {
    is_persistent_outage(running, failures, elapsed.map(|e| NOW - e), NOW)
}

#[test]
fn persistent_outage_when_failures_and_duration_pass_the_thresholds() {
    assert!(outage(true, 5, Some(45.0)));
}

#[test]
fn no_outage_while_the_resolver_is_stopped() {
    assert!(!outage(false, 5, Some(45.0)));
}

#[test]
fn no_outage_below_the_failure_count() {
    assert!(!outage(true, 3, Some(45.0)));
}

#[test]
fn no_outage_before_the_minimum_duration() {
    assert!(!outage(true, 5, Some(10.0)));
}

#[test]
fn no_outage_without_a_first_failure() {
    assert!(!outage(true, 5, None));
}

#[test]
fn outage_at_the_exact_thresholds() {
    assert!(outage(true, OUTAGE_MIN_FAILURES, Some(OUTAGE_MIN_SECS)));
}

// ---- Link generations ---------------------------------------------------------

#[test]
fn a_late_callback_from_a_replaced_connection_is_not_current() {
    let mut link = ProxyControlLink::default();
    let connection_a = link.begin();
    let retry_after_a = link.begin();
    let connection_b = link.begin();
    assert!(!link.is_current(connection_a));
    assert!(!link.is_current(retry_after_a));
    assert!(link.is_current(connection_b));
}

#[test]
fn a_second_callback_from_the_same_connection_is_ignored() {
    let mut link = ProxyControlLink::default();
    let connection = link.begin();
    let first = link.dropped(connection, true, true, NOW);
    assert!(matches!(first.action, ProxyControlDropAction::Retry { .. }));
    let second = link.dropped(connection, true, true, NOW);
    assert_eq!(second.action, ProxyControlDropAction::Ignore);
    assert!(!second.signal_outage);
}

#[test]
fn disconnect_retires_a_scheduled_retry() {
    let mut link = ProxyControlLink::default();
    let connection = link.begin();
    let ProxyControlDropAction::Retry {
        generation: retry, ..
    } = link.dropped(connection, true, true, NOW).action
    else {
        panic!("a running resolver retries");
    };
    link.disconnect();
    assert!(!link.is_current(retry));
    assert!(!link.is_current(connection));
    assert_eq!(
        link.claim(Some(retry)),
        None,
        "the old retry must not reconnect"
    );
}

#[test]
fn a_reconnect_after_disconnect_owns_the_link_and_the_old_retry_stays_retired() {
    let mut link = ProxyControlLink::default();
    link.begin();
    let retry = link.begin();
    link.disconnect();
    let reconnect = link.claim(None).expect("a fresh connect always claims");
    assert!(link.is_current(reconnect));
    assert!(!link.is_current(retry));
}

#[test]
fn a_current_retry_claims_the_next_generation() {
    let mut link = ProxyControlLink::default();
    let retry = link.begin();
    let claimed = link.claim(Some(retry)).expect("current retry claims");
    assert_ne!(claimed, retry);
    assert!(link.is_current(claimed));
}

#[test]
fn generations_are_never_reused_or_zero() {
    let mut link = ProxyControlLink::default();
    assert!(
        !link.is_current(0),
        "the initial state matches no generation"
    );
    let mut handed_out = HashSet::new();
    for step in 0..256 {
        let generation = link.begin();
        assert!(handed_out.insert(generation));
        if step % 3 == 0 {
            link.retire_all();
        }
    }
    assert!(!handed_out.contains(&0));
}

#[test]
fn stale_generations_never_pass_under_concurrent_use() {
    let link = Arc::new(Mutex::new(ProxyControlLink::default()));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let link = Arc::clone(&link);
            std::thread::spawn(move || {
                let mut accepted = 0;
                for _ in 0..500 {
                    let mine = link.lock().unwrap().begin();
                    link.lock().unwrap().begin();
                    if link.lock().unwrap().is_current(mine) {
                        accepted += 1;
                    }
                }
                accepted
            })
        })
        .collect();
    let accepted: u32 = workers.into_iter().map(|w| w.join().unwrap()).sum();
    assert_eq!(accepted, 0);
}

// ---- Drops, backoff and the outage hint ---------------------------------------

fn retry_backoff(drop: ProxyControlDrop) -> f64 {
    match drop.action {
        ProxyControlDropAction::Retry { backoff_secs, .. } => backoff_secs,
        other => panic!("expected a retry, got {other:?}"),
    }
}

fn retry_generation(drop: ProxyControlDrop) -> u64 {
    match drop.action {
        ProxyControlDropAction::Retry { generation, .. } => generation,
        other => panic!("expected a retry, got {other:?}"),
    }
}

#[test]
fn retries_back_off_from_one_second_doubling_up_to_thirty() {
    let mut link = ProxyControlLink::default();
    let mut generation = link.begin();
    let mut delays = Vec::new();
    for _ in 0..7 {
        let drop = link.dropped(generation, true, true, NOW);
        delays.push(retry_backoff(drop));
        generation = link.claim(Some(retry_generation(drop))).unwrap();
    }
    assert_eq!(delays, [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]);
}

#[test]
fn a_drop_while_the_resolver_is_stopped_retires_the_link_without_a_retry() {
    let mut link = ProxyControlLink::default();
    let connection = link.begin();
    let drop = link.dropped(connection, true, false, NOW);
    assert_eq!(drop.action, ProxyControlDropAction::Stop);
    assert!(!drop.signal_outage);
    assert!(!link.is_current(connection));
    assert!(!link.outage_active(true, NOW + 60.0));
}

#[test]
fn the_outage_hint_fires_once_after_four_failures_over_thirty_seconds() {
    let mut link = ProxyControlLink::default();
    let mut generation = link.begin();
    let mut signals = Vec::new();
    for (step, now) in [0.0, 5.0, 10.0, 31.0, 40.0, 50.0].into_iter().enumerate() {
        let drop = link.dropped(generation, true, true, NOW + now);
        signals.push(drop.signal_outage);
        generation = link.claim(Some(retry_generation(drop))).unwrap();
        assert_eq!(
            link.outage_active(true, NOW + now),
            step >= 3,
            "step {step}"
        );
    }
    assert_eq!(signals, [false, false, false, true, false, false]);
    assert!(
        !link.outage_active(false, NOW + 60.0),
        "a stopped resolver has no outage"
    );
}

#[test]
fn a_drop_before_the_connection_existed_is_not_a_failure() {
    let mut link = ProxyControlLink::default();
    let mut generation = link.begin();
    for now in [0.0, 10.0, 20.0, 40.0] {
        let drop = link.dropped(generation, false, true, NOW + now);
        assert!(!drop.signal_outage);
        generation = link.claim(Some(retry_generation(drop))).unwrap();
    }
    assert!(!link.outage_active(true, NOW + 60.0));
}

#[test]
fn an_installed_session_resets_backoff_failures_and_the_hint() {
    let mut link = ProxyControlLink::default();
    let mut generation = link.begin();
    for now in [0.0, 10.0, 20.0, 31.0] {
        let drop = link.dropped(generation, true, true, NOW + now);
        generation = link.claim(Some(retry_generation(drop))).unwrap();
    }
    assert!(link.outage_active(true, NOW + 31.0));

    link.session_installed();
    assert!(!link.outage_active(true, NOW + 31.0));
    let drop = link.dropped(generation, true, true, NOW + 40.0);
    assert_eq!(retry_backoff(drop), 1.0);
    assert!(!drop.signal_outage);
}

#[test]
fn disconnect_resets_backoff_failures_and_the_hint() {
    let mut link = ProxyControlLink::default();
    let mut generation = link.begin();
    for now in [0.0, 10.0, 20.0, 31.0] {
        let drop = link.dropped(generation, true, true, NOW + now);
        generation = link.claim(Some(retry_generation(drop))).unwrap();
    }
    link.disconnect();
    assert!(!link.outage_active(true, NOW + 31.0));
    let connection = link.claim(None).unwrap();
    assert_eq!(
        retry_backoff(link.dropped(connection, true, true, NOW + 40.0)),
        1.0
    );
}
