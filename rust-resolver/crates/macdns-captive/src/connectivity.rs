// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Captive connectivity decision policy and consecutive confirmation tracker.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptiveHttpProbeEvidence {
    Normal,
    Captive,
    Inconclusive,
    Error,
}

impl CaptiveHttpProbeEvidence {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "normal" => Some(Self::Normal),
            "captive" => Some(Self::Captive),
            "inconclusive" => Some(Self::Inconclusive),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Captive => "captive",
            Self::Inconclusive => "inconclusive",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectDoHProbeEvidence {
    NotRun,
    Success,
    Failure,
}

impl DirectDoHProbeEvidence {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "not_run" => Some(Self::NotRun),
            "success" => Some(Self::Success),
            "failure" => Some(Self::Failure),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

/// Whether the resolvers that compatibility forwarding would use answered a
/// fresh query. Probed only when compatibility is the candidate outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkDnsProbeEvidence {
    NotRun,
    Answered,
    Unanswered,
}

impl NetworkDnsProbeEvidence {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "not_run" => Some(Self::NotRun),
            "answered" => Some(Self::Answered),
            "unanswered" => Some(Self::Unanswered),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Answered => "answered",
            Self::Unanswered => "unanswered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolverProbeAvailability {
    Available { warming_up: bool },
    Unavailable,
}

impl ResolverProbeAvailability {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "unavailable" => Some(Self::Unavailable),
            "available_warming_up" => Some(Self::Available { warming_up: true }),
            "available_ready" => Some(Self::Available { warming_up: false }),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Available { warming_up: true } => "available_warming_up",
            Self::Available { warming_up: false } => "available_ready",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptivePortalStatus {
    Unknown,
    Normal,
    Captive,
    DnsIntercepted,
}

impl CaptivePortalStatus {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "unknown" => Some(Self::Unknown),
            "normal" => Some(Self::Normal),
            "captive" => Some(Self::Captive),
            "dns_intercepted" => Some(Self::DnsIntercepted),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Normal => "normal",
            Self::Captive => "captive",
            Self::DnsIntercepted => "dns_intercepted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptiveConnectivityOutcome {
    Healthy,
    Captive,
    CompatibilityRequired { portal_cleared: bool },
}

impl CaptiveConnectivityOutcome {
    pub const fn status(self) -> CaptivePortalStatus {
        match self {
            Self::Healthy => CaptivePortalStatus::Normal,
            Self::Captive => CaptivePortalStatus::Captive,
            Self::CompatibilityRequired { .. } => CaptivePortalStatus::DnsIntercepted,
        }
    }

    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Captive => "captive",
            Self::CompatibilityRequired { .. } => "compatibility_required",
        }
    }

    pub const fn portal_cleared(self) -> Option<bool> {
        match self {
            Self::CompatibilityRequired { portal_cleared } => Some(portal_cleared),
            Self::Healthy | Self::Captive => None,
        }
    }

    pub fn from_wire_parts(
        outcome: &str,
        portal_cleared: Option<bool>,
    ) -> Result<Self, &'static str> {
        match (outcome, portal_cleared) {
            ("healthy", None) => Ok(Self::Healthy),
            ("captive", None) => Ok(Self::Captive),
            ("compatibility_required", Some(portal_cleared)) => {
                Ok(Self::CompatibilityRequired { portal_cleared })
            }
            ("healthy" | "captive", Some(_)) => {
                Err("portal_cleared must be null unless outcome is compatibility_required")
            }
            ("compatibility_required", None) => {
                Err("portal_cleared must be a boolean when outcome is compatibility_required")
            }
            _ => Err("outcome must be healthy, captive, or compatibility_required"),
        }
    }
}

impl fmt::Display for CaptiveConnectivityOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Healthy => f.write_str("healthy"),
            Self::Captive => f.write_str("captive"),
            Self::CompatibilityRequired { portal_cleared } => {
                write!(f, "compatibility-required(portal-cleared={portal_cleared})")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptiveConnectivityDecision {
    Candidate(CaptiveConnectivityOutcome),
    Retry,
    PrepareResolver,
}

impl CaptiveConnectivityDecision {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Candidate(_) => "candidate",
            Self::Retry => "retry",
            Self::PrepareResolver => "prepare_resolver",
        }
    }

    pub const fn outcome(self) -> Option<CaptiveConnectivityOutcome> {
        match self {
            Self::Candidate(outcome) => Some(outcome),
            Self::Retry | Self::PrepareResolver => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptiveConnectivityConfirmationUpdate {
    Pending,
    Confirmed {
        outcome: CaptiveConnectivityOutcome,
        changed: bool,
    },
    Retry,
    PrepareResolver,
}

impl CaptiveConnectivityConfirmationUpdate {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed { .. } => "confirmed",
            Self::Retry => "retry",
            Self::PrepareResolver => "prepare_resolver",
        }
    }
}

pub struct CaptiveConnectivityPolicy;

impl CaptiveConnectivityPolicy {
    pub fn decide(
        http: CaptiveHttpProbeEvidence,
        direct_doh: DirectDoHProbeEvidence,
        network_dns: NetworkDnsProbeEvidence,
        resolver: ResolverProbeAvailability,
    ) -> CaptiveConnectivityDecision {
        if http == CaptiveHttpProbeEvidence::Captive {
            return CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::Captive);
        }

        let ResolverProbeAvailability::Available { warming_up } = resolver else {
            return CaptiveConnectivityDecision::PrepareResolver;
        };

        let candidate = match (http, direct_doh) {
            (CaptiveHttpProbeEvidence::Normal, DirectDoHProbeEvidence::Success) => {
                return CaptiveConnectivityDecision::Candidate(CaptiveConnectivityOutcome::Healthy);
            }
            (CaptiveHttpProbeEvidence::Normal, DirectDoHProbeEvidence::Failure) if !warming_up => {
                CaptiveConnectivityOutcome::CompatibilityRequired {
                    portal_cleared: true,
                }
            }
            (
                CaptiveHttpProbeEvidence::Inconclusive | CaptiveHttpProbeEvidence::Error,
                DirectDoHProbeEvidence::Failure,
            ) if !warming_up => CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: false,
            },
            _ => return CaptiveConnectivityDecision::Retry,
        };

        // Forwarding to resolvers that do not answer turns a WAN outage into
        // SERVFAIL for names the public cache could still serve stale.
        if network_dns != NetworkDnsProbeEvidence::Answered {
            return CaptiveConnectivityDecision::Retry;
        }
        CaptiveConnectivityDecision::Candidate(candidate)
    }

    /// True when the evidence so far selects compatibility, so the network's
    /// resolvers must be probed before that candidate can count.
    pub fn needs_network_dns_probe(
        http: CaptiveHttpProbeEvidence,
        direct_doh: DirectDoHProbeEvidence,
        resolver: ResolverProbeAvailability,
    ) -> bool {
        matches!(
            Self::decide(
                http,
                direct_doh,
                NetworkDnsProbeEvidence::Answered,
                resolver
            ),
            CaptiveConnectivityDecision::Candidate(
                CaptiveConnectivityOutcome::CompatibilityRequired { .. }
            )
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptiveConnectivityConfirmationTracker {
    confirmations_required: usize,
    confirmed_outcome: Option<CaptiveConnectivityOutcome>,
    candidate: Option<CaptiveConnectivityOutcome>,
    candidate_streak: usize,
}

impl CaptiveConnectivityConfirmationTracker {
    pub fn new(confirmations_required: usize) -> Result<Self, &'static str> {
        if confirmations_required == 0 {
            return Err("confirmations_required must be greater than 0");
        }
        Ok(Self {
            confirmations_required,
            confirmed_outcome: None,
            candidate: None,
            candidate_streak: 0,
        })
    }

    pub fn from_state(
        confirmations_required: usize,
        confirmed_outcome: Option<CaptiveConnectivityOutcome>,
        candidate: Option<CaptiveConnectivityOutcome>,
        candidate_streak: usize,
    ) -> Result<Self, &'static str> {
        if confirmations_required == 0 {
            return Err("confirmations_required must be greater than 0");
        }
        Ok(Self {
            confirmations_required,
            confirmed_outcome,
            candidate,
            candidate_streak,
        })
    }

    pub const fn confirmations_required(&self) -> usize {
        self.confirmations_required
    }

    pub const fn confirmed_outcome(&self) -> Option<CaptiveConnectivityOutcome> {
        self.confirmed_outcome
    }

    pub const fn candidate(&self) -> Option<CaptiveConnectivityOutcome> {
        self.candidate
    }

    pub const fn candidate_streak(&self) -> usize {
        self.candidate_streak
    }

    pub fn consume(
        &mut self,
        decision: CaptiveConnectivityDecision,
    ) -> CaptiveConnectivityConfirmationUpdate {
        match decision {
            CaptiveConnectivityDecision::Retry => {
                self.reset_candidate();
                CaptiveConnectivityConfirmationUpdate::Retry
            }
            CaptiveConnectivityDecision::PrepareResolver => {
                self.reset_candidate();
                CaptiveConnectivityConfirmationUpdate::PrepareResolver
            }
            CaptiveConnectivityDecision::Candidate(outcome) => {
                if self.candidate == Some(outcome) {
                    self.candidate_streak = self.candidate_streak.saturating_add(1);
                } else {
                    self.candidate = Some(outcome);
                    self.candidate_streak = 1;
                }

                if self.candidate_streak < self.confirmations_required {
                    return CaptiveConnectivityConfirmationUpdate::Pending;
                }

                let changed = self.confirmed_outcome != Some(outcome);
                self.confirmed_outcome = Some(outcome);
                self.reset_candidate();
                CaptiveConnectivityConfirmationUpdate::Confirmed { outcome, changed }
            }
        }
    }

    pub fn reset_candidate(&mut self) {
        self.candidate = None;
        self.candidate_streak = 0;
    }

    pub fn invalidate_network(&mut self) {
        self.reset_candidate();
        self.confirmed_outcome = None;
    }
}
