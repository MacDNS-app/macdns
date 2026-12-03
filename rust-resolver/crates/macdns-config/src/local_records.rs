// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Block and Add Local Record on the Queries page. Both write Local Records:
//! blocking a host adds A `0.0.0.0` and AAAA `::`, so it can be undone from
//! the same row or from the Local Records page. A host's records match by
//! `ui_validation::comparable_domain`, so `Ａ.example` and `a.example` are one
//! host. The checks are the Local Records editor's, and the reasons are the
//! texts its validators return.

use crate::ops_policy::{cname_exclusivity_error, override_value_error};
use crate::policy_metadata::LOCAL_RECORD_TYPES;
use crate::policy_structural::OverrideEntry;
use crate::ui_validation;

/// The records that block a host, in the order they are added.
const BLOCKING_RECORDS: [BlockingRecord; 2] = [
    BlockingRecord {
        qtype: "A",
        value: "0.0.0.0",
    },
    BlockingRecord {
        qtype: "AAAA",
        value: "::",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockingRecord {
    pub qtype: &'static str,
    pub value: &'static str,
}

/// Whether a host can be blocked, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// Turn on the records at `enable` and append `add` for the host. A
    /// blocking record that is off is turned on instead of being added
    /// twice, unless another spelling of the host already has it on: the save
    /// gate refuses two enabled copies of one record.
    Available {
        enable: Vec<usize>,
        add: Vec<BlockingRecord>,
    },
    /// Both blocking records are on.
    Blocked,
    /// Blocking would conflict with the host's own records, or the name is
    /// not one Local Records accept.
    Unavailable(String),
}

pub fn block(host: &str, overrides: &[OverrideEntry]) -> Block {
    let host_key = ui_validation::comparable_domain(host);
    let enabled_match = |record: &BlockingRecord| {
        overrides
            .iter()
            .any(|entry| entry.enabled && is_blocking(entry, &host_key, record))
    };
    if BLOCKING_RECORDS.iter().all(enabled_match) {
        return Block::Blocked;
    }
    if let Err(reason) = ui_validation::validate_domain(host, true) {
        return Block::Unavailable(reason);
    }
    let missing: Vec<&BlockingRecord> = BLOCKING_RECORDS
        .iter()
        .filter(|record| !enabled_match(record))
        .collect();
    for record in &missing {
        if let Some(conflict) = cname_exclusivity_error(host, record.qtype, overrides, None) {
            return Block::Unavailable(conflict);
        }
    }
    let mut enable = Vec::new();
    let mut add = Vec::new();
    for record in missing {
        match overrides
            .iter()
            .position(|entry| is_blocking(entry, &host_key, record))
        {
            Some(index) => enable.push(index),
            None => add.push(*record),
        }
    }
    Block::Available { enable, add }
}

/// The indexes of the blocking records of `host`, on or off. Its other
/// records stay.
pub fn unblock(host: &str, overrides: &[OverrideEntry]) -> Vec<usize> {
    let host_key = ui_validation::comparable_domain(host);
    overrides
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            BLOCKING_RECORDS
                .iter()
                .any(|record| is_blocking(entry, &host_key, record))
        })
        .map(|(index, _)| index)
        .collect()
}

/// Why `value` cannot be added as a `qtype` record of `host`. An empty value
/// has no reason yet, but the name and the type are checked already.
pub fn add_error(
    host: &str,
    qtype: &str,
    value: &str,
    overrides: &[OverrideEntry],
) -> Option<String> {
    if let Err(reason) = ui_validation::validate_domain(host, true) {
        return Some(reason);
    }
    if let Some(conflict) = cname_exclusivity_error(host, qtype, overrides, None) {
        return Some(conflict);
    }
    if value.is_empty() {
        return None;
    }
    override_value_error(value, qtype).err()
}

/// The type the add form starts with: the looked-up type when Local Records
/// offer it, else `A`.
pub fn initial_type(lookup_type: Option<&str>) -> &'static str {
    lookup_type
        .and_then(|lookup| {
            LOCAL_RECORD_TYPES
                .into_iter()
                .find(|qtype| *qtype == lookup)
        })
        .unwrap_or("A")
}

fn is_blocking(entry: &OverrideEntry, host_key: &str, record: &BlockingRecord) -> bool {
    entry.qtype == record.qtype
        && entry.value == record.value
        && ui_validation::comparable_domain(&entry.domain) == host_key
}
