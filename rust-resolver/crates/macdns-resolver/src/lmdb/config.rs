// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use serde::{Deserialize, Deserializer};
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockAction {
    #[default]
    Null,
    Nxdomain,
    Localhost,
    CustomIp(IpAddr),
}

impl<'de> Deserialize<'de> for BlockAction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.to_lowercase().as_str() {
            "null" => Ok(BlockAction::Null),
            "nxdomain" => Ok(BlockAction::Nxdomain),
            "localhost" => Ok(BlockAction::Localhost),
            ip => {
                let addr: IpAddr = ip.parse().map_err(serde::de::Error::custom)?;
                Ok(BlockAction::CustomIp(addr))
            }
        }
    }
}

/// Result of a domain block check. `tag` comes from the matching
/// `BlocklistEntry`.
#[derive(Debug, Clone)]
pub struct BlockMatch {
    pub action: BlockAction,
    /// Opaque tag, logged as `category=<tag>`. Never interpreted by the core.
    pub tag: String,
    pub matched_rule: String,
}

/// One blocklist entry in the generic runtime config. `tag` is an opaque
/// string emitted in the BLOCKED log. Downstream consumers may expect a known
/// identifier, but the core never interprets it.
#[derive(Debug, Clone)]
pub struct BlocklistEntry {
    pub tag: String,
    pub db_path: PathBuf,
    pub action: BlockAction,
}

#[derive(Debug, Clone, Default)]
pub struct BlocklistConfig {
    pub enabled: bool,
    pub blocklists: Vec<BlocklistEntry>,
}

#[cfg(test)]
mod new_schema_tests {
    use super::*;

    #[test]
    fn action_string_deserialization() {
        let nx: BlockAction = serde_json::from_str("\"nxdomain\"").unwrap();
        assert_eq!(nx, BlockAction::Nxdomain);
        let lh: BlockAction = serde_json::from_str("\"localhost\"").unwrap();
        assert_eq!(lh, BlockAction::Localhost);
        let ip: BlockAction = serde_json::from_str("\"192.168.1.1\"").unwrap();
        match ip {
            BlockAction::CustomIp(addr) => assert_eq!(addr.to_string(), "192.168.1.1"),
            other => panic!("expected CustomIp, got {:?}", other),
        }
    }

    #[test]
    fn null_action_is_the_default() {
        let action: BlockAction = serde_json::from_str("\"null\"").unwrap();
        assert_eq!(BlockAction::default(), action);
    }
}

#[cfg(test)]
mod block_match_log_format {
    use super::*;

    #[test]
    fn block_match_exposes_tag_for_logging() {
        let m = BlockMatch {
            action: BlockAction::Nxdomain,
            tag: "ads_tracking".to_string(),
            matched_rule: "example.com".to_string(),
        };
        let log_line = format!(
            "BLOCKED: domain={} rule={} category={}",
            "foo.example.com", m.matched_rule, m.tag
        );
        assert_eq!(
            log_line,
            "BLOCKED: domain=foo.example.com rule=example.com category=ads_tracking"
        );
    }
}
