// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Strict readers for the `meta` object of a validate op.
//!
//! `meta` holds `op` plus exactly the fields the op lists in
//! `Tests/Fixtures/config-abi/README.md`. A missing field, a field of another
//! JSON type or a field the op does not list is `invalid_argument` on `meta`.
//! Nothing is defaulted. Messages name the field, never the caller's value,
//! which may be up to 1 MiB.

use crate::abi::Part;
use crate::json_codec::{JsonObject, RawJsonValue};
use crate::ops::OpError;

/// Rejects a `meta` that holds a field outside `op` and `fields`.
pub(crate) fn expect_fields(meta: &JsonObject, fields: &[&str]) -> Result<(), OpError> {
    if meta
        .iter()
        .all(|(key, _)| key == "op" || fields.contains(&key))
    {
        Ok(())
    } else {
        Err(invalid("meta has a field this operation does not take"))
    }
}

pub(crate) fn string<'a>(meta: &'a JsonObject, field: &str) -> Result<&'a str, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::String(text)) => Ok(text),
        Some(_) => Err(invalid(format!("meta.{field} must be a string"))),
        None => Err(invalid(format!("meta.{field} is required"))),
    }
}

/// A JSON `true` or `false`. `0`, `1` and strings are rejected.
pub(crate) fn boolean(meta: &JsonObject, field: &str) -> Result<bool, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::Bool(value)) => Ok(*value),
        Some(_) => Err(invalid(format!("meta.{field} must be a boolean"))),
        None => Err(invalid(format!("meta.{field} is required"))),
    }
}

/// A field that must be present and is either `true`, `false` or `null`.
pub(crate) fn nullable_boolean(meta: &JsonObject, field: &str) -> Result<Option<bool>, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::Null) => Ok(None),
        Some(RawJsonValue::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(invalid(format!("meta.{field} must be a boolean or null"))),
        None => Err(invalid(format!("meta.{field} is required"))),
    }
}

/// A string field whose value is one of `choices`.
pub(crate) fn choice(
    meta: &JsonObject,
    field: &str,
    choices: &[&'static str],
) -> Result<&'static str, OpError> {
    let value = string(meta, field)?;
    choices
        .iter()
        .find(|choice| **choice == value)
        .copied()
        .ok_or_else(|| {
            invalid(format!(
                "meta.{field} must be one of {}",
                choices.join(", ")
            ))
        })
}

/// A number whose exact value is an integer in `i64::MIN..=i64::MAX`.
pub(crate) fn integer(meta: &JsonObject, field: &str) -> Result<i64, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::Number(number)) => number
            .to_exact_i64()
            .ok_or_else(|| invalid(format!("meta.{field} must be an integer"))),
        Some(_) => Err(invalid(format!("meta.{field} must be an integer"))),
        None => Err(invalid(format!("meta.{field} is required"))),
    }
}

/// A number whose exact value is an integer in `0..=i64::MAX`.
pub(crate) fn non_negative_integer(meta: &JsonObject, field: &str) -> Result<i64, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::Number(number)) => number
            .to_exact_i64()
            .filter(|value| *value >= 0)
            .ok_or_else(|| invalid(format!("meta.{field} must be an integer >= 0"))),
        Some(_) => Err(invalid(format!("meta.{field} must be an integer"))),
        None => Err(invalid(format!("meta.{field} is required"))),
    }
}

/// A field that must be present and is an array of strings.
pub(crate) fn string_array(meta: &JsonObject, field: &str) -> Result<Vec<String>, OpError> {
    nullable_string_array(meta, field)?
        .ok_or_else(|| invalid(format!("meta.{field} must be an array of strings")))
}

/// A field that must be present and is either a string or `null`.
pub(crate) fn nullable_string<'a>(
    meta: &'a JsonObject,
    field: &str,
) -> Result<Option<&'a str>, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::Null) => Ok(None),
        Some(RawJsonValue::String(text)) => Ok(Some(text)),
        Some(_) => Err(invalid(format!("meta.{field} must be a string or null"))),
        None => Err(invalid(format!("meta.{field} is required"))),
    }
}

/// A field that must be present and is either an array of strings or `null`.
pub(crate) fn nullable_string_array(
    meta: &JsonObject,
    field: &str,
) -> Result<Option<Vec<String>>, OpError> {
    let items = match meta.get(field) {
        Some(RawJsonValue::Null) => return Ok(None),
        Some(RawJsonValue::Array(items)) => items,
        Some(_) => {
            return Err(invalid(format!(
                "meta.{field} must be an array of strings or null"
            )))
        }
        None => return Err(invalid(format!("meta.{field} is required"))),
    };
    items
        .iter()
        .map(|item| match item {
            RawJsonValue::String(text) => Ok(text.clone()),
            _ => Err(invalid(format!("meta.{field} must hold only strings"))),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

pub(crate) fn invalid(message: impl Into<String>) -> OpError {
    OpError::InvalidArgument {
        part: Part::Meta,
        message: message.into(),
    }
}
