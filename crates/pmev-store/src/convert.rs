//! Conversions between Rust values and SQLite columns.
use crate::error::{Result, StoreError};
use serde::{de::DeserializeOwned, Serialize};

pub(crate) fn int(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| StoreError::Invalid("number out of range"))
}

/// `now + ttl` as a column value.
pub(crate) fn after(now_ms: u64, ttl_ms: u64) -> Result<i64> {
    int(now_ms
        .checked_add(ttl_ms)
        .ok_or(StoreError::Invalid("number out of range"))?)
}

/// Columns read through this never hold negative numbers.
pub(crate) fn uint(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

pub(crate) fn small(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// Database text of a field-less enum, which is its serde name.
pub(crate) fn enum_text<T: Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(StoreError::Invalid("value has no text form")),
    }
}

pub(crate) fn parse_enum<T: DeserializeOwned>(text: String) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(text))
        .map_err(|_| StoreError::BadRecord("unexpected enum value".into()))
}

pub(crate) fn check(ok: bool, message: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(StoreError::Invalid(message))
    }
}
