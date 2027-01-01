//! Authorization guards, main-window check, single-use scoped path & confirmation tokens.
//! Requirements: AUTH-001, CMD-001, SEC-004, SEC-008, F-25.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::contracts::{CommandError, ConfirmAction, PathPurpose, TOKEN_TTL_MS};

pub const ALLOWED_WINDOW_LABEL: &str = "main";

/// Ensures commands are only accepted from the trusted main window (AUTH-001, CMD-001, F-25).
pub fn verify_main_window_label(window_label: &str) -> Result<(), CommandError> {
    if window_label != ALLOWED_WINDOW_LABEL {
        return Err(CommandError::unauthorized(
            "command rejected: caller is not the trusted main window",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ScopedPathEntry {
    purpose: PathPurpose,
    canonical_path: PathBuf,
    expires_ms: i64,
}

#[derive(Debug, Clone)]
struct ConfirmationEntry {
    action: ConfirmAction,
    target_id: String,
    expires_ms: i64,
}

#[derive(Default)]
pub struct SecurityTokenStore {
    path_tokens: Mutex<HashMap<String, ScopedPathEntry>>,
    confirm_tokens: Mutex<HashMap<String, ConfirmationEntry>>,
}

impl SecurityTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a single-use 60s-TTL scoped path token bound to `purpose` and `canonical_path`.
    pub fn issue_path_token(
        &self,
        purpose: PathPurpose,
        canonical_path: PathBuf,
        now_ms: i64,
    ) -> Result<(String, i64), CommandError> {
        let mut map = self
            .path_tokens
            .lock()
            .map_err(|_| CommandError::internal("token store lock poisoned"))?;
        map.retain(|_, v| v.expires_ms > now_ms);
        if map.len() >= 128 {
            return Err(CommandError::limit("too many pending path tokens"));
        }
        let token = format!("pt_{}", uuid::Uuid::new_v4().simple());
        let expires_ms = now_ms + TOKEN_TTL_MS;
        map.insert(
            token.clone(),
            ScopedPathEntry {
                purpose,
                canonical_path,
                expires_ms,
            },
        );
        Ok((token, expires_ms))
    }

    /// Consumes a single-use path token, verifying purpose and TTL before returning the path.
    pub fn consume_path_token(
        &self,
        token: &str,
        expected_purpose: PathPurpose,
        now_ms: i64,
    ) -> Result<PathBuf, CommandError> {
        let mut map = self
            .path_tokens
            .lock()
            .map_err(|_| CommandError::internal("token store lock poisoned"))?;
        let entry = map
            .remove(token)
            .ok_or_else(|| CommandError::unauthorized("invalid or already-used path token"))?;
        if entry.expires_ms <= now_ms {
            return Err(CommandError::unauthorized("path token expired"));
        }
        if entry.purpose != expected_purpose {
            return Err(CommandError::unauthorized("path token purpose mismatch"));
        }
        crate::security::acl::reject_reparse_or_symlink(&entry.canonical_path)?;
        Ok(entry.canonical_path)
    }

    /// Issues a single-use 60s-TTL confirmation token bound to `action` and `target_id`.
    pub fn issue_confirmation_token(
        &self,
        action: ConfirmAction,
        target_id: String,
        now_ms: i64,
    ) -> Result<(String, i64), CommandError> {
        let mut map = self
            .confirm_tokens
            .lock()
            .map_err(|_| CommandError::internal("confirm store lock poisoned"))?;
        map.retain(|_, v| v.expires_ms > now_ms);
        if map.len() >= 128 {
            return Err(CommandError::limit("too many pending confirmation tokens"));
        }
        let token = format!("ct_{}", uuid::Uuid::new_v4().simple());
        let expires_ms = now_ms + TOKEN_TTL_MS;
        map.insert(
            token.clone(),
            ConfirmationEntry {
                action,
                target_id,
                expires_ms,
            },
        );
        Ok((token, expires_ms))
    }

    /// Consumes a single-use confirmation token, validating action, target_id, and TTL.
    pub fn consume_confirmation_token(
        &self,
        token: &str,
        expected_action: ConfirmAction,
        expected_target_id: &str,
        now_ms: i64,
    ) -> Result<(), CommandError> {
        let mut map = self
            .confirm_tokens
            .lock()
            .map_err(|_| CommandError::internal("confirm store lock poisoned"))?;
        let entry = map.remove(token).ok_or_else(|| {
            CommandError::unauthorized("invalid or already-used confirmation token")
        })?;
        if entry.expires_ms <= now_ms {
            return Err(CommandError::unauthorized("confirmation token expired"));
        }
        if entry.action != expected_action || entry.target_id != expected_target_id {
            return Err(CommandError::unauthorized(
                "confirmation token action or target mismatch",
            ));
        }
        Ok(())
    }
}
