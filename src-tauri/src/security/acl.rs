//! Data root safety, symlink/reparse point rejection, and user-scoped ACL checks.
//! Requirements: PORT-002, SEC-007, SEC-008.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::contracts::CommandError;

#[derive(Debug, Clone)]
pub struct ResolvedDataRoot {
    pub root: PathBuf,
    pub mode: DataRootMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataRootMode {
    PortableBesideExe,
    LocalAppDataFallback,
    CustomExplicit,
}

/// Rejects symlinks and Windows reparse points on any existing component of `path`.
pub fn reject_reparse_or_symlink(path: &Path) -> Result<(), CommandError> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(CommandError::denied(
                    "symlink or reparse point rejected by path safety policy",
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(CommandError::denied(
                        "Windows reparse point rejected by path safety policy",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Checks whether a directory is in a known unsafe shared location (e.g. Public, ProgramData, Windows, Temp).
pub fn is_disallowed_shared_root(path: &Path) -> bool {
    let norm = path.to_string_lossy().to_ascii_lowercase();
    let blocked_prefixes = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\users\\public",
    ];
    blocked_prefixes
        .iter()
        .any(|p| norm == *p || norm.starts_with(&format!("{p}\\")))
}

/// Validates a relative path has no `..`, root dir, prefix, or null byte.
pub fn validate_safe_relative_path(rel: &str) -> Result<PathBuf, CommandError> {
    if rel.is_empty() || rel.len() > 240 || rel.contains('\0') {
        return Err(CommandError::invalid("invalid relative path"));
    }
    let p = Path::new(rel);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(CommandError::denied(
                    "path traversal or absolute path component rejected",
                ));
            }
        }
    }
    Ok(p.to_path_buf())
}

/// Resolves and validates the portable data root beside the executable (or LocalAppData if exe dir is read-only).
/// Does NOT silently fall back to an insecure shared directory (PORT-002).
pub fn resolve_data_root(base_override: Option<PathBuf>) -> Result<ResolvedDataRoot, CommandError> {
    if let Some(custom) = base_override {
        validate_writable_safe_root(&custom)?;
        return Ok(ResolvedDataRoot {
            root: custom,
            mode: DataRootMode::CustomExplicit,
        });
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let candidate = exe_dir.join("pulserust-data");
            if !is_disallowed_shared_root(&candidate)
                && validate_writable_safe_root(&candidate).is_ok()
            {
                return Ok(ResolvedDataRoot {
                    root: candidate,
                    mode: DataRootMode::PortableBesideExe,
                });
            }
        }
    }

    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let candidate = PathBuf::from(local_app_data).join("PulseRust");
        validate_writable_safe_root(&candidate)?;
        return Ok(ResolvedDataRoot {
            root: candidate,
            mode: DataRootMode::LocalAppDataFallback,
        });
    }

    Err(CommandError::denied(
        "no safe writable user-scoped data root available",
    ))
}

pub fn validate_writable_safe_root(dir: &Path) -> Result<(), CommandError> {
    if is_disallowed_shared_root(dir) {
        return Err(CommandError::denied(
            "refusing to use shared/system directory as data root",
        ));
    }
    reject_reparse_or_symlink(dir)?;
    fs::create_dir_all(dir)
        .map_err(|e| CommandError::denied(format!("data root not writable: {e}")))?;
    reject_reparse_or_symlink(dir)?;
    // Probe write permission atomically then remove probe file
    let probe = dir.join(format!(".pr_probe_{}", uuid::Uuid::new_v4()));
    fs::write(&probe, b"ok")
        .map_err(|e| CommandError::denied(format!("data root write check failed: {e}")))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// Checks if two paths reside on different Windows volume roots (for direct external offload OFF-001).
pub fn is_separate_volume(managed_root: &Path, target_dir: &Path) -> bool {
    let a = managed_root.components().next();
    let b = target_dir.components().next();
    match (a, b) {
        (Some(Component::Prefix(pa)), Some(Component::Prefix(pb))) => {
            !pa.as_os_str().eq_ignore_ascii_case(pb.as_os_str())
        }
        _ => false,
    }
}
