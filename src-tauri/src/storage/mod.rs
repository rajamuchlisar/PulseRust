//! Storage layer: catalog SQLite, per-session SQLite, quota/retention accounting,
//! SHA-256 archives, redacted exports, direct external offload, sandboxed import,
//! manual backup/restore, and redacted rotating diagnostic logs.

pub mod archive;
pub mod catalog;
pub mod quota;
pub mod session_db;
