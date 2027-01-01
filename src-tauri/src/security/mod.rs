//! Security module: main-window authorization, scoped tokens, path safety, ACL checks, and redaction.
//! Requirements: SEC-001..SEC-020, AUTH-001, CMD-001, PORT-002.

pub mod acl;
pub mod guards;
pub mod redaction;
