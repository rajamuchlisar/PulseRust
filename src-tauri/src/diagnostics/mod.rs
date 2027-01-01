//! Offline deterministic incident detection, correlation, root-cause separation,
//! and metric statistics. Operates strictly on saved/imported dataset data only —
//! NEVER invokes Windows collectors or network APIs.
//! Requirements: INC-001..030, COR-001, RCA-001..003, DIA-001, ANA-001..002, TML-001, DATA-002.

pub mod rules;
