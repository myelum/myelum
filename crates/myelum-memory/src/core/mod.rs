//! Pure domain state transitions: zero SQL, filesystem, harness names, or system clock access.

pub mod boot;
mod boot_pack;
mod boot_pack_bpe;
pub mod boot_rank;
pub mod boot_scope;
pub mod freshness;
pub mod heat;
pub mod ident;
pub mod impact_blast;
mod impact_cochange;
pub mod impact_fault;
pub mod impact_fusion;
pub mod impact_gates;
mod impact_graph;
pub mod impact_heat;
pub mod impact_lines;
pub mod impact_tests_cfg;
pub mod ledger;
pub mod ledger_request;
pub mod matching;
pub mod query;
