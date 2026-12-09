//! Pure domain state transitions: zero SQL, filesystem, harness names, or system clock access.

pub mod boot;
mod boot_pack;
pub mod boot_rank;
pub mod heat;
pub mod ident;
pub mod impact_blast;
pub mod impact_gates;
mod impact_lines;
pub mod ledger;
pub mod ledger_request;
pub mod matching;
pub mod query;
