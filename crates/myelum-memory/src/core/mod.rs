//! Pure domain state transitions: zero SQL, filesystem, harness names, or system clock access.

pub mod activity;
pub mod boot;
mod boot_pack;
pub mod boot_rank;
pub mod brief;
pub mod heat;
pub mod ident;
pub mod impact_blast;
pub mod impact_gates;
mod impact_lines;
pub mod ledger;
pub mod ledger_request;
pub mod markdown;
pub mod matching;
pub mod predicate;
pub mod preflight_diff;
mod preflight_matchers;
pub mod query;
pub mod resume;
pub mod task_brief;
pub mod telemetry;
pub mod telemetry_outcomes;
pub mod tickets;
