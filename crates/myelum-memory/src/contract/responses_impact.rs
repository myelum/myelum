//! Additive v1.8 wire response payloads for `engram impact --blast` (D923).

use serde::{Deserialize, Serialize};

const fn is_false(b: &bool) -> bool {
    !*b
}

/// File line-budget status against project size caps (`softLimit = 450`, `hardLimit = 600`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineBudgetStatus {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "WATCH")]
    Watch,
    #[serde(rename = "SPLIT_REQUIRED")]
    SplitRequired,
}

/// Deterministic line-budget measurement for one target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactLineBudget {
    pub total_lines: usize,
    pub product_lines: usize,
    pub soft_limit: usize,
    pub hard_limit: usize,
    pub headroom_to_hard: i64,
    pub status: LineBudgetStatus,
}

/// Freshness of the read-only L2 `cache.db` for a target file during `impact --blast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactCacheStatus {
    Fresh,
    Stale,
    Missing,
}

/// One public or top-level symbol declared in a target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactSymbol {
    pub name: String,
    pub kind: String,
    pub line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
}

/// One cross-file caller call site referencing a symbol declared in the target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactCaller {
    pub path: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    pub line: u32,
    #[serde(skip_serializing_if = "is_false")]
    pub is_test: bool,
}

/// One historically co-changed sibling file from bounded `git log` history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactCoChange {
    pub path: String,
    pub commits: u32,
    #[serde(skip_serializing_if = "is_false")]
    pub is_test: bool,
}

/// Severity of one deterministic pre-flight gate recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactGateSeverity {
    Required,
    Warning,
    Blocker,
}

/// One deterministic pre-flight verification gate computed from path, ecosystem, and repo signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactGate {
    pub id: String,
    pub severity: ImpactGateSeverity,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}
