//! Bounded dynamic multi-root router and `file://` root URI parser for stdio MCP (`2025-06-18`).
//!
//! Enforces fail-closed confinement:
//! - Explicit `--root <DIR>` pins the server to a single root and rejects any `arguments.root`
//!   outside that root with JSON-RPC `-32602`.
//! - Dynamic mode (no `--root`, e.g. IDE spawning in `$HOME`) always exposes enabled tool schemas
//!   and resolves per-call roots strictly through `<data_dir>/roots.json` + `MyelumConfig` policy.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use myelum_core::MyelumConfig;

use crate::app::{AppDispatcher, Capabilities, SystemClock};
use crate::contract::{DomainError, ErrorCode};
use crate::store::{ProjectPaths, resolve_data_dir, resolve_registered_root};

/// Maximum concurrently open per-root dispatchers retained in the LRU cache.
pub const MAX_CACHED_DISPATCHERS: usize = 4;

/// Maximum client-advertised workspace roots retained from MCP `initialize` or `roots/list`.
pub const MAX_MCP_CLIENT_ROOTS: usize = 64;

/// Failure returned when resolving the target dispatcher for an MCP `tools/call`.
pub enum RouteError {
    /// JSON-RPC `-32602` invalid params (e.g. caller passed a root outside a pinned server root).
    InvalidParams(String),
    /// Structured Engram domain error envelope (`unregistered_root`, policy error, etc.).
    Domain(DomainError),
}

/// Dynamic or pinned MCP workspace router with a bounded LRU dispatcher cache.
pub struct McpRouter {
    pinned_root: Option<PathBuf>,
    startup_cwd: PathBuf,
    init_roots: Vec<PathBuf>,
    client_roots: Vec<PathBuf>,
    caps: Capabilities,
    dispatchers: Vec<(PathBuf, AppDispatcher)>,
}

impl McpRouter {
    /// Creates a router pinned to one explicit `--root` directory (bound or awaiting init).
    #[must_use]
    pub fn pinned(
        pinned_root: PathBuf,
        caps: Capabilities,
        initial: Option<AppDispatcher>,
    ) -> Self {
        let canon = fs::canonicalize(&pinned_root).unwrap_or(pinned_root);
        let mut dispatchers = Vec::new();
        if let Some(d) = initial {
            dispatchers.push((canon.clone(), d));
        }
        Self {
            pinned_root: Some(canon.clone()),
            startup_cwd: canon,
            init_roots: Vec::new(),
            client_roots: Vec::new(),
            caps,
            dispatchers,
        }
    }

    /// Creates a dynamic multi-root router (no explicit `--root` flag).
    #[must_use]
    pub fn dynamic(
        startup_cwd: PathBuf,
        caps: Capabilities,
        initial: Option<(PathBuf, AppDispatcher)>,
    ) -> Self {
        let mut dispatchers = Vec::new();
        if let Some(pair) = initial {
            dispatchers.push(pair);
        }
        Self {
            pinned_root: None,
            startup_cwd,
            init_roots: Vec::new(),
            client_roots: Vec::new(),
            caps,
            dispatchers,
        }
    }

    /// Capabilities configured at MCP server launch.
    #[must_use]
    pub const fn capabilities(&self) -> Capabilities {
        self.caps
    }

    /// True when the server was started without `--root` and can route across registered workspaces.
    #[must_use]
    pub const fn is_dynamic(&self) -> bool {
        self.pinned_root.is_none()
    }

    /// True when at least one startup dispatcher is already bound.
    #[must_use]
    pub fn has_bound_startup(&self) -> bool {
        !self.dispatchers.is_empty()
    }

    /// Records workspace roots received from MCP `initialize` (`workspaceFolders` / `rootUri`).
    ///
    /// Preserved as a fallback if a subsequent `roots/list` reply returns empty.
    pub fn set_init_roots(&mut self, mut roots: Vec<PathBuf>) {
        roots.truncate(MAX_MCP_CLIENT_ROOTS);
        self.init_roots = roots;
    }

    /// Replaces the client-advertised workspace roots received from MCP `roots/list`.
    pub fn set_client_roots(&mut self, mut roots: Vec<PathBuf>) {
        roots.truncate(MAX_MCP_CLIENT_ROOTS);
        self.client_roots = roots;
    }

    fn active_client_roots(&self) -> &[PathBuf] {
        if !self.client_roots.is_empty() {
            &self.client_roots
        } else {
            &self.init_roots
        }
    }

    /// True when client-advertised roots resolve unambiguously to one registered workspace.
    #[must_use]
    pub fn has_resolved_client_root(&self) -> bool {
        if self.active_client_roots().is_empty() {
            return false;
        }
        let Ok(data_dir) = resolve_data_dir() else {
            return false;
        };
        matches!(self.resolve_from_client_roots(&data_dir), Some(Ok(_)))
    }

    /// Resolves and opens (or reuses from LRU cache) the dispatcher for one `tools/call`.
    pub fn resolve_dispatcher(
        &mut self,
        explicit_root: Option<&str>,
        abs_path_hint: Option<&str>,
    ) -> Result<&mut AppDispatcher, RouteError> {
        let paths = self.resolve_project_paths(explicit_root, abs_path_hint)?;
        let root_key = paths.root_path.clone();

        if let Some(pos) = self.dispatchers.iter().position(|(p, _)| p == &root_key) {
            let entry = self.dispatchers.remove(pos);
            self.dispatchers.push(entry);
            return self.dispatchers.last_mut().map(|(_, d)| d).ok_or_else(|| {
                RouteError::Domain(DomainError::new(
                    ErrorCode::InternalError,
                    "dispatcher cache lookup failed",
                ))
            });
        }

        // Enforce MyelumConfig trust/policy on every dynamically bound root before opening SQLite.
        if let Err(msg) = MyelumConfig::load_for_root(None, &root_key, Some(&root_key)) {
            return Err(RouteError::Domain(DomainError::new(
                ErrorCode::InvalidInput,
                format!("project policy rejected root: {msg}"),
            )));
        }

        let dispatcher = AppDispatcher::open(paths, self.caps, Arc::new(SystemClock))
            .map_err(RouteError::Domain)?;
        if self.dispatchers.len() >= MAX_CACHED_DISPATCHERS {
            self.dispatchers.remove(0);
        }
        self.dispatchers.push((root_key, dispatcher));
        self.dispatchers.last_mut().map(|(_, d)| d).ok_or_else(|| {
            RouteError::Domain(DomainError::new(
                ErrorCode::InternalError,
                "dispatcher cache insert failed",
            ))
        })
    }

    fn resolve_project_paths(
        &self,
        explicit_root: Option<&str>,
        abs_path_hint: Option<&str>,
    ) -> Result<ProjectPaths, RouteError> {
        let data_dir = resolve_data_dir().map_err(RouteError::Domain)?;
        if let Some(pinned) = &self.pinned_root {
            check_pinned_root(pinned, explicit_root)?;
            return resolve_registered_root(&data_dir, pinned).map_err(RouteError::Domain);
        }

        // Priority (a): explicit `arguments.root` (strict, never falls back if unregistered).
        if let Some(req_root) = explicit_root {
            return resolve_registered_root(&data_dir, Path::new(req_root))
                .map_err(RouteError::Domain);
        }

        // Priority (b): absolute path inside `arguments.args.path`.
        if let Some(abs_path) = abs_path_hint {
            let p = Path::new(abs_path);
            let target = p
                .parent()
                .filter(|par| !par.as_os_str().is_empty())
                .unwrap_or(p);
            if let Ok(found) = resolve_registered_root(&data_dir, target) {
                return Ok(found);
            }
        }

        // Priority (c): unique registered root in MCP `roots/list`.
        if let Some(res) = self.resolve_from_client_roots(&data_dir) {
            return res;
        }

        // Priority (d): startup `cwd`.
        if let Ok(found) = resolve_registered_root(&data_dir, &self.startup_cwd) {
            return Ok(found);
        }

        Err(RouteError::Domain(DomainError::new(
            ErrorCode::UnregisteredRoot,
            "no registered engram root matched; pass \"root\": \"/path/to/repo\" or run `engram init --root <REPO_DIR>`",
        )))
    }

    fn resolve_from_client_roots(
        &self,
        data_dir: &Path,
    ) -> Option<Result<ProjectPaths, RouteError>> {
        let roots = self.active_client_roots();
        if roots.is_empty() {
            return None;
        }
        let mut matches: Vec<ProjectPaths> = Vec::new();
        let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
        for cand in roots {
            if let Ok(paths) = resolve_registered_root(data_dir, cand)
                && seen.insert(paths.root_path.clone())
            {
                matches.push(paths);
            }
        }
        match matches.len() {
            0 => None,
            1 => matches.into_iter().next().map(Ok),
            _ => Some(Err(RouteError::Domain(DomainError::new(
                ErrorCode::UnregisteredRoot,
                "multiple registered workspace roots active; pass \"root\": \"/path/to/repo\" in tool arguments",
            )))),
        }
    }
}

fn check_pinned_root(pinned: &Path, explicit_root: Option<&str>) -> Result<(), RouteError> {
    let Some(req_root) = explicit_root else {
        return Ok(());
    };
    let ok = fs::canonicalize(req_root).is_ok_and(|c| c.starts_with(pinned));
    if ok {
        Ok(())
    } else {
        Err(RouteError::InvalidParams(
            "Invalid params: server is pinned to a single root".to_owned(),
        ))
    }
}

/// Parses a `file://` URI from MCP `initialize` or `roots/list` into a local filesystem `PathBuf`.
#[must_use]
pub fn parse_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = if let Some(local) = rest.strip_prefix("localhost/") {
        format!("/{local}")
    } else if rest.starts_with('/') {
        rest.to_owned()
    } else {
        return None;
    };
    let decoded = percent_decode_utf8(&path_part)?;
    if decoded.is_empty() || decoded.contains('\0') {
        return None;
    }
    #[cfg(windows)]
    let normalized = {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
        {
            &decoded[1..]
        } else {
            decoded.as_str()
        }
    };
    #[cfg(not(windows))]
    let normalized = decoded.as_str();
    Some(PathBuf::from(normalized))
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test for file URI parsing")]
mod tests {
    use super::*;

    #[test]
    fn parses_file_uris_and_rejects_non_file_or_nul() {
        assert_eq!(
            parse_file_uri("file:///workspace/repos/myelum"),
            Some(PathBuf::from("/workspace/repos/myelum"))
        );
        assert_eq!(
            parse_file_uri("file:///tmp/my%20project"),
            Some(PathBuf::from("/tmp/my project"))
        );
        assert_eq!(
            parse_file_uri("file://localhost/tmp/repo"),
            Some(PathBuf::from("/tmp/repo"))
        );
        assert!(parse_file_uri("https://example.com/repo").is_none());
        assert!(parse_file_uri("file:///tmp/bad%00path").is_none());
    }

    #[test]
    fn client_roots_are_capped_at_64_and_empty_roots_list_preserves_init_roots() {
        let mut router = McpRouter::dynamic(PathBuf::from("/tmp"), Capabilities::read_only(), None);
        let many: Vec<PathBuf> = (0..100)
            .map(|i| PathBuf::from(format!("/repo/{i}")))
            .collect();
        router.set_init_roots(many.clone());
        assert_eq!(router.active_client_roots().len(), MAX_MCP_CLIENT_ROOTS);
        assert_eq!(router.active_client_roots()[0], PathBuf::from("/repo/0"));

        // Empty roots/list reply preserves initialize roots as fallback.
        router.set_client_roots(Vec::new());
        assert_eq!(router.active_client_roots().len(), MAX_MCP_CLIENT_ROOTS);
        assert_eq!(router.active_client_roots()[0], PathBuf::from("/repo/0"));

        // Non-empty roots/list overrides init roots and enforces the 64-root cap.
        router.set_client_roots(many);
        assert_eq!(router.active_client_roots().len(), MAX_MCP_CLIENT_ROOTS);
    }
}
