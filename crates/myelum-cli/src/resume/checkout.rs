//! Only recall may borrow a linked worktree's main ledger. Reads of HEAD and
//! tracked evidence always stay on the active checkout, without a shared index.
use engram::{
    app::AppDispatcher,
    contract::EvidenceFreshness,
    source::{
        git::{GitWorktreeInfo, inspect_git_worktree, read_git_head_hex},
        paths::RootHandle,
        verify_worktree_evidence,
    },
    store::path_fs_identity,
    transport::cli_ops::resolve_bound_paths,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use super::Result;

pub(super) struct Checkout {
    root: RootHandle,
    git: GitWorktreeInfo,
}

impl Checkout {
    pub(super) fn current_git_head(&self) -> Option<String> {
        read_git_head_hex(self.root.path())
    }

    pub(super) fn is_git_repo(&self) -> bool {
        self.git.git_dir.is_some()
    }

    pub(super) fn root_path(&self) -> &Path {
        self.root.path()
    }

    pub(super) fn verify_evidence(&self, path: &str, blob: &str) -> EvidenceFreshness {
        verify_worktree_evidence(&self.root, &self.git, path, blob)
    }
}

fn linked_main(root: &Path) -> Option<PathBuf> {
    let info = inspect_git_worktree(root);
    let common = info.common_dir?;
    let admin = info.git_dir?;
    if common.file_name()? != ".git" || admin.parent()? != common.join("worktrees") {
        return None;
    }
    let marker = root.join(".git");
    if !marker.symlink_metadata().ok()?.is_file() {
        return None;
    }
    // A one-way .git pointer does not establish membership. The main repository
    // must independently point back at this exact checkout.
    let link = crate::guard_antibodies::read_bounded_utf8(&admin.join("gitdir"), 8192)?;
    let back = admin.join(link.trim_end_matches(['\r', '\n']));
    if back.canonicalize().ok()? != marker {
        return None;
    }
    let main = common.parent()?;
    if inspect_git_worktree(main).git_dir.as_ref() != Some(&common) {
        return None;
    }
    Some(main.to_owned())
}

pub(super) fn open(require_root: bool) -> Result<(AppDispatcher, Checkout)> {
    const UNAVAILABLE: &str = "registered memory unavailable";
    const ROOT: &str = "run at a registered project root or its linked worktree root";
    let cwd = crate::brief::active_cwd()
        .and_then(|p| p.canonicalize())
        .map_err(|_| UNAVAILABLE)?;
    let (paths, live) = match resolve_bound_paths(Some(&cwd)) {
        Ok(paths) if !require_root || paths.root_path == cwd => (paths.clone(), paths.root_path),
        Err(err) if err.code == engram::contract::ErrorCode::UnregisteredRoot => {
            // A stale local binding must not silently fall back to another ledger.
            let data = engram::store::resolve_data_dir().map_err(|_| UNAVAILABLE)?;
            let registry = engram::store::load_root_registry(&data).map_err(|_| UNAVAILABLE)?;
            if registry
                .roots
                .contains_key(cwd.to_str().ok_or(UNAVAILABLE)?)
            {
                return Err(UNAVAILABLE.into());
            }
            let main = linked_main(&cwd).ok_or(if require_root { ROOT } else { UNAVAILABLE })?;
            let paths = resolve_bound_paths(Some(&main)).map_err(|_| UNAVAILABLE)?;
            if paths.root_path != main {
                return Err(ROOT.into());
            }
            (paths, cwd)
        }
        _ if require_root => return Err(ROOT.into()),
        _ => return Err(UNAVAILABLE.into()),
    };
    let id = path_fs_identity(&live).map_err(|_| UNAVAILABLE)?;
    let root = RootHandle::open(live, &id).map_err(|_| UNAVAILABLE)?;
    let git = inspect_git_worktree(root.path());
    let db = AppDispatcher::open_strict_read_only_gated(paths, Arc::new(engram::app::SystemClock))
        .map_err(|_| UNAVAILABLE)?;
    Ok((db, Checkout { root, git }))
}
