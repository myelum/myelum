//! Control-flow-aware directory, `cd` mode, and environment scope interpreter for
//! `hooks::edit_git_commits`.

use std::path::{Path, PathBuf};

pub(crate) use crate::hooks::shell_env::{InlineShellSpec, LastCmdEnv, ScopeEnvFlags};
use crate::hooks::shell_opts::{CdModeSet, lexical_normalize, resolve_step};
use crate::hooks::shell_parse::InheritedShellEnv;
use crate::hooks::shell_scope::{ListOp, ScopeOp};

const MAX_CANDIDATE_DIRS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirSet {
    pub(crate) dirs: Vec<PathBuf>,
    pub(crate) unknown: bool,
}

impl DirSet {
    pub(crate) fn from_cwds(logical: &Path, canonical: &Path) -> Self {
        let mut dirs = Vec::new();
        for p in [logical, canonical] {
            if p.as_os_str().is_empty() {
                continue;
            }
            let norm = lexical_normalize(p);
            if !dirs.contains(&norm) {
                dirs.push(norm);
            }
        }
        if dirs.is_empty() {
            dirs.push(PathBuf::new());
        }
        Self {
            dirs,
            unknown: false,
        }
    }

    fn empty() -> Self {
        Self {
            dirs: Vec::new(),
            unknown: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.dirs.is_empty() && !self.unknown
    }

    pub(crate) fn union_from(&mut self, other: &Self) {
        self.unknown |= other.unknown;
        for d in &other.dirs {
            if self.dirs.contains(d) {
                continue;
            }
            if self.dirs.len() < MAX_CANDIDATE_DIRS {
                self.dirs.push(d.clone());
            } else {
                self.unknown = true;
            }
        }
    }

    pub(crate) fn apply_path(
        &self,
        path: &str,
        is_dynamic: bool,
        in_loop: bool,
        physical: bool,
    ) -> Self {
        if is_dynamic || path == "-" || path.is_empty() {
            return self.with_unknown();
        }
        if Path::new(path).is_absolute() {
            return Self {
                dirs: vec![resolve_step(None, path, physical)],
                unknown: false,
            };
        }
        let mut out = Self {
            dirs: Vec::with_capacity(self.dirs.len()),
            unknown: self.unknown || in_loop,
        };
        for d in &self.dirs {
            let next = resolve_step(Some(d), path, physical);
            if !out.dirs.contains(&next) {
                out.dirs.push(next);
            }
        }
        if in_loop {
            out.union_from(self);
        }
        out
    }

    pub(crate) fn mark_unknown(&mut self) {
        self.unknown = true;
    }

    pub(crate) fn with_unknown(&self) -> Self {
        Self {
            dirs: self.dirs.clone(),
            unknown: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlowState {
    pub(crate) dirs: DirSet,
    pub(crate) cd_mode: CdModeSet,
}

impl FlowState {
    fn new(dirs: DirSet, cd_mode: CdModeSet) -> Self {
        Self { dirs, cd_mode }
    }

    fn empty() -> Self {
        Self::new(DirSet::empty(), CdModeSet::EMPTY)
    }

    fn is_empty(&self) -> bool {
        self.dirs.is_empty() && self.cd_mode.is_empty()
    }

    fn union_from(&mut self, other: &Self) {
        self.dirs.union_from(&other.dirs);
        self.cd_mode.merge(other.cd_mode);
    }

    pub(crate) fn with_dirs(&self, dirs: DirSet) -> Self {
        Self::new(dirs, self.cd_mode)
    }

    pub(crate) fn with_mode(&self, cd_mode: CdModeSet) -> Self {
        Self::new(self.dirs.clone(), cd_mode)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Root,
    Subshell(Option<ListOp>),
    Brace(ListOp),
    Control(ListOp),
}

#[derive(Clone)]
pub(crate) struct ScopeFrame {
    kind: FrameKind,
    entry: FlowState,
    cond_fail: FlowState,
    ok: FlowState,
    fail: FlowState,
    pub(crate) last_cur: FlowState,
    pub(crate) last_cmd_dirs: DirSet,
    branch_union: FlowState,
    pub(crate) in_loop: bool,
    pub(crate) in_case: bool,
    pub(crate) env: ScopeEnvFlags,
    pub(crate) last_cmd_env: LastCmdEnv,
}

impl ScopeFrame {
    fn from_state(
        kind: FrameKind,
        entry: FlowState,
        env: ScopeEnvFlags,
        in_loop: bool,
        in_case: bool,
    ) -> Self {
        let dirs = entry.dirs.clone();
        Self {
            kind,
            entry: entry.clone(),
            cond_fail: entry.clone(),
            ok: entry.clone(),
            fail: FlowState::empty(),
            last_cur: entry,
            last_cmd_dirs: dirs,
            branch_union: FlowState::empty(),
            in_loop,
            in_case,
            env,
            last_cmd_env: env.as_last_cmd(),
        }
    }

    pub(crate) fn root(logical_cwd: &Path, canonical_cwd: &Path, inh: InheritedShellEnv) -> Self {
        let init_mode = if inh.physical_cd {
            CdModeSet::BOTH
        } else {
            CdModeSet::LOGICAL
        };
        let initial = FlowState::new(DirSet::from_cwds(logical_cwd, canonical_cwd), init_mode);
        Self::from_state(
            FrameKind::Root,
            initial,
            ScopeEnvFlags::from_inherited(inh),
            false,
            false,
        )
    }

    fn child(&self, kind: FrameKind, entry: FlowState, in_loop: bool, in_case: bool) -> Self {
        Self::from_state(
            kind,
            entry,
            self.env,
            self.in_loop || in_loop,
            self.in_case || in_case,
        )
    }

    pub(crate) fn entry_for(&self, op: ListOp) -> FlowState {
        match op {
            ListOp::Start | ListOp::And | ListOp::Pipe => self.ok.clone(),
            ListOp::Seq | ListOp::Background => {
                let mut s = self.ok.clone();
                s.union_from(&self.fail);
                s
            }
            ListOp::Or if self.fail.is_empty() => self.ok.clone(),
            ListOp::Or => self.fail.clone(),
        }
    }

    pub(crate) fn apply_cmd_result(
        &mut self,
        op: ListOp,
        succ: FlowState,
        fail: FlowState,
        negated: bool,
    ) {
        let (eff_succ, eff_fail) = if negated { (fail, succ) } else { (succ, fail) };
        match op {
            ListOp::Start | ListOp::Seq | ListOp::Background => {
                self.ok = eff_succ;
                self.fail = eff_fail;
            }
            ListOp::And | ListOp::Pipe => {
                self.ok = eff_succ;
                self.fail.union_from(&eff_fail);
            }
            ListOp::Or => {
                self.ok.union_from(&eff_succ);
                self.fail = eff_fail;
            }
        }
    }
    pub(crate) fn mark_opaque(&mut self) {
        self.env.mark_opaque();
        self.map_active_states(|st| {
            st.dirs.mark_unknown();
            st.cd_mode = CdModeSet::BOTH;
        });
    }

    fn map_active_states(&mut self, mut f: impl FnMut(&mut FlowState)) {
        for st in [
            &mut self.entry,
            &mut self.cond_fail,
            &mut self.ok,
            &mut self.last_cur,
        ] {
            f(st);
        }
    }
}

pub(crate) fn apply_scope_op(stack: &mut Vec<ScopeFrame>, op: ScopeOp) {
    match op {
        ScopeOp::ExitSubshell => {
            if stack.len() > 1
                && let Some(child) = stack.pop()
                && let FrameKind::Subshell(Some(lop)) = child.kind
                && let Some(parent) = stack.last_mut()
            {
                parent.last_cur = child.entry.clone();
                parent.apply_cmd_result(lop, child.entry.clone(), child.entry, false);
            }
            return;
        }
        ScopeOp::ExitBrace { negated } => return exit_scoped_frame(stack, true, negated),
        ScopeOp::ExitControl { negated } => return exit_scoped_frame(stack, false, negated),
        ScopeOp::EnterInlineShell(spec) => return enter_inline_shell(stack, spec),
        _ => {}
    }
    let Some(top) = stack.last_mut() else {
        return;
    };
    match op {
        ScopeOp::EnterSubshell(opt_op) => {
            let entry = opt_op.map_or_else(|| top.last_cur.clone(), |lop| top.entry_for(lop));
            let frame =
                ScopeFrame::from_state(FrameKind::Subshell(opt_op), entry, top.env, false, false);
            stack.push(frame);
        }
        ScopeOp::EnterBrace(lop) => {
            let frame = top.child(FrameKind::Brace(lop), top.entry_for(lop), false, false);
            stack.push(frame);
        }
        ScopeOp::EnterControl {
            op: lop,
            in_loop,
            in_case,
        } => {
            let frame = top.child(
                FrameKind::Control(lop),
                top.entry_for(lop),
                in_loop,
                in_case,
            );
            stack.push(frame);
        }
        ScopeOp::ThenControl { is_loop } => apply_then_control(top, is_loop),
        ScopeOp::BranchControl => {
            top.branch_union.union_from(&top.ok);
            top.branch_union.union_from(&top.fail);
            top.ok = top.cond_fail.clone();
            top.fail = FlowState::empty();
            top.last_cur = top.cond_fail.clone();
        }
        ScopeOp::MarkGitEnvOverride => top.env.git_override = true,
        ScopeOp::MarkCdpath => top.env.cdpath = true,
        ScopeOp::MarkPathOverride => top.env.path_override = true,
        ScopeOp::MarkUnknownDir => top.map_active_states(|st| st.dirs.mark_unknown()),
        ScopeOp::MarkBothCdModes => top.map_active_states(|st| st.cd_mode = CdModeSet::BOTH),
        ScopeOp::ExitSubshell
        | ScopeOp::ExitBrace { .. }
        | ScopeOp::ExitControl { .. }
        | ScopeOp::EnterInlineShell(_) => {}
    }
}

fn enter_inline_shell(stack: &mut Vec<ScopeFrame>, spec: InlineShellSpec) {
    let Some(top) = stack.last() else {
        return;
    };
    let (env, child_mode, profile_taint) =
        top.env
            .for_inline_shell(top.last_cmd_env, top.last_cur.cd_mode.physical, spec);
    let mut dirs = top.last_cmd_dirs.clone();
    if profile_taint {
        dirs.mark_unknown();
    }
    let entry = FlowState::new(dirs, child_mode);
    stack.push(ScopeFrame::from_state(
        FrameKind::Subshell(None),
        entry,
        env,
        false,
        false,
    ));
}

fn apply_then_control(top: &mut ScopeFrame, is_loop: bool) {
    let cond_fail = if top.fail.is_empty() {
        top.ok.clone()
    } else {
        top.fail.clone()
    };
    if is_loop {
        top.cond_fail.union_from(&top.ok);
        top.cond_fail.union_from(&cond_fail);
        let mut body_entry = top.ok.clone();
        body_entry.union_from(&cond_fail);
        top.ok = body_entry.clone();
        top.fail = FlowState::empty();
        top.last_cur = body_entry;
        return;
    }
    let then_entry = if top.ok.is_empty() {
        top.fail.clone()
    } else {
        top.ok.clone()
    };
    top.cond_fail = cond_fail;
    top.ok = then_entry.clone();
    top.fail = FlowState::empty();
    top.last_cur = then_entry;
}

fn exit_scoped_frame(stack: &mut Vec<ScopeFrame>, is_brace: bool, negated: bool) {
    if stack.len() <= 1 {
        return;
    }
    let Some(child) = stack.pop() else {
        return;
    };
    let child_env = child.env;
    let lop = match child.kind {
        FrameKind::Brace(op) | FrameKind::Control(op) => op,
        _ => ListOp::Seq,
    };
    let (succ, fail) = if is_brace {
        let succ = if child.ok.is_empty() {
            child.entry.clone()
        } else {
            child.ok
        };
        let fail = if child.fail.is_empty() {
            child.entry
        } else {
            child.fail
        };
        (succ, fail)
    } else {
        let mut merged = child.entry;
        merged.union_from(&child.cond_fail);
        merged.union_from(&child.branch_union);
        merged.union_from(&child.ok);
        merged.union_from(&child.fail);
        (merged.clone(), merged)
    };
    if let Some(parent) = stack.last_mut() {
        parent.env.merge_up(child_env);
        parent.last_cur = succ.clone();
        parent.apply_cmd_result(lop, succ, fail, negated);
    }
}
