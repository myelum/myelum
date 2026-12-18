//! Shell control-flow, compound-group, and pipeline/background scope resolution for
//! `hooks::shell_parse`.

use crate::hooks::shell_commits::{
    is_cdpath_var_name, is_dangerous_env_name, is_git_override_env_name, is_path_var_name,
};
use crate::hooks::shell_env::InlineShellSpec;
use crate::hooks::shell_opts::is_cd_mode_builtin;
use crate::hooks::shell_parse::{RawSegment, ShellToken, basename};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ListOp {
    #[default]
    Start,
    Seq,
    And,
    Or,
    Pipe,
    Background,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeOp {
    /// Enter an isolated subshell (`(...)`, non-last pipeline stage, background `&`, or inline
    /// `$(...)` when `None`). Side effects inside are discarded on exit.
    EnterSubshell(Option<ListOp>),
    /// Enter an inline shell (`sh -c` / `bash -lc`) inheriting the launching command's
    /// `env -C` directory, inline Git/CDPATH/PATH overrides, explicit shell flags, and
    /// startup-profile loading behavior.
    EnterInlineShell(InlineShellSpec),
    /// Exit an isolated subshell.
    ExitSubshell,
    /// Enter an in-shell brace group `{ ... }`.
    EnterBrace(ListOp),
    /// Exit an in-shell brace group `{ ... }`, applying its `ok`/`fail` outcomes to parent.
    ExitBrace { negated: bool },
    /// Enter a compound control block (`if`/`while`/`until`/`for`/`case`) or last pipeline stage.
    EnterControl {
        op: ListOp,
        in_loop: bool,
        in_case: bool,
    },
    /// Transition from condition to body (`then` in `if`/`elif`, or `do` in `while`/`until`/`for`).
    ThenControl { is_loop: bool },
    /// Branch boundary (`elif`/`else`) inside `if`: accumulate prior branch and resume condition-fail state.
    BranchControl,
    /// Exit a control block, merging all branch outcomes, condition-fail state, and pre-block state.
    ExitControl { negated: bool },
    /// Mark active scope as having a Git env override (e.g. `for GIT_INDEX_FILE in ...`).
    MarkGitEnvOverride,
    /// Mark active scope as having an active `CDPATH` mutation (e.g. `for CDPATH in ...`).
    MarkCdpath,
    /// Mark active scope as having an active `PATH`/`path` mutation (e.g. `for PATH in ...`).
    MarkPathOverride,
    /// Mark active scope directory as unknown (e.g. loop/case containing unscoped `cd`/`pushd`/`popd`).
    MarkUnknownDir,
    /// Mark active scope as potentially either logical or physical `cd` mode (e.g. loop/case with `set -P`).
    MarkBothCdModes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Brace,
    If,
    Loop,
    Case,
}

struct OpenBlock {
    kind: BlockKind,
    open_seg: usize,
    insert_pos: usize,
    open_op: ListOp,
    negated: bool,
    paren_depth: usize,
}

struct ScopeWalk {
    stack: Vec<OpenBlock>,
    paren_depth: usize,
    ambiguity: Option<&'static str>,
}

fn keyword_str(tok: &ShellToken) -> Option<&str> {
    (!tok.quoted_or_escaped && !tok.dynamic).then_some(tok.text.as_str())
}

/// Annotate `segs` with exact [`ScopeOp`] transitions for subshells `(...)`, compound blocks
/// (`{ ... }`, `if/elif/else/fi`, `while/until/for/do/done`, `case/esac`), pipelines (`|`),
/// background jobs (`&`), and `!` negation.
pub(crate) fn annotate_compound_scopes(segs: &mut [RawSegment]) -> Option<&'static str> {
    let mut walk = ScopeWalk {
        stack: Vec::new(),
        paren_depth: 0,
        ambiguity: None,
    };
    for idx in 0..segs.len() {
        let orig_op = segs[idx].op_before;
        let op_consumed = push_paren_opens(&mut segs[idx], orig_op, &mut walk);
        let (opened_block, closed_block) =
            consume_leading_keywords(segs, idx, orig_op, op_consumed, &mut walk);
        if op_consumed {
            segs[idx].op_before = ListOp::Start;
        }
        annotate_simple_stage(&mut segs[idx], opened_block, closed_block);
        for _ in 0..segs[idx].paren_closes_after {
            segs[idx].scopes_after.push(ScopeOp::ExitSubshell);
            walk.paren_depth = walk.paren_depth.saturating_sub(1);
        }
    }
    if !walk.stack.is_empty() {
        walk.ambiguity
            .get_or_insert("unclosed compound shell block");
    }
    walk.ambiguity
}

fn push_paren_opens(seg: &mut RawSegment, orig_op: ListOp, walk: &mut ScopeWalk) -> bool {
    let mut consumed = false;
    for p in 0..seg.paren_opens_before {
        let enter_op = if p == 0 { orig_op } else { ListOp::Start };
        seg.scopes_before
            .push(ScopeOp::EnterSubshell(Some(enter_op)));
        walk.paren_depth += 1;
        consumed = true;
    }
    consumed
}

fn consume_leading_keywords(
    segs: &mut [RawSegment],
    idx: usize,
    orig_op: ListOp,
    op_consumed: bool,
    walk: &mut ScopeWalk,
) -> (bool, bool) {
    let mut opened_block = false;
    let mut closed_block = false;
    let mut cleared_semi_kw = false;
    let mut pending_neg = false;
    let mut k = 0usize;
    let len = segs[idx].tokens.len();

    while k < len {
        let Some(kw) = keyword_str(&segs[idx].tokens[k]) else {
            break;
        };
        match kw {
            "!" => pending_neg = !pending_neg,
            "then" => {
                push_then_control(&mut segs[idx], false, walk);
                cleared_semi_kw = true;
            }
            "do" => {
                push_then_control(&mut segs[idx], true, walk);
                cleared_semi_kw = true;
            }
            "elif" | "else" => {
                push_if_branch(&mut segs[idx], walk);
                cleared_semi_kw = true;
            }
            "{" | "if" | "while" | "until" | "for" | "select" | "case" => {
                let is_var_loop = matches!(kw, "for" | "select");
                let is_header_block = matches!(kw, "for" | "select" | "case");
                let blk_op = if op_consumed || opened_block {
                    ListOp::Start
                } else {
                    orig_op
                };
                open_compound_block(&segs[idx], idx, kw, blk_op, pending_neg, walk);
                pending_neg = false;
                opened_block = true;
                if is_var_loop {
                    inspect_for_loop_var(&mut segs[idx], k + 1, walk);
                }
                if is_header_block {
                    k = len;
                    break;
                }
            }
            "}" | "fi" | "done" | "esac" => {
                let want = match kw {
                    "}" => BlockKind::Brace,
                    "fi" => BlockKind::If,
                    "done" => BlockKind::Loop,
                    _ => BlockKind::Case,
                };
                closed_block |= try_close_compound(segs, idx, want, walk);
            }
            _ => break,
        }
        k += 1;
    }
    if k > 0 {
        segs[idx].tokens.drain(0..k);
    }
    if cleared_semi_kw {
        segs[idx].after_semi = false;
    }
    if pending_neg {
        segs[idx].negated = !segs[idx].negated;
    }
    (opened_block, closed_block)
}

fn push_then_control(seg: &mut RawSegment, is_loop: bool, walk: &ScopeWalk) {
    let want = if is_loop {
        BlockKind::Loop
    } else {
        BlockKind::If
    };
    if walk.stack.last().is_some_and(|b| b.kind == want) {
        seg.scopes_before.push(ScopeOp::ThenControl { is_loop });
    }
}

fn inspect_for_loop_var(seg: &mut RawSegment, var_idx: usize, walk: &mut ScopeWalk) {
    let Some(var) = seg.tokens.get(var_idx) else {
        return;
    };
    if is_dangerous_env_name(&var.text) {
        walk.ambiguity
            .get_or_insert("for-loop overwrites startup/hook environment variable");
    }
    if is_git_override_env_name(&var.text) {
        seg.scopes_after.push(ScopeOp::MarkGitEnvOverride);
    }
    if is_cdpath_var_name(&var.text) {
        seg.scopes_after.push(ScopeOp::MarkCdpath);
    }
    if is_path_var_name(&var.text) {
        seg.scopes_after.push(ScopeOp::MarkPathOverride);
    }
}

fn push_if_branch(seg: &mut RawSegment, walk: &ScopeWalk) {
    if walk.stack.last().is_some_and(|b| b.kind == BlockKind::If) {
        seg.scopes_before.push(ScopeOp::BranchControl);
    }
}

fn open_compound_block(
    seg: &RawSegment,
    idx: usize,
    kw: &str,
    open_op: ListOp,
    negated: bool,
    walk: &mut ScopeWalk,
) {
    let kind = match kw {
        "{" => BlockKind::Brace,
        "if" => BlockKind::If,
        "case" => BlockKind::Case,
        _ => BlockKind::Loop,
    };
    walk.stack.push(OpenBlock {
        kind,
        open_seg: idx,
        insert_pos: seg.scopes_before.len(),
        open_op,
        negated,
        paren_depth: walk.paren_depth,
    });
}

fn try_close_compound(
    segs: &mut [RawSegment],
    idx: usize,
    want: BlockKind,
    walk: &mut ScopeWalk,
) -> bool {
    let matches_top = walk
        .stack
        .last()
        .is_some_and(|t| t.kind == want && t.paren_depth == walk.paren_depth);
    if !matches_top {
        walk.ambiguity
            .get_or_insert("unbalanced compound shell block");
        return false;
    }
    if let Some(blk) = walk.stack.pop() {
        close_compound_block(segs, idx, &blk);
    }
    true
}

fn annotate_simple_stage(seg: &mut RawSegment, opened_block: bool, closed_block: bool) {
    if closed_block || seg.paren_closes_after > 0 {
        return;
    }
    if matches!(seg.op_after, ListOp::Pipe | ListOp::Background) {
        let enter_op = seg.op_before;
        seg.scopes_before
            .push(ScopeOp::EnterSubshell(Some(enter_op)));
        seg.op_before = ListOp::Start;
        seg.scopes_after.push(ScopeOp::ExitSubshell);
    } else if !opened_block && seg.op_before == ListOp::Pipe {
        seg.scopes_before.push(ScopeOp::EnterControl {
            op: ListOp::Pipe,
            in_loop: false,
            in_case: false,
        });
        seg.op_before = ListOp::Start;
        seg.scopes_after
            .push(ScopeOp::ExitControl { negated: false });
    }
}

fn block_has_unscoped_head<F: Fn(&str) -> bool>(
    segs: &[RawSegment],
    start: usize,
    end: usize,
    pred: F,
) -> bool {
    let mut rel_paren = 0usize;
    for seg in &segs[start..=end] {
        rel_paren = rel_paren.saturating_add(usize::from(seg.paren_opens_before));
        if rel_paren == 0 && seg.tokens.iter().any(|t| pred(basename(&t.text))) {
            return true;
        }
        rel_paren = rel_paren.saturating_sub(usize::from(seg.paren_closes_after));
    }
    false
}

fn close_compound_block(segs: &mut [RawSegment], close_idx: usize, blk: &OpenBlock) {
    let close_op = segs[close_idx].op_after;
    let is_isolated = matches!(close_op, ListOp::Pipe | ListOp::Background);
    let is_last_pipe = !is_isolated && blk.open_op == ListOp::Pipe;
    let open_pos = blk.insert_pos.min(segs[blk.open_seg].scopes_before.len());
    let mutates_dir = matches!(blk.kind, BlockKind::Loop | BlockKind::Case)
        && block_has_unscoped_head(segs, blk.open_seg, close_idx, |h| {
            matches!(h, "cd" | "pushd" | "popd")
        });
    let mutates_cd_mode = matches!(blk.kind, BlockKind::Loop | BlockKind::Case)
        && block_has_unscoped_head(segs, blk.open_seg, close_idx, is_cd_mode_builtin);

    for op in &mut segs[blk.open_seg].scopes_before[open_pos..] {
        if let ScopeOp::EnterSubshell(Some(inner_op)) = op {
            *inner_op = ListOp::Start;
        }
    }
    let (enter, exit) = if is_isolated {
        (
            ScopeOp::EnterSubshell(Some(blk.open_op)),
            ScopeOp::ExitSubshell,
        )
    } else if !is_last_pipe && blk.kind == BlockKind::Brace {
        (
            ScopeOp::EnterBrace(blk.open_op),
            ScopeOp::ExitBrace {
                negated: blk.negated,
            },
        )
    } else {
        (
            ScopeOp::EnterControl {
                op: blk.open_op,
                in_loop: blk.kind == BlockKind::Loop,
                in_case: blk.kind == BlockKind::Case,
            },
            ScopeOp::ExitControl {
                negated: blk.negated,
            },
        )
    };
    let mut next_pos = open_pos;
    segs[blk.open_seg].scopes_before.insert(next_pos, enter);
    next_pos += 1;
    if mutates_dir {
        segs[blk.open_seg]
            .scopes_before
            .insert(next_pos, ScopeOp::MarkUnknownDir);
        next_pos += 1;
    }
    if mutates_cd_mode {
        segs[blk.open_seg]
            .scopes_before
            .insert(next_pos, ScopeOp::MarkBothCdModes);
    }
    segs[blk.open_seg].op_before = ListOp::Start;
    segs[close_idx].scopes_after.push(exit);
}
