//! Streaming `git diff` hunk chunker, postimage Rust seeding, and cross-split lookahead state machine.

use std::collections::HashSet;

use crate::guard_diff_header::decode_git_header_path_strict;
use crate::guard_lexer::{RustLexState, is_test_path};
use crate::hooks::edit_git_lookahead::{
    PendingLookahead, RustLookaheadQueue, format_bridge_chunk, mask_deferred_rust_line,
};
use crate::hooks::edit_git_overlap::{
    DiffHeaders, HunkOverlapWindow, mask_deferred_body_lines, parse_hunk_starts,
};
use crate::hooks::edit_git_postimage::{PlusHeader, RustPostimageSeeder, parse_plus_header};
use crate::hooks::edit_git_split::SplitSegment;

const MAX_GIT_CHUNK_BYTES: usize = 512 * 1024;
const ERR_UNSCREENED_BINARY: &str = "unscreened binary git diff entry cannot be verified";

fn is_unscreened_binary_marker(line: &str) -> bool {
    (line.starts_with("Binary files ") && line.ends_with(" differ")) || line == "GIT binary patch"
}

#[derive(Default)]
pub(crate) struct GitDiffChunker {
    hdrs: DiffHeaders,
    pub(crate) is_rust: bool,
    skip_file: bool,
    minus_excluded: bool,
    need_seed: bool,
    file_seed_error: Option<&'static str>,
    pub(crate) first_seed_error: Option<&'static str>,
    pub(crate) in_hunk: bool,
    need_overlap_prefix: bool,
    old_start: usize,
    new_start: usize,
    old_cnt: usize,
    new_cnt: usize,
    cur_old: usize,
    cur_new: usize,
    body: String,
    chunk_rust_state: Option<RustLexState>,
    pub(crate) cur_rust_state: RustLexState,
    overlap: HunkOverlapWindow,
    lookahead_queue: RustLookaheadQueue,
}

impl GitDiffChunker {
    pub(crate) fn push_line<T>(
        &mut self,
        line: &str,
        seeder: &mut RustPostimageSeeder<'_>,
        excluded: Option<&HashSet<String>>,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        if line.starts_with("diff --git ") {
            if let Some(hit) = self.finish_all(emit) {
                return Some(hit);
            }
            let saved = self.first_seed_error;
            *self = Self::default();
            self.first_seed_error = saved;
            self.hdrs.diff.push_str(line);
            seeder.reset_file(None);
            return None;
        }
        if self.skip_file {
            return None;
        }
        if !self.in_hunk && self.capture_file_header(line, seeder, excluded) {
            return None;
        }
        if line.starts_with("@@ -")
            && let Some((os, ns)) = parse_hunk_starts(line)
        {
            return self.handle_hunk_header(os, ns, seeder, emit);
        }
        if !self.in_hunk {
            if is_unscreened_binary_marker(line) {
                self.first_seed_error.get_or_insert(ERR_UNSCREENED_BINARY);
            }
            return None;
        }
        let first = line.as_bytes().first().copied();
        if !matches!(first, Some(b' ' | b'+' | b'-')) {
            return None;
        }
        if self.need_overlap_prefix {
            self.seed_body_from_overlap();
        }
        let is_post = match first {
            Some(b' ') => {
                (self.old_cnt, self.new_cnt) = (self.old_cnt + 1, self.new_cnt + 1);
                (self.cur_old, self.cur_new) = (self.cur_old + 1, self.cur_new + 1);
                self.record_postimage_line(&line[1..], false);
                true
            }
            Some(b'+') => {
                (self.new_cnt, self.cur_new) = (self.new_cnt + 1, self.cur_new + 1);
                self.record_postimage_line(&line[1..], true);
                true
            }
            Some(b'-') => {
                (self.old_cnt, self.cur_old) = (self.old_cnt + 1, self.cur_old + 1);
                false
            }
            _ => return None,
        };
        if is_post && self.is_rust && !self.lookahead_queue.is_empty() {
            let ready = self
                .lookahead_queue
                .feed_following(self.overlap.last_recent_summary());
            if let Some(hit) = self.hdrs.emit_lookaheads(&ready, emit) {
                return Some(hit);
            }
        }
        self.body.push_str(line);
        self.body.push('\n');
        (self.body.len() >= MAX_GIT_CHUNK_BYTES)
            .then(|| self.flush_and_continue(emit))
            .flatten()
    }

    fn capture_file_header(
        &mut self,
        line: &str,
        seeder: &mut RustPostimageSeeder<'_>,
        excluded: Option<&HashSet<String>>,
    ) -> bool {
        if line.starts_with("--- ") {
            self.hdrs.minus.replace_range(.., line);
            self.minus_excluded = excluded.is_some_and(|set| {
                line.strip_prefix("--- ")
                    .and_then(|rest| decode_git_header_path_strict(rest).ok().flatten())
                    .is_some_and(|rel| set.contains(rel.as_ref()))
            });
            return true;
        }
        if !line.starts_with("+++ ") {
            return false;
        }
        self.hdrs.plus.replace_range(.., line);
        self.file_seed_error = None;
        match parse_plus_header(line) {
            PlusHeader::DevNull => {
                self.skip_file = self.minus_excluded;
                (self.is_rust, self.need_seed) = (false, false);
                seeder.reset_file(None);
            }
            PlusHeader::Path(rel) => {
                if excluded.is_some_and(|set| set.contains(&rel)) {
                    self.skip_file = true;
                    (self.is_rust, self.need_seed) = (false, false);
                    seeder.reset_file(None);
                    return true;
                }
                self.is_rust = rel.ends_with(".rs");
                self.need_seed = self.is_rust && !is_test_path(&rel);
                seeder.reset_file(self.need_seed.then_some(rel.as_str()));
            }
            PlusHeader::Invalid(reason) => {
                (self.is_rust, self.need_seed) = (false, false);
                self.file_seed_error = Some(reason);
                self.first_seed_error.get_or_insert(reason);
                seeder.reset_file(None);
            }
        }
        true
    }

    fn handle_hunk_header<T>(
        &mut self,
        os: usize,
        ns: usize,
        seeder: &mut RustPostimageSeeder<'_>,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        if let Some(hit) = self.finish_all(emit) {
            return Some(hit);
        }
        if let Some(reason) = self.file_seed_error {
            self.first_seed_error.get_or_insert(reason);
            self.in_hunk = false;
            return None;
        }
        let seeded = if self.need_seed {
            match seeder.seed_for_hunk(ns) {
                Ok(st) => st,
                Err(reason) => {
                    self.first_seed_error.get_or_insert(reason);
                    self.in_hunk = false;
                    return None;
                }
            }
        } else {
            RustLexState::default()
        };
        self.in_hunk = true;
        self.need_overlap_prefix = false;
        (self.old_start, self.new_start, self.cur_old, self.cur_new) = (os, ns, os, ns);
        self.chunk_rust_state = self.is_rust.then_some(seeded);
        self.cur_rust_state = seeded;
        self.overlap.clear();
        None
    }

    pub(crate) fn push_split_segment<T>(
        &mut self,
        seg: SplitSegment,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        let first = seg.line.as_bytes().first().copied();
        if self.skip_file || !self.in_hunk || !matches!(first, Some(b' ' | b'+' | b'-')) {
            return None;
        }
        if self.is_rust {
            if let Some(hit) = self.push_rust_split(first, &seg, emit) {
                return Some(hit);
            }
        } else {
            if self.need_overlap_prefix {
                self.seed_body_from_overlap();
            }
            self.append_split_body(first, &seg.line, true);
            if self.body.len() >= MAX_GIT_CHUNK_BYTES
                && let Some(hit) = self.flush_and_continue(emit)
            {
                return Some(hit);
            }
        }
        if !seg.bridge_lines.is_empty() && !self.hdrs.plus.is_empty() {
            let lno = self.cur_new.saturating_sub(1).max(1);
            let chunk = format_bridge_chunk(&self.hdrs.block(), lno, &seg.bridge_lines);
            return emit(&chunk, Some(RustLexState::default()));
        }
        None
    }

    fn push_rust_split<T>(
        &mut self,
        first: Option<u8>,
        seg: &SplitSegment,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        if seg.is_first {
            let masks = self
                .overlap
                .queue_recent_triggers(&mut self.lookahead_queue);
            mask_deferred_body_lines(&mut self.body, self.new_start, &masks);
        }
        if !self.body.is_empty() {
            if let Some(hit) = self.flush(emit) {
                return Some(hit);
            }
            (self.old_start, self.new_start) = (self.cur_old.max(1), self.cur_new.max(1));
        }
        let seg_line = mask_deferred_rust_line(&seg.line);
        self.chunk_rust_state = seg.seg_start_rust.or(Some(self.cur_rust_state));
        self.append_split_body(first, seg_line.as_ref(), seg.is_final);
        if let Some(hit) = self.flush(emit) {
            return Some(hit);
        }
        if !seg.is_final {
            return None;
        }
        if matches!(first, Some(b' ' | b'+')) {
            if let Some(hit) = self.advance_split_lookahead(seg, emit) {
                return Some(hit);
            }
            let start_state = self.cur_rust_state;
            let end_state = seg.final_rust.unwrap_or(start_state);
            let split_lno = self.cur_new.saturating_sub(1).max(1);
            let summary = seg.lookahead.as_ref().map_or("", |h| h.summary.as_str());
            self.overlap
                .record_rust_split(split_lno, summary, start_state, end_state);
            self.cur_rust_state = end_state;
        }
        self.need_overlap_prefix = true;
        (self.old_start, self.new_start) = (self.cur_old.max(1), self.cur_new.max(1));
        self.chunk_rust_state = Some(self.cur_rust_state);
        None
    }

    fn advance_split_lookahead<T>(
        &mut self,
        seg: &SplitSegment,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        let summary = seg.lookahead.as_ref().map_or("", |h| h.summary.as_str());
        if !self.lookahead_queue.is_empty() {
            let ready = self.lookahead_queue.feed_following(summary);
            if let Some(hit) = self.hdrs.emit_lookaheads(&ready, emit) {
                return Some(hit);
            }
        }
        let hint = seg.lookahead.as_ref()?;
        if !hint.needs_eval {
            return None;
        }
        let entry = PendingLookahead {
            line_no: self.cur_new.saturating_sub(1).max(1),
            summary_line: hint.summary.clone(),
            prefix_ctx: self.overlap.recent_prefix(),
            following: Vec::with_capacity(hint.forward_lines.min(36)),
            remaining: hint.forward_lines,
        };
        if entry.remaining == 0 {
            self.hdrs.emit_lookaheads(&[entry], emit)
        } else {
            self.lookahead_queue.push(entry);
            None
        }
    }

    fn append_split_body(&mut self, first: Option<u8>, line: &str, advance_cursor: bool) {
        let step = usize::from(advance_cursor);
        match first {
            Some(b' ') => {
                (self.old_cnt, self.new_cnt) = (self.old_cnt + 1, self.new_cnt + 1);
                (self.cur_old, self.cur_new) = (self.cur_old + step, self.cur_new + step);
            }
            Some(b'+') => (self.new_cnt, self.cur_new) = (self.new_cnt + 1, self.cur_new + step),
            Some(b'-') => (self.old_cnt, self.cur_old) = (self.old_cnt + 1, self.cur_old + step),
            _ => return,
        }
        self.body.push_str(line);
        self.body.push('\n');
    }

    fn record_postimage_line(&mut self, content: &str, is_added: bool) {
        let before = self.cur_rust_state;
        if self.is_rust {
            let (in_test, code) = self.cur_rust_state.advance_line_stripped(content);
            let lno = self.cur_new.saturating_sub(1).max(1);
            self.overlap.record_rust_normal(
                lno,
                content,
                code.as_ref(),
                before,
                is_added && !in_test,
            );
        } else {
            self.overlap.record_non_rust(content, before);
        }
    }

    fn seed_body_from_overlap(&mut self) {
        self.need_overlap_prefix = false;
        let ov = self.overlap.len();
        self.old_start = self.cur_old.saturating_sub(ov).max(1);
        self.new_start = self.cur_new.saturating_sub(ov).max(1);
        let cur = self.cur_rust_state;
        self.chunk_rust_state = self
            .is_rust
            .then(|| self.overlap.first_rust_state().unwrap_or(cur));
        let n = self.overlap.write_as_context(&mut self.body);
        (self.old_cnt, self.new_cnt) = (self.old_cnt + n, self.new_cnt + n);
    }

    fn flush_and_continue<T>(
        &mut self,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        let hit = self.flush(emit);
        if hit.is_none() {
            self.need_overlap_prefix = true;
        }
        hit
    }

    pub(crate) fn finish_all<T>(
        &mut self,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        self.flush(emit).or_else(|| {
            let pending = self.lookahead_queue.drain_all();
            self.hdrs.emit_lookaheads(&pending, emit)
        })
    }

    fn flush<T>(
        &mut self,
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        if self.body.is_empty() || (self.old_cnt == 0 && self.new_cnt == 0) {
            (self.old_cnt, self.new_cnt) = (0, 0);
            self.body.clear();
            return None;
        }
        let chunk = self.hdrs.format_hunk(
            self.old_start,
            self.old_cnt,
            self.new_start,
            self.new_cnt,
            &self.body,
        );
        (self.old_cnt, self.new_cnt) = (0, 0);
        self.body.clear();
        emit(&chunk, self.chunk_rust_state)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::hooks::edit_git_postimage::PostimageSource;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn feed_diff(
        repo: &Path,
        source: PostimageSource,
        diff: &str,
    ) -> (Vec<String>, Option<&'static str>) {
        let mut chunker = GitDiffChunker::default();
        let mut seeder = RustPostimageSeeder::new(repo, source);
        let mut chunks = Vec::new();
        let mut emit = |c: &str, _rst: Option<RustLexState>| -> Option<()> {
            chunks.push(c.to_owned());
            None
        };
        for line in diff.lines() {
            let _ = chunker.push_line(line, &mut seeder, None, &mut emit);
        }
        let _ = chunker.finish_all(&mut emit);
        (chunks, chunker.first_seed_error)
    }

    #[test]
    fn unreadable_and_symlink_and_missing_postimages_propagate_seed_error_without_false_chunks() {
        let td = TempDir::new().expect("tempdir");
        let repo = td.path();
        assert!(
            std::process::Command::new("git")
                .current_dir(repo)
                .args(["init", "-q"])
                .status()
                .expect("git init")
                .success()
        );
        fs::create_dir_all(repo.join("src")).unwrap();

        let diff_missing = "\
diff --git a/src/missing.rs b/src/missing.rs
--- a/src/missing.rs
+++ b/src/missing.rs
@@ -120,1 +120,2 @@
     fn t() {}
+    let _ = Some(1).unwrap();
diff --git a/z.sh b/z.sh
--- a/z.sh
+++ b/z.sh
@@ -1,0 +1,1 @@
+echo ok
";
        let (chunks, err) = feed_diff(repo, PostimageSource::Worktree, diff_missing);
        assert_eq!(err, Some("cannot read Rust postimage to seed hunk context"));
        assert_eq!(
            chunks.len(),
            1,
            "unseeded Rust hunk must not emit bogus default-state chunk, while later file still screens"
        );
        assert!(chunks[0].contains("+++ b/z.sh"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unrd = repo.join("src/unreadable.rs");
            fs::write(&unrd, "// line\n".repeat(150)).unwrap();
            fs::set_permissions(&unrd, fs::Permissions::from_mode(0o000)).unwrap();
            let diff_unrd = "\
diff --git a/src/unreadable.rs b/src/unreadable.rs
--- a/src/unreadable.rs
+++ b/src/unreadable.rs
@@ -120,1 +120,2 @@
 // line
+let _ = Some(1).unwrap();
";
            let (c2, err2) = feed_diff(repo, PostimageSource::Worktree, diff_unrd);
            fs::set_permissions(&unrd, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                err2,
                Some("cannot read Rust postimage to seed hunk context")
            );
            assert!(c2.is_empty());

            let real = repo.join("src/real.rs");
            fs::write(&real, "// line\n".repeat(150)).unwrap();
            let sym = repo.join("src/sym.rs");
            std::os::unix::fs::symlink(&real, &sym).unwrap();
            let diff_sym = "\
diff --git a/src/sym.rs b/src/sym.rs
--- a/src/sym.rs
+++ b/src/sym.rs
@@ -120,1 +120,2 @@
 // line
+let _ = Some(1).unwrap();
";
            let (c3, err3) = feed_diff(repo, PostimageSource::Worktree, diff_sym);
            assert_eq!(
                err3,
                Some("cannot read Rust postimage to seed hunk context")
            );
            assert!(c3.is_empty());
        }

        // Index source in non-git dir fails `git cat-file blob` cleanly and propagates error.
        let (c4, err4) = feed_diff(repo, PostimageSource::Index, diff_missing);
        assert_eq!(
            err4,
            Some("cannot read Rust postimage to seed hunk context")
        );
        assert_eq!(c4.len(), 1);
    }

    #[test]
    fn binary_diff_markers_record_unscreened_binary_error() {
        let td = TempDir::new().expect("tempdir");
        let bin_diff = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
Binary files a/src/lib.rs and b/src/lib.rs differ
";
        let (chunks, err) = feed_diff(td.path(), PostimageSource::Worktree, bin_diff);
        assert!(chunks.is_empty());
        assert_eq!(err, Some(ERR_UNSCREENED_BINARY));

        let patch_diff = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
GIT binary patch
literal 4
LcmZQz0000100001
";
        let (chunks2, err2) = feed_diff(td.path(), PostimageSource::Worktree, patch_diff);
        assert!(chunks2.is_empty());
        assert_eq!(err2, Some(ERR_UNSCREENED_BINARY));
    }
}
