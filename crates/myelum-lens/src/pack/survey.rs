use super::elide::{FoldAux, LineIndex, Survey};
use super::fold::{FileMode, FoldCtx, Lang, Parsed, parse_source_for_lang, render_parsed};
use std::{cell::RefCell, collections::BTreeSet, io, path::Path, time::Instant};

/// Survey already screened UTF-8 in memory with the packer's AST fold pass.
/// The path selects the grammar only. No path is opened by this function.
pub fn declaration_names(path: &str, src: &str, deadline: Instant) -> io::Result<BTreeSet<String>> {
    let lang = Lang::from_path(Path::new(path));
    let parsed = parse_source_for_lang(path, lang, src, deadline)?;
    if !parsed.has_tree() {
        return Ok(BTreeSet::new());
    }
    survey_names(path, src, &LineIndex::new(src), &parsed, deadline)
}

pub(super) fn survey_names(
    path: &str,
    src: &str,
    lines: &LineIndex,
    parsed: &Parsed,
    deadline: Instant,
) -> io::Result<BTreeSet<String>> {
    let empty = BTreeSet::new();
    let survey = RefCell::new(Survey::default());
    let mut aux = FoldAux::new(lines, &empty);
    aux.survey = Some(&survey);
    let ctx = FoldCtx {
        src,
        display_path: path,
        mode: FileMode::FoldAll,
        deadline,
        aux: &aux,
    };
    render_parsed(parsed, ctx)?;
    Ok(survey.into_inner().decls)
}
