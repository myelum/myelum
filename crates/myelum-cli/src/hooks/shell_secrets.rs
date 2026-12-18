//! Secret-path policy entry points and quote-preserving argument/redirection helpers for
//! `hooks::shell_guard`. Delegates tool-specific option/script parsing to
//! `hooks::shell_secrets_tools`, glob/expansion matching to `hooks::shell_glob`, and inline
//! script scanning to `hooks::shell_secrets_inline`.

use std::borrow::Cow;

use crate::hooks::shell_glob::{raw_can_expand_multiword, raw_word_can_match_secret};
use crate::hooks::shell_opts::GlobOpts;
use crate::hooks::shell_parse::{InputRedir, basename};
use crate::hooks::shell_secrets_inline::mentions_secret_inline;
use crate::hooks::shell_secrets_tools::{interpreter_reads_secret, pattern_first_reads_secret};

const SECRET_FILE_BINS: &[&str] = &[
    "cat", "less", "more", "head", "tail", "bat", "nl", "od", "xxd", "hexdump", "strings",
    "base64", "cut", "sort", "uniq",
];

const SECRET_PATTERN_FIRST_BINS: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "gawk", "mawk", "nawk", "jq", "yq",
];

const SECRET_INTERPRETER_BINS: &[&str] = &[
    "python", "python3", "perl", "ruby", "node", "nodejs", "bun", "deno", "php",
];

pub(crate) struct CmdArgs<'a> {
    pub(crate) bin: &'a str,
    pub(crate) args: &'a [String],
    raw: &'a [String],
    unexp: &'a [bool],
    pub(crate) opts: GlobOpts,
}

impl<'a> CmdArgs<'a> {
    pub(crate) fn raw_at(&self, i: usize) -> &'a str {
        self.raw
            .get(i)
            .map_or_else(|| self.args[i].as_str(), String::as_str)
    }

    pub(crate) fn unexp_at(&self, i: usize) -> bool {
        self.unexp.get(i).copied().unwrap_or(false)
    }

    pub(crate) fn secret_at(&self, i: usize) -> bool {
        self.args
            .get(i)
            .is_some_and(|a| secret_token_matches(a, self.raw_at(i), self.unexp_at(i), self.opts))
    }

    pub(crate) fn multiword_secret_at(&self, i: usize) -> bool {
        self.args.get(i).is_some_and(|a| {
            let raw = self.raw_at(i);
            let unexp = self.unexp_at(i);
            raw_can_expand_multiword(raw, unexp, self.opts)
                && secret_token_matches(a, raw, unexp, self.opts)
        })
    }

    pub(crate) fn inline_code_at(&self, i: usize) -> bool {
        self.unexp_at(i)
            || self
                .args
                .get(i)
                .is_some_and(|code| mentions_secret_inline(self.bin, code))
    }
}

pub(crate) fn is_secret_path(arg: &str) -> bool {
    let base = basename(arg);
    if base == "auth.json" || base == ".env" {
        return true;
    }
    if let Some(suffix) = base.strip_prefix(".env.") {
        return !matches!(suffix, "example" | "sample" | "template");
    }
    false
}

pub(crate) fn any_secret_input_redir(input_redirs: &[InputRedir], opts: GlobOpts) -> bool {
    input_redirs
        .iter()
        .any(|r| secret_token_matches(&r.path, &r.raw, r.unexpanded_brace, opts))
}

pub(crate) fn is_secret_read_cmd(
    bin: &str,
    args: &[String],
    raw_args: &[String],
    unexpanded_braces: &[bool],
    input_redirs: &[InputRedir],
    opts: GlobOpts,
) -> bool {
    if any_secret_input_redir(input_redirs, opts) {
        return true;
    }
    let ca = CmdArgs {
        bin,
        args,
        raw: raw_args,
        unexp: unexpanded_braces,
        opts,
    };
    if SECRET_FILE_BINS.contains(&bin) {
        return file_bin_reads_secret(bin, &ca);
    }
    if SECRET_PATTERN_FIRST_BINS.contains(&bin) {
        return pattern_first_reads_secret(bin, &ca);
    }
    SECRET_INTERPRETER_BINS.contains(&bin) && interpreter_reads_secret(bin, &ca)
}

pub(crate) fn raw_suffix_after_decoded_len<'a>(
    arg: &str,
    raw: &'a str,
    decoded_len: usize,
) -> Option<Cow<'a, str>> {
    if let Some(pfx) = arg.get(..decoded_len)
        && let Some(rest) = raw.strip_prefix(pfx)
    {
        return Some(Cow::Borrowed(rest));
    }
    let bytes = raw.as_bytes();
    let (mut i, mut decoded, mut in_sq, mut in_dq) = (0usize, 0usize, false, false);
    while i < bytes.len() && decoded < decoded_len {
        match bytes[i] {
            b'\'' if !in_dq => {
                in_sq = !in_sq;
                i += 1;
            }
            b'"' if !in_sq => {
                in_dq = !in_dq;
                i += 1;
            }
            b'\\' if !in_sq && i + 1 < bytes.len() => {
                if bytes[i + 1] != b'\n' {
                    decoded += 1;
                }
                i += 2;
            }
            b'$' | b'`' if !in_sq => return None,
            _ => {
                let step = raw[i..].chars().next().map_or(1, char::len_utf8);
                decoded += step;
                i += step;
            }
        }
    }
    if decoded != decoded_len {
        return None;
    }
    if in_sq && bytes.get(i) == Some(&b'\'') {
        i += 1;
        in_sq = false;
    } else if in_dq && bytes.get(i) == Some(&b'"') {
        i += 1;
        in_dq = false;
    }
    let rest = raw.get(i..)?;
    if in_sq {
        Some(Cow::Owned(format!("'{rest}")))
    } else if in_dq {
        Some(Cow::Owned(format!("\"{rest}")))
    } else {
        Some(Cow::Borrowed(rest))
    }
}

pub(crate) fn attached_file_matches(ca: &CmdArgs<'_>, i: usize, pfx_len: usize) -> bool {
    let a = ca.args[i].as_str();
    let rest = &a[pfx_len..];
    match raw_suffix_after_decoded_len(a, ca.raw_at(i), pfx_len) {
        Some(rraw) => secret_token_matches(rest, rraw.as_ref(), ca.unexp_at(i), ca.opts),
        None => true,
    }
}

pub(crate) fn attached_val_or_kv_matches(ca: &CmdArgs<'_>, i: usize, pfx_len: usize) -> bool {
    if attached_file_matches(ca, i, pfx_len) {
        return true;
    }
    let rest = &ca.args[i][pfx_len..];
    rest.find('=')
        .is_some_and(|eq| attached_file_matches(ca, i, pfx_len + eq + 1))
}

pub(crate) fn val_or_kv_secret_at(ca: &CmdArgs<'_>, i: usize) -> bool {
    ca.args.get(i).is_some_and(|a| {
        ca.secret_at(i)
            || a.find('=')
                .is_some_and(|eq| attached_file_matches(ca, i, eq + 1))
    })
}

fn check_file_bin_short_flag(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize) {
    let (target_flags, other_val_flags): (&[u8], &[u8]) = match bin {
        "hexdump" => (b"f", b"ens"),
        "less" => (b"kT", b"pPoOt"),
        _ => return (ca.multiword_secret_at(i), 1),
    };
    let bytes = ca.args[i].as_bytes();
    for (j, &b) in bytes.iter().enumerate().skip(1) {
        let attached = j + 1 < bytes.len();
        if target_flags.contains(&b) {
            return if attached {
                (attached_file_matches(ca, i, j + 1), 1)
            } else {
                (ca.secret_at(i + 1), 2)
            };
        }
        if other_val_flags.contains(&b) {
            return if attached {
                (ca.multiword_secret_at(i), 1)
            } else {
                (
                    ca.multiword_secret_at(i) || ca.multiword_secret_at(i + 1),
                    2,
                )
            };
        }
    }
    (ca.multiword_secret_at(i), 1)
}

fn is_file_bin_nonfile_long_val(bin: &str, name: &str) -> bool {
    match bin {
        "less" => matches!(
            name,
            "--pattern" | "--prompt" | "--tag" | "--log-file" | "--LOG-FILE"
        ),
        "hexdump" => matches!(name, "--format" | "--length" | "--skip"),
        _ => false,
    }
}

fn check_file_bin_long_flag(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize) {
    let a = ca.args[i].as_str();
    if let Some(eq) = a.find('=') {
        if is_file_bin_nonfile_long_val(bin, &a[..eq]) {
            return (ca.multiword_secret_at(i), 1);
        }
        return (attached_file_matches(ca, i, eq + 1), 1);
    }
    if is_file_bin_nonfile_long_val(bin, a) {
        return (
            ca.multiword_secret_at(i) || ca.multiword_secret_at(i + 1),
            2,
        );
    }
    if matches!(
        a,
        "--files0-from"
            | "--random-source"
            | "--format-file"
            | "--config-file"
            | "--lesskey-file"
            | "--lesskey-src"
            | "--tag-file"
    ) {
        return (ca.secret_at(i + 1), 2);
    }
    let next_dash_secret = ca
        .args
        .get(i + 1)
        .is_some_and(|next| next.starts_with('-') && next != "--" && ca.secret_at(i + 1));
    (ca.multiword_secret_at(i) || next_dash_secret, 1)
}

fn file_bin_reads_secret(bin: &str, ca: &CmdArgs<'_>) -> bool {
    let (mut i, mut after_sep) = (0usize, false);
    while i < ca.args.len() {
        let a = ca.args[i].as_str();
        if !after_sep && a == "--" && !ca.unexp_at(i) {
            after_sep = true;
            i += 1;
            continue;
        }
        if bin == "strings" && a.starts_with('@') && a.len() > 1 && attached_file_matches(ca, i, 1)
        {
            return true;
        }
        if !after_sep && a.starts_with('-') && a.len() > 1 {
            let (hit, step) = if a.starts_with("--") {
                check_file_bin_long_flag(bin, ca, i)
            } else {
                check_file_bin_short_flag(bin, ca, i)
            };
            if hit {
                return true;
            }
            i += step;
            continue;
        }
        if ca.secret_at(i) {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn secret_token_matches(
    arg: &str,
    raw: &str,
    unexpanded_brace: bool,
    opts: GlobOpts,
) -> bool {
    if is_secret_path(arg) {
        return true;
    }
    raw_word_can_match_secret(raw, unexpanded_brace, opts)
}
