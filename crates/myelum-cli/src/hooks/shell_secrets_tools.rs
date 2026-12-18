//! Option-cluster, attached-value, and script-argument secret screening for pattern-first
//! tools (`grep`/`rg`/`sed`/`awk`/`gawk`/`jq`/`yq`) and script interpreters
//! (`python`/`node`/`bun`/`deno`/`perl`/`ruby`/`php`), used by `hooks::shell_secrets`.

use std::borrow::Cow;

use crate::hooks::shell_secrets::{
    CmdArgs, attached_file_matches, attached_val_or_kv_matches, is_secret_path, val_or_kv_secret_at,
};
use crate::hooks::shell_secrets_escape::{decode_script_escapes, strip_odd_continuations};
use crate::hooks::shell_secrets_inline::mentions_secret_inline;

const GREP_LONG_VALUE_FLAGS: &str = "--glob --iglob --type --type-not --type-add --max-count \
--after-context --before-context --context --label --devices --directories --exclude \
--exclude-dir --include --binary-files --color --colour --encoding --threads --max-depth \
--max-filesize --replace --path-separator";

const FILTER_EQ_PREFIXES: &[&str] = &[
    "--exclude=",
    "--exclude-dir=",
    "--glob=",
    "--iglob=",
    "--regexp=",
    "--expression=",
    "--source=",
    "--label=",
];

fn is_awk_bin(bin: &str) -> bool {
    matches!(bin, "awk" | "gawk" | "mawk" | "nawk")
}

fn awk_kv_assign_secret(s: &str) -> bool {
    let Some((_, val)) = s.split_once('=') else {
        return false;
    };
    let stripped = strip_odd_continuations(val);
    let decoded = decode_script_escapes(&stripped);
    (matches!(stripped, Cow::Owned(_)) || matches!(decoded, Cow::Owned(_)))
        && is_secret_path(decoded.as_ref())
}

fn is_script_bearing_tool(bin: &str) -> bool {
    bin == "sed" || is_awk_bin(bin) || bin == "yq"
}

/// Catches GNU sed unspaced `r.env` / `1r.env` / `R.env` commands in addition to general
/// inline secret mentions (`r .env`, `e cat .env`, `getline < ".env"`, `load(".env")`).
fn tool_script_mentions_secret(bin: &str, script: &str) -> bool {
    if mentions_secret_inline(bin, script) {
        return true;
    }
    if bin != "sed" {
        return false;
    }
    let bytes = script.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = script[pos..].find(".env") {
        let idx = pos + rel;
        let after = &script[idx + 4..];
        let after_ok = after.is_empty() || b" \t\n\r;}.{".contains(&after.as_bytes()[0]);
        let r_prefix = idx > 0
            && matches!(bytes[idx - 1], b'r' | b'R')
            && (idx == 1 || !bytes[idx - 2].is_ascii_alphabetic());
        if r_prefix && after_ok {
            let safe_template = [".example", ".sample", ".template"].into_iter().any(|s| {
                after
                    .strip_prefix(s)
                    .is_some_and(|t| t.is_empty() || b" \t\n\r;}".contains(&t.as_bytes()[0]))
            });
            if !safe_template {
                return true;
            }
        }
        pos = idx + 4;
    }
    false
}

fn tool_script_at(bin: &str, ca: &CmdArgs<'_>, i: usize) -> bool {
    ca.unexp_at(i)
        || ca
            .args
            .get(i)
            .is_some_and(|s| tool_script_mentions_secret(bin, s))
}

fn file_opt_step(ca: &CmdArgs<'_>, i: usize, j: usize, attached: bool) -> (bool, usize) {
    if attached {
        (attached_file_matches(ca, i, j + 1), 1)
    } else {
        (ca.secret_at(i + 1), 2)
    }
}

fn multiword_opt_step(ca: &CmdArgs<'_>, i: usize, attached: bool) -> (bool, usize) {
    if attached {
        (ca.multiword_secret_at(i), 1)
    } else {
        (ca.multiword_secret_at(i + 1), 2)
    }
}

pub(crate) fn pattern_first_reads_secret(bin: &str, ca: &CmdArgs<'_>) -> bool {
    let (mut i, mut after_sep, mut saw_script) = (0usize, false, false);
    while i < ca.args.len() {
        let a = ca.args[i].as_str();
        if !after_sep && a == "--" && !ca.unexp_at(i) {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && a.starts_with('-') && a.len() > 1 {
            let (hit, step, sets_script) = check_pattern_flag(bin, ca, i);
            if hit {
                return true;
            }
            saw_script |= sets_script;
            i += step;
            continue;
        }
        if !saw_script {
            if bin == "yq" && matches!(a, "eval" | "eval-all" | "e" | "ea") {
                i += 1;
                continue;
            }
            saw_script = true;
            if ca.multiword_secret_at(i)
                || (is_script_bearing_tool(bin) && tool_script_at(bin, ca, i))
            {
                return true;
            }
        } else if ca.secret_at(i)
            || (is_awk_bin(bin) && (val_or_kv_secret_at(ca, i) || awk_kv_assign_secret(a)))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn is_long_value_flag(bin: &str, flag: &str) -> bool {
    match bin {
        "grep" | "egrep" | "fgrep" | "rg" | "ag" => GREP_LONG_VALUE_FLAGS
            .split_ascii_whitespace()
            .any(|f| f == flag),
        "awk" | "gawk" | "mawk" | "nawk" => flag == "--field-separator",
        "jq" => matches!(flag, "--library-path" | "--indent"),
        _ => false,
    }
}

fn check_pattern_long_flag(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize, bool) {
    let a = ca.args[i].as_str();
    if matches!(a, "--file" | "--from-file") || (is_awk_bin(bin) && a == "--exec") {
        return (ca.secret_at(i + 1), 2, true);
    }
    if matches!(a, "--exclude-from" | "--ignore-file")
        || (bin == "rg" && matches!(a, "--in" | "--in0"))
        || (bin == "ag" && a == "--path-to-ignore")
        || (is_awk_bin(bin) && matches!(a, "--include" | "--load"))
    {
        return (ca.secret_at(i + 1), 2, false);
    }
    if is_awk_bin(bin) && a == "--assign" {
        let hit = val_or_kv_secret_at(ca, i + 1)
            || ca.args.get(i + 1).is_some_and(|v| awk_kv_assign_secret(v));
        return (hit, 2, false);
    }
    if bin == "jq" && matches!(a, "--rawfile" | "--slurpfile" | "--argfile") {
        let hit = ca.multiword_secret_at(i + 1) || ca.secret_at(i + 2);
        return (hit, 3, false);
    }
    if bin == "jq" && matches!(a, "--arg" | "--argjson") {
        let hit = ca.multiword_secret_at(i + 1) || ca.multiword_secret_at(i + 2);
        return (hit, 3, false);
    }
    if matches!(a, "--regexp" | "--expression") || (is_awk_bin(bin) && a == "--source") {
        let hit = ca.multiword_secret_at(i + 1)
            || (is_script_bearing_tool(bin) && tool_script_at(bin, ca, i + 1));
        return (hit, 2, true);
    }
    if let Some(eq) = a.find('=') {
        let sets_script = a.starts_with("--file=")
            || a.starts_with("--from-file=")
            || a.starts_with("--regexp=")
            || a.starts_with("--expression=")
            || (is_awk_bin(bin) && (a.starts_with("--exec=") || a.starts_with("--source=")));
        if (a.starts_with("--expression=") || (is_awk_bin(bin) && a.starts_with("--source=")))
            && is_script_bearing_tool(bin)
        {
            let hit = ca.unexp_at(i)
                || tool_script_mentions_secret(bin, &a[eq + 1..])
                || ca.multiword_secret_at(i);
            return (hit, 1, true);
        }
        if is_awk_bin(bin) && a.starts_with("--assign=") {
            let hit =
                attached_val_or_kv_matches(ca, i, eq + 1) || awk_kv_assign_secret(&a[eq + 1..]);
            return (hit, 1, false);
        }
        if !FILTER_EQ_PREFIXES.iter().any(|p| a.starts_with(p)) {
            return (attached_val_or_kv_matches(ca, i, eq + 1), 1, sets_script);
        }
        return (ca.multiword_secret_at(i), 1, sets_script);
    }
    if is_long_value_flag(bin, a) {
        return (ca.multiword_secret_at(i + 1), 2, false);
    }
    (ca.multiword_secret_at(i), 1, false)
}

fn is_short_value_opt(bin: &str, b: u8) -> bool {
    match bin {
        "grep" | "egrep" | "fgrep" => b"ABCmdD".contains(&b),
        "rg" => b"ABCmgtTjMEr".contains(&b),
        "ag" => b"ABCmGg".contains(&b),
        "awk" | "gawk" | "mawk" | "nawk" => b"FW".contains(&b),
        "jq" => b == b'L',
        _ => false,
    }
}

fn script_opt_hit(bin: &str, ca: &CmdArgs<'_>, i: usize, j: usize, attached: bool) -> bool {
    if !is_script_bearing_tool(bin) {
        return false;
    }
    if attached {
        ca.unexp_at(i) || tool_script_mentions_secret(bin, &ca.args[i][j + 1..])
    } else {
        tool_script_at(bin, ca, i + 1)
    }
}

fn check_pattern_short_cluster(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize, bool) {
    let bytes = ca.args[i].as_bytes();
    let has_e_pattern =
        matches!(bin, "grep" | "egrep" | "fgrep" | "rg" | "ag" | "sed") || is_awk_bin(bin);
    for (j, &b) in bytes.iter().enumerate().skip(1) {
        let attached = j + 1 < bytes.len();
        if b == b'f' || (is_awk_bin(bin) && b == b'E') {
            let (hit, step) = file_opt_step(ca, i, j, attached);
            return (hit, step, true);
        }
        if (is_awk_bin(bin) && matches!(b, b'i' | b'l')) || (bin == "ag" && b == b'p') {
            let (hit, step) = file_opt_step(ca, i, j, attached);
            return (hit, step, false);
        }
        if is_awk_bin(bin) && b == b'v' {
            let hit = if attached {
                attached_val_or_kv_matches(ca, i, j + 1)
                    || awk_kv_assign_secret(&ca.args[i][j + 1..])
            } else {
                val_or_kv_secret_at(ca, i + 1)
                    || ca.args.get(i + 1).is_some_and(|v| awk_kv_assign_secret(v))
            };
            return (hit, if attached { 1 } else { 2 }, false);
        }
        if has_e_pattern && b == b'e' {
            let (hit, step) = multiword_opt_step(ca, i, attached);
            return (hit || script_opt_hit(bin, ca, i, j, attached), step, true);
        }
        if bin == "sed" && b == b'i' && attached {
            return (ca.multiword_secret_at(i), 1, false);
        }
        if is_short_value_opt(bin, b) {
            let (hit, step) = multiword_opt_step(ca, i, attached);
            return (hit, step, false);
        }
    }
    (ca.multiword_secret_at(i), 1, false)
}

fn check_pattern_flag(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize, bool) {
    if ca.args[i].starts_with("--") {
        check_pattern_long_flag(bin, ca, i)
    } else {
        check_pattern_short_cluster(bin, ca, i)
    }
}

fn check_interp_code_opt(bin: &str, ca: &CmdArgs<'_>, i: usize, j: usize, b: u8) -> (bool, usize) {
    let a = ca.args[i].as_str();
    if j + 1 >= a.len() {
        return (ca.inline_code_at(i + 1), 2);
    }
    let rest = &a[j + 1..];
    let hit = ca.unexp_at(i) || mentions_secret_inline(bin, rest);
    if matches!(bin, "node" | "nodejs" | "bun") && b == b'e' && rest == "p" {
        return (hit || ca.inline_code_at(i + 1), 2);
    }
    (hit, 1)
}

fn is_interp_val_opt(bin: &str, b: u8) -> bool {
    match bin {
        "python" | "python3" => b"mWX".contains(&b),
        "node" | "nodejs" | "bun" => b"rC".contains(&b),
        "perl" => b"IMmFixd".contains(&b),
        "ruby" => b"rIEFCKxi".contains(&b),
        "php" => b"cdz".contains(&b),
        _ => false,
    }
}

fn is_interp_long_val_flag(bin: &str, flag: &str) -> bool {
    match bin {
        "node" | "nodejs" | "bun" => matches!(
            flag,
            "--require"
                | "--import"
                | "--env-file"
                | "--env-file-if-exists"
                | "--loader"
                | "--experimental-loader"
                | "--preload"
                | "--config"
                | "--openssl-config"
        ),
        "deno" => matches!(
            flag,
            "--env-file" | "--config" | "--import-map" | "--lock" | "--cert" | "--preload"
        ),
        "php" => matches!(flag, "--file" | "--define" | "--php-ini"),
        _ => false,
    }
}

fn check_interp_long_flag(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize) {
    let a = ca.args[i].as_str();
    if matches!(bin, "node" | "nodejs" | "bun") && matches!(a, "--eval" | "--print") {
        return (ca.inline_code_at(i + 1), 2);
    }
    if matches!(bin, "node" | "nodejs" | "bun")
        && let Some(code) = a
            .strip_prefix("--eval=")
            .or_else(|| a.strip_prefix("--print="))
    {
        return (ca.unexp_at(i) || mentions_secret_inline(bin, code), 1);
    }
    if is_interp_long_val_flag(bin, a) {
        return (val_or_kv_secret_at(ca, i + 1), 2);
    }
    if let Some(eq) = a.find('=') {
        return (attached_val_or_kv_matches(ca, i, eq + 1), 1);
    }
    (ca.multiword_secret_at(i), 1)
}

fn check_interp_flag(bin: &str, ca: &CmdArgs<'_>, i: usize) -> (bool, usize) {
    let a = ca.args[i].as_str();
    let bytes = a.as_bytes();
    if a.starts_with("--") {
        return check_interp_long_flag(bin, ca, i);
    }
    for (j, &b) in bytes.iter().enumerate().skip(1) {
        let attached = j + 1 < bytes.len();
        if matches!(bin, "node" | "nodejs" | "bun") && b == b'p' && bytes.get(j + 1) == Some(&b'e')
        {
            continue;
        }
        let is_code_opt = match bin {
            "python" | "python3" => b == b'c',
            "node" | "nodejs" | "bun" => matches!(b, b'e' | b'p'),
            "perl" | "deno" => matches!(b, b'e' | b'E'),
            "ruby" => b == b'e',
            "php" => b"rRBEF".contains(&b),
            _ => false,
        };
        if is_code_opt {
            return check_interp_code_opt(bin, ca, i, j, b);
        }
        if bin == "php" && b == b'f' {
            return file_opt_step(ca, i, j, attached);
        }
        if is_interp_val_opt(bin, b) {
            let hit = if attached {
                attached_val_or_kv_matches(ca, i, j + 1)
            } else {
                val_or_kv_secret_at(ca, i + 1)
            };
            return (hit, if attached { 1 } else { 2 });
        }
    }
    (ca.multiword_secret_at(i), 1)
}

pub(crate) fn interpreter_reads_secret(bin: &str, ca: &CmdArgs<'_>) -> bool {
    let (mut i, mut after_sep, mut deno_eval) = (0usize, false, false);
    while i < ca.args.len() {
        let a = ca.args[i].as_str();
        if !after_sep && a == "--" && !ca.unexp_at(i) {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && bin == "deno" && i == 0 && a == "eval" {
            deno_eval = true;
            i += 1;
            continue;
        }
        if !after_sep && a.starts_with('-') && a.len() > 1 {
            let (hit, step) = check_interp_flag(bin, ca, i);
            if hit {
                return true;
            }
            i += step;
            continue;
        }
        if (deno_eval && ca.inline_code_at(i)) || val_or_kv_secret_at(ca, i) {
            return true;
        }
        i += 1;
    }
    false
}
