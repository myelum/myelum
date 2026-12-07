//! The `engram admin` namespace: rewrites `admin <cmd>`, `handoff save` and `handoff resolve`
//! before clap parses, and lists the operator commands. Every other spelling reaches clap unchanged.

use std::ffi::{OsStr, OsString};

/// Operator commands listed by `engram admin`; each is a hidden top-level subcommand.
pub(super) const ADMIN_COMMANDS: &[(&str, &str)] = &[
    ("boot", "Deterministic bounded boot packet"),
    ("outline", "Verified symbol outline for one source file"),
    ("memory-search", "Search ledger memory text at a snapshot"),
    ("decay", "Explain deterministic memory heat scores"),
    ("ready", "List actionable unblocked todo stories"),
    ("index", "Refresh the derived L2 cache"),
    (
        "commit",
        "Atomic ledger commit (changes[] JSON array on stdin)",
    ),
    ("rollback", "Restore a prior snapshot as a new snapshot"),
    ("history", "List snapshot history newest-first"),
    ("diff", "Structural diff between two snapshots"),
    ("claim", "Acquire an exclusive fenced claim on a story"),
    ("heartbeat", "Renew an active fenced claim"),
    ("release", "Release an active fenced claim"),
    ("claims", "List current-epoch live and stale claims"),
    ("activity", "Read ascending committed activity events"),
    ("inspect", "Inspect a memory or ticket revision"),
    (
        "init",
        "Initialize the ledger and register this worktree root",
    ),
    ("status", "Show sizes, HEAD, counts, and registered roots"),
    ("check", "Deep integrity and hash chain check"),
    ("backup", "Create a verified ledger-only backup"),
    ("restore", "Restore a backup into a new private directory"),
    ("migrate", "Back up and migrate the ledger schema"),
    ("revoke", "Force-revoke an exact current claim fence"),
    ("request", "Run one JSON RequestV1 read from stdin"),
    ("mcp", "Run the stdio MCP server"),
];

/// Global flags that take a value, in every spelling clap accepts (`--flag V` and `--flag=V`).
const VALUE_FLAGS: [&str; 5] = [
    "--root",
    "--budget",
    "--max-tokens",
    "--budget-bytes",
    "--max-bytes",
];

/// Removes `admin` when it is the first positional, joins `handoff save` into `handoff-save`,
/// and rewrites `handoff resolve ID` into `handoff-resolve --id ID`.
/// The flag in the result is true exactly when `admin` was removed.
pub(super) fn rewrite_argv(mut argv: Vec<OsString>) -> (Vec<OsString>, bool) {
    let mut at = skip_globals(&argv, 1);
    let via_admin = argv.get(at).is_some_and(|arg| arg == "admin");
    if via_admin {
        argv.remove(at);
        at = skip_globals(&argv, at);
    }
    if argv.get(at).is_some_and(|arg| arg == "handoff") {
        if argv.get(at + 1).is_some_and(|arg| arg == "save") {
            argv.splice(at..=at + 1, [OsString::from("handoff-save")]);
        } else if argv.get(at + 1).is_some_and(|arg| arg == "resolve") {
            rewrite_handoff_resolve(&mut argv, at);
        }
    }
    (argv, via_admin)
}

/// Joins `handoff resolve` into `handoff-resolve`; an immediately following positional ID
/// becomes `--id ID`. Flag spellings (`handoff resolve --id 7`) pass through joined.
fn rewrite_handoff_resolve(argv: &mut Vec<OsString>, at: usize) {
    let positional = argv
        .get(at + 2)
        .filter(|arg| !arg.as_encoded_bytes().starts_with(b"-"));
    match positional {
        Some(id) => {
            let id = id.clone();
            argv.splice(
                at..=at + 2,
                [
                    OsString::from("handoff-resolve"),
                    OsString::from("--id"),
                    id,
                ],
            );
        }
        None => {
            argv.splice(at..=at + 1, [OsString::from("handoff-resolve")]);
        }
    }
}

/// True when only global flags and `-h` / `--help` follow the program name.
pub(super) fn is_bare(argv: &[OsString]) -> bool {
    let mut at = skip_globals(argv, 1);
    while argv
        .get(at)
        .is_some_and(|arg| arg == "-h" || arg == "--help")
    {
        at = skip_globals(argv, at + 1);
    }
    at == argv.len()
}

/// The text printed by `engram admin`.
pub(super) fn admin_help() -> String {
    let mut out =
        String::from("Operator commands\n\nUsage: engram admin [OPTIONS] <COMMAND>\n\nCommands:\n");
    for (name, about) in ADMIN_COMMANDS {
        out.push_str(&format!("  {name:<15}{about}\n"));
    }
    out.push_str("\nRun `engram admin <COMMAND> --help` for the options of one command.\n");
    out
}

/// Index of the first argument at or after `at` that is not a global flag or its value. Lands past
/// the end when a value flag has no value, so clap reports it. Stops before consuming `--` as a
/// flag value, so nothing at or after `--` is ever rewritten or stripped.
fn skip_globals(argv: &[OsString], mut at: usize) -> usize {
    while let Some(width) = argv.get(at).and_then(|arg| global_width(arg)) {
        if width == 2 && argv.get(at + 1).is_some_and(|next| next == "--") {
            break;
        }
        at += width;
    }
    at
}

/// How many arguments a global flag spans, or `None` for anything else.
fn global_width(arg: &OsStr) -> Option<usize> {
    if arg == "--read-only" {
        return Some(1);
    }
    VALUE_FLAGS.iter().find_map(|flag| {
        let rest = arg.as_encoded_bytes().strip_prefix(flag.as_bytes())?;
        match rest.first() {
            None => Some(2),
            Some(b'=') => Some(1),
            Some(_) => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;
    use crate::transport::cli_args::Cli;

    fn argv(line: &str) -> Vec<OsString> {
        line.split_whitespace().map(OsString::from).collect()
    }

    #[test]
    fn admin_is_removed_only_as_first_positional() {
        for (input, output) in [
            ("engram admin status", "engram status"),
            ("engram --root /r admin status", "engram --root /r status"),
            ("engram --root=/r admin status", "engram --root=/r status"),
            ("engram --budget 5 admin boot", "engram --budget 5 boot"),
            ("engram --budget=5 admin boot", "engram --budget=5 boot"),
            (
                "engram --max-tokens 5 admin boot",
                "engram --max-tokens 5 boot",
            ),
            (
                "engram --max-tokens=5 admin boot",
                "engram --max-tokens=5 boot",
            ),
            (
                "engram --budget-bytes 5 admin boot",
                "engram --budget-bytes 5 boot",
            ),
            (
                "engram --max-bytes=5 admin boot",
                "engram --max-bytes=5 boot",
            ),
            (
                "engram --read-only admin claims",
                "engram --read-only claims",
            ),
            (
                "engram admin --read-only claims",
                "engram --read-only claims",
            ),
            ("engram admin admin", "engram admin"),
            ("engram admin", "engram"),
            (
                "engram admin --root -- handoff save",
                "engram --root -- handoff save",
            ),
        ] {
            assert_eq!(rewrite_argv(argv(input)), (argv(output), true), "{input}");
        }
    }

    #[test]
    fn other_spellings_are_left_alone() {
        for input in [
            "engram",
            "engram status admin",
            "engram boot --story admin",
            "engram --root admin status",
            "engram --root handoff save",
            "engram --rootx admin status",
            "engram --verbose admin status",
            "engram -- admin status",
            "engram --root -- handoff save",
            "engram --root -- admin status",
            "engram --root=/r -- admin status",
            "engram --root=/r -- handoff save",
            "engram --root=. -- admin status",
            "engram --budget -- admin status",
            "engram --read-only -- admin status",
            "engram handoff --story save",
            "engram help handoff save",
            "engram handoff-save --summary save",
            "engram --root",
        ] {
            assert_eq!(rewrite_argv(argv(input)), (argv(input), false), "{input}");
        }
        assert_eq!(rewrite_argv(Vec::new()), (Vec::new(), false));
    }

    #[test]
    fn handoff_save_is_joined_with_and_without_admin() {
        for (input, output, via_admin) in [
            ("engram handoff save", "engram handoff-save", false),
            (
                "engram --root /r handoff save --summary s",
                "engram --root /r handoff-save --summary s",
                false,
            ),
            ("engram admin handoff save", "engram handoff-save", true),
        ] {
            assert_eq!(
                rewrite_argv(argv(input)),
                (argv(output), via_admin),
                "{input}"
            );
        }
    }

    #[test]
    fn handoff_resolve_is_joined_with_positional_id() {
        for (input, output, via_admin) in [
            (
                "engram handoff resolve 7",
                "engram handoff-resolve --id 7",
                false,
            ),
            (
                "engram handoff resolve --id 7",
                "engram handoff-resolve --id 7",
                false,
            ),
            ("engram handoff resolve", "engram handoff-resolve", false),
            (
                "engram --root /r handoff resolve 7",
                "engram --root /r handoff-resolve --id 7",
                false,
            ),
            (
                "engram admin handoff resolve 7",
                "engram handoff-resolve --id 7",
                true,
            ),
            (
                "engram handoff resolve 7 --request-id u",
                "engram handoff-resolve --id 7 --request-id u",
                false,
            ),
            (
                "engram handoff resolve -- 7",
                "engram handoff-resolve -- 7",
                false,
            ),
            (
                "engram handoff resolve -x",
                "engram handoff-resolve -x",
                false,
            ),
        ] {
            assert_eq!(
                rewrite_argv(argv(input)),
                (argv(output), via_admin),
                "{input}"
            );
        }
        for input in [
            "engram --root -- handoff resolve 7",
            "engram handoff --story resolve",
            "engram handoff resolver 7",
            "engram help handoff resolve",
        ] {
            assert_eq!(rewrite_argv(argv(input)), (argv(input), false), "{input}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_root_value_does_not_hide_admin() {
        use std::os::unix::ffi::OsStringExt;
        let mut input = argv("engram --root");
        input.push(OsString::from_vec(vec![b'/', 0xff]));
        input.push(OsString::from("admin"));
        let mut joined = argv("engram");
        joined.push(OsString::from_vec(b"--root=/\xff".to_vec()));
        joined.push(OsString::from("admin"));
        assert!(rewrite_argv(input).1);
        assert!(rewrite_argv(joined).1);
    }

    #[test]
    fn bare_means_only_globals_and_help() {
        for line in [
            "engram",
            "engram --help",
            "engram -h --read-only",
            "engram --root /r",
        ] {
            assert!(is_bare(&argv(line)), "{line}");
        }
        for line in [
            "engram status",
            "engram --version",
            "engram --root",
            "engram --root --",
            "engram --",
        ] {
            assert!(!is_bare(&argv(line)), "{line}");
        }
    }

    #[test]
    fn every_listed_command_is_a_hidden_subcommand() {
        let cli = Cli::command();
        for (name, _) in ADMIN_COMMANDS {
            let found = cli.find_subcommand(name);
            assert!(found.is_some_and(clap::Command::is_hide_set), "{name}");
        }
    }
}
