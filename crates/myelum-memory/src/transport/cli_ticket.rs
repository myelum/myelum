//! `engram ticket`: `ready` and `show` run the `ready` and `inspect` ops; `new` (free ids only),
//! `set`, `link` and `unlink` each commit one change at live HEAD, tried once more if HEAD moved.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};
use serde_json::Value;

use crate::app::{AppDispatcher, Capabilities, DispatchResult, SystemClock};
use crate::contract::{
    ChangeOp, CommitArgs, DomainError, ErrorCode, InspectArgs, InspectKind, InspectView,
    MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, OperationV1, ReadyArgs, RequestBudget, RequestV1,
    StoryStatus, TicketKind, WIRE_VERSION, validate_request,
};
use crate::transport::cli_hints::is_ticket_not_found;
use crate::transport::cli_ops::{
    emit_domain_error, new_uuid_v4, open_dispatcher, resolve_bound_paths, write_stdout,
};

/// Refusal of the `story` view on an epic; `ticket show` then uses the default view.
const NOT_A_STORY: &str = "inspect view:'story' requires the target ticket to be a story";

/// Arguments for `engram ticket`: a subcommand, or hidden `--story ID` as `ticket show ID`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(super) struct TicketArgs {
    /// Hidden alias for `engram ticket show <ID>`.
    #[arg(long, value_name = "ID", hide = true)]
    pub(super) story: Option<String>,
    #[command(subcommand)]
    pub(super) command: Option<TicketCommand>,
}

/// `engram ticket` verbs, split so only writes meet the `--read-only` gate.
#[derive(Debug, Subcommand)]
pub(super) enum TicketCommand {
    #[command(flatten)]
    Read(TicketRead),
    #[command(flatten)]
    Write(TicketWrite),
}

/// Verbs that only read the ledger.
#[derive(Debug, Subcommand)]
pub(super) enum TicketRead {
    /// List actionable unblocked todo stories.
    #[command(alias = "list")]
    Ready {
        /// Snapshot SHA-256 hash (defaults to HEAD).
        #[arg(long)]
        snapshot: Option<String>,
        /// Filter to stories under one epic ID.
        #[arg(long)]
        epic: Option<String>,
        /// Dependency graph depth (0..=2).
        #[arg(long)]
        depth: Option<u8>,
        /// Maximum stories per page (1..=100).
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque continuation cursor from a prior page.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show one ticket; a story comes with its dependencies, linked memories and live claim.
    Show {
        /// Ticket ID.
        id: String,
    },
}

/// Verbs that commit one change.
#[derive(Debug, Subcommand)]
pub(super) enum TicketWrite {
    /// Create an epic or story; an ID that is taken is refused.
    New {
        /// Ticket ID.
        id: String,
        /// Title (<= 160 bytes).
        #[arg(long)]
        title: String,
        /// `story` or `epic`.
        #[arg(long, default_value = "story", value_parser = TicketKind::parse_str)]
        kind: TicketKind,
        /// Epic ID (a story needs one).
        #[arg(long)]
        epic: Option<String>,
        /// `todo`, `doing` or `done` (a story needs one).
        #[arg(long, value_parser = StoryStatus::parse_str)]
        status: Option<StoryStatus>,
        /// `0..=3` (a story needs one).
        #[arg(long)]
        priority: Option<u8>,
        /// Owner label (a `doing` story needs one).
        #[arg(long)]
        owner: Option<String>,
        /// Acceptance notes (a `done` story needs them).
        #[arg(long)]
        acceptance: Option<String>,
    },
    /// Change the named fields of one ticket; the others stay.
    Set {
        /// Ticket ID.
        id: String,
        /// Title (<= 160 bytes).
        #[arg(long)]
        title: Option<String>,
        /// `todo`, `doing` or `done`.
        #[arg(long, value_parser = StoryStatus::parse_str)]
        status: Option<StoryStatus>,
        /// `0..=3`.
        #[arg(long)]
        priority: Option<u8>,
        /// Owner label.
        #[arg(long)]
        owner: Option<String>,
        /// Acceptance notes.
        #[arg(long)]
        acceptance: Option<String>,
    },
    /// Make STORY depend on REQUIRES.
    Link {
        /// Story that waits.
        story: String,
        /// Story it waits for.
        requires: String,
    },
    /// Remove the dependency of STORY on REQUIRES.
    Unlink {
        /// Story that waits.
        story: String,
        /// Story it no longer waits for.
        requires: String,
    },
}

/// One write verb as the commit it makes.
struct TicketCommit {
    message: String,
    change: ChangeOp,
}

impl TicketRead {
    /// The v1 operation this verb stands for.
    fn into_op(self) -> OperationV1 {
        match self {
            Self::Ready {
                snapshot,
                epic,
                depth,
                limit,
                cursor,
            } => OperationV1::Ready(ReadyArgs {
                snapshot,
                epic,
                depth,
                limit,
                cursor,
            }),
            Self::Show { id } => inspect_ticket(id, None, InspectView::Story),
        }
    }
}

/// `inspect` of one ticket, at HEAD when `snapshot` is `None`.
fn inspect_ticket(id: String, snapshot: Option<String>, view: InspectView) -> OperationV1 {
    OperationV1::Inspect(InspectArgs {
        snapshot,
        kind: InspectKind::Ticket,
        id,
        verify_evidence: false,
        view,
    })
}

impl TicketWrite {
    fn into_commit(self) -> TicketCommit {
        TicketCommit {
            message: self.message(),
            change: self.into_change(),
        }
    }

    fn message(&self) -> String {
        match self {
            Self::New { id, .. } => format!("ticket new {id}"),
            Self::Set { id, .. } => format!("ticket set {id}"),
            Self::Link { story, requires } => format!("ticket link {story} {requires}"),
            Self::Unlink { story, requires } => format!("ticket unlink {story} {requires}"),
        }
    }

    fn into_change(self) -> ChangeOp {
        match self {
            Self::New {
                id,
                title,
                kind,
                epic,
                status,
                priority,
                owner,
                acceptance,
            } => ChangeOp::TicketPut {
                id,
                kind,
                title,
                epic,
                status,
                priority,
                owner,
                acceptance,
            },
            Self::Set {
                id,
                title,
                status,
                priority,
                owner,
                acceptance,
            } => ChangeOp::TicketPatch {
                id,
                title,
                status,
                priority,
                owner,
                acceptance,
            },
            Self::Link { story, requires } => ChangeOp::EdgeAdd { story, requires },
            Self::Unlink { story, requires } => ChangeOp::EdgeRemove { story, requires },
        }
    }
}

/// Runs `ticket ready` or `ticket show`; the output is that of `ready` or `inspect`.
pub(super) fn cmd_ticket_read(
    root: Option<&Path>,
    budget: RequestBudget,
    read_only: bool,
    read: TicketRead,
) -> ExitCode {
    emit(run_read(root, budget, read_only, read.into_op()))
}

/// Runs one `ticket` write; the caller has already applied the `--read-only` gate.
pub(super) fn cmd_ticket_write(
    root: Option<&Path>,
    budget: RequestBudget,
    write: TicketWrite,
) -> ExitCode {
    emit(run_write(root, budget, write.into_commit()))
}

fn emit(result: Result<DispatchResult, DomainError>) -> ExitCode {
    match result {
        Ok(res) => {
            if write_stdout(&res.json_with_lf).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(res.exit_code)
        }
        Err(err) => emit_domain_error(&err),
    }
}

fn run_read(
    root: Option<&Path>,
    budget: RequestBudget,
    read_only: bool,
    op: OperationV1,
) -> Result<DispatchResult, DomainError> {
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget,
    })?;
    let paths = resolve_bound_paths(root)?;
    let mut dispatcher = open_dispatcher(paths, read_only, &req.op)?;
    let res = dispatcher.dispatch(req.clone());
    if !is_story_view_refusal(&res.json_with_lf) {
        return Ok(res);
    }
    let mut epic = req;
    if let OperationV1::Inspect(args) = &mut epic.op {
        args.view = InspectView::Default;
    }
    Ok(dispatcher.dispatch(epic))
}

fn is_story_view_refusal(json: &str) -> bool {
    serde_json::from_str::<Value>(json)
        .is_ok_and(|envelope| envelope["error"]["message"] == NOT_A_STORY)
}

/// Writes with the ordinary agent capabilities, never the operator channel.
fn run_write(
    root: Option<&Path>,
    budget: RequestBudget,
    commit: TicketCommit,
) -> Result<DispatchResult, DomainError> {
    let paths = resolve_bound_paths(root)?;
    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?;
    commit_with_retry(&mut dispatcher, &commit, &budget, AppDispatcher::head_hash)
}

/// Commits at the HEAD `read_head` reports, with a fresh request id. `new` first refuses an id that
/// this HEAD holds, then a story that lacks flags. If HEAD moved (nothing was written), all of it
/// runs exactly once more.
fn commit_with_retry(
    dispatcher: &mut AppDispatcher,
    commit: &TicketCommit,
    budget: &RequestBudget,
    mut read_head: impl FnMut(&AppDispatcher) -> Result<String, DomainError>,
) -> Result<DispatchResult, DomainError> {
    let mut attempt = |dispatcher: &mut AppDispatcher| {
        let head = read_head(dispatcher)?;
        if let ChangeOp::TicketPut { id, .. } = &commit.change
            && let Some(failed) = probe_new_id(dispatcher, id, &head)?
        {
            return Ok(failed);
        }
        require_story_flags(&commit.change)?;
        let req = validate_request(RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Commit(CommitArgs {
                expect_head: head,
                request_id: new_uuid_v4(),
                message: commit.message.clone(),
                actor: None,
                changes: vec![commit.change.clone()],
                release_claim: None,
                dry_run: false,
            }),
            budget: budget.clone(),
        })?;
        Ok::<_, DomainError>(dispatcher.dispatch(req))
    };
    let first = attempt(dispatcher)?;
    if is_stale_head(&first.json_with_lf) {
        return attempt(dispatcher);
    }
    Ok(first)
}

/// When a story lacks `--epic`, `--status` or `--priority`, `new` names every missing flag at once.
/// With those present, a missing owner or acceptance is left to the wire validator, whose
/// `invalid_transition` carries details.
fn require_story_flags(change: &ChangeOp) -> Result<(), DomainError> {
    let ChangeOp::TicketPut {
        kind: TicketKind::Story,
        epic,
        status,
        priority,
        owner,
        acceptance,
        ..
    } = change
    else {
        return Ok(());
    };
    if epic.is_some() && status.is_some() && priority.is_some() {
        return Ok(());
    }
    let missing: Vec<&str> = [
        ("--epic", epic.is_none()),
        ("--status", status.is_none()),
        ("--priority", priority.is_none()),
        (
            "--owner",
            *status == Some(StoryStatus::Doing) && owner.is_none(),
        ),
        (
            "--acceptance",
            *status == Some(StoryStatus::Done) && acceptance.is_none(),
        ),
    ]
    .into_iter()
    .filter_map(|(flag, is_missing)| is_missing.then_some(flag))
    .collect();
    Err(DomainError::new(
        ErrorCode::InvalidInput,
        format!("a story needs {}", missing.join(", ")),
    ))
}

/// `ticket.put` replaces a record, so `new` looks for `id` in snapshot `head`, which its commit
/// then expects. `None` means free, a taken id is an error, and any other failed lookup comes back
/// as its own envelope so that nothing is written.
fn probe_new_id(
    dispatcher: &mut AppDispatcher,
    id: &str,
    head: &str,
) -> Result<Option<DispatchResult>, DomainError> {
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: inspect_ticket(id.to_owned(), Some(head.to_owned()), InspectView::Default),
        // Not the caller's budget: a large ticket must read as taken, not as too big.
        budget: RequestBudget {
            tokens: Some(MAX_BUDGET_TOKENS),
            bytes: Some(MAX_BUDGET_BYTES),
        },
    })?;
    let found = dispatcher.dispatch(req);
    if found.ok {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "ticket ID already exists; change it with `engram ticket set`",
        ));
    }
    Ok((!is_ticket_not_found(&found.json_with_lf)).then_some(found))
}

/// Only a moved HEAD reports `currentHead`; other conflicts would fail the same way again.
fn is_stale_head(json: &str) -> bool {
    serde_json::from_str::<Value>(json).is_ok_and(|envelope| {
        envelope["error"]["code"] == "conflict"
            && envelope["error"]["details"]["currentHead"].is_string()
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
    use crate::transport::cli_ops::init_root;

    struct Fixture {
        _tmp: TempDir,
        paths: ProjectPaths,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let (root, data) = (base.join("proj"), base.join("data"));
            fs::create_dir(&root).unwrap();
            init_root(data.clone(), root.clone()).unwrap();
            let paths = build_project_paths(
                data,
                compute_project_key(None, &root),
                compute_root_id(&root),
                root,
            );
            Self { _tmp: tmp, paths }
        }

        fn open(&self) -> AppDispatcher {
            AppDispatcher::open(
                self.paths.clone(),
                Capabilities::full(),
                Arc::new(SystemClock),
            )
            .unwrap()
        }
    }

    fn new_epic(id: &str) -> TicketCommit {
        TicketWrite::New {
            id: id.to_owned(),
            title: "Epic".to_owned(),
            kind: TicketKind::Epic,
            epic: None,
            status: None,
            priority: None,
            owner: None,
            acceptance: None,
        }
        .into_commit()
    }

    fn commit(dispatcher: &mut AppDispatcher, write: &TicketCommit) -> DispatchResult {
        commit_with_retry(
            dispatcher,
            write,
            &RequestBudget::default(),
            AppDispatcher::head_hash,
        )
        .unwrap()
    }

    #[test]
    fn v16_ticket_write_retries_once_when_head_moves_under_it() {
        let fixture = Fixture::new();
        let mut writer = fixture.open();
        let mut rival = fixture.open();
        let mut reads = 0;
        let res = commit_with_retry(
            &mut writer,
            &new_epic("E1"),
            &RequestBudget::default(),
            |dispatcher| {
                let head = dispatcher.head_hash()?;
                reads += 1;
                // The rival lands between this read and the write that uses it.
                if reads == 1 {
                    assert!(commit(&mut rival, &new_epic("E2")).ok);
                }
                Ok(head)
            },
        )
        .unwrap();
        assert!(res.ok, "{}", res.json_with_lf);
        assert_eq!(reads, 2);
    }

    #[test]
    fn v16_ticket_write_gives_up_after_a_second_conflict() {
        let fixture = Fixture::new();
        let mut writer = fixture.open();
        let stale = writer.head_hash().unwrap();
        assert!(commit(&mut writer, &new_epic("E9")).ok);
        let head = writer.head_hash().unwrap();
        let mut reads = 0;
        let res = commit_with_retry(
            &mut writer,
            &new_epic("E1"),
            &RequestBudget::default(),
            |_| {
                reads += 1;
                Ok(stale.clone())
            },
        )
        .unwrap();
        assert!(is_stale_head(&res.json_with_lf), "{}", res.json_with_lf);
        assert_eq!(reads, 2);
        assert_eq!(writer.head_hash().unwrap(), head);
    }

    #[test]
    fn v16_ticket_write_does_not_retry_other_errors() {
        let fixture = Fixture::new();
        let mut writer = fixture.open();
        let missing = TicketWrite::Set {
            id: "S9".to_owned(),
            title: Some("T".to_owned()),
            status: None,
            priority: None,
            owner: None,
            acceptance: None,
        }
        .into_commit();
        let mut reads = 0;
        let res = commit_with_retry(
            &mut writer,
            &missing,
            &RequestBudget::default(),
            |dispatcher| {
                reads += 1;
                dispatcher.head_hash()
            },
        )
        .unwrap();
        assert!(!res.ok, "{}", res.json_with_lf);
        assert_eq!(reads, 1);
    }

    #[test]
    fn v16_ticket_new_refuses_an_id_a_rival_takes_between_read_and_write() {
        let fixture = Fixture::new();
        let mut writer = fixture.open();
        let mut rival = fixture.open();
        let mut rival_head = String::new();
        let mut reads = 0;
        let err = commit_with_retry(
            &mut writer,
            &new_epic("E1"),
            &RequestBudget::default(),
            |dispatcher| {
                let head = dispatcher.head_hash()?;
                reads += 1;
                if reads == 1 {
                    assert!(commit(&mut rival, &new_epic("E1")).ok);
                    rival_head = rival.head_hash()?;
                }
                Ok(head)
            },
        )
        .expect_err("the rival's ticket must not be replaced");
        assert_eq!(err.code, ErrorCode::InvalidTransition);
        assert!(err.message.contains("ticket set"), "{}", err.message);
        assert_eq!(reads, 2);
        assert_eq!(writer.head_hash().unwrap(), rival_head);
    }

    #[test]
    fn v16_ticket_write_does_not_retry_a_conflict_a_new_head_cannot_fix() {
        let fixture = Fixture::new();
        let mut writer = fixture.open();
        assert!(commit(&mut writer, &new_epic("E1")).ok);
        for id in ["S1", "S2"] {
            let story = TicketWrite::New {
                id: id.to_owned(),
                title: id.to_owned(),
                kind: TicketKind::Story,
                epic: Some("E1".to_owned()),
                status: Some(StoryStatus::Todo),
                priority: Some(1),
                owner: None,
                acceptance: None,
            };
            assert!(commit(&mut writer, &story.into_commit()).ok);
        }
        let link = TicketWrite::Link {
            story: "S2".to_owned(),
            requires: "S1".to_owned(),
        }
        .into_commit();
        assert!(commit(&mut writer, &link).ok);
        let mut reads = 0;
        let res = commit_with_retry(
            &mut writer,
            &link,
            &RequestBudget::default(),
            |dispatcher| {
                reads += 1;
                dispatcher.head_hash()
            },
        )
        .unwrap();
        assert!(res.json_with_lf.contains("edge already exists"), "{res:?}");
        assert_eq!(reads, 1);
    }

    #[test]
    fn v16_ticket_new_writes_nothing_when_the_id_lookup_fails() {
        let fixture = Fixture::new();
        let mut writer = fixture.open();
        let head = writer.head_hash().unwrap();
        let mut reads = 0;
        let res = commit_with_retry(
            &mut writer,
            &new_epic("E1"),
            &RequestBudget::default(),
            |_| {
                reads += 1;
                Ok("0".repeat(64))
            },
        )
        .unwrap();
        // The lookup's own error comes back; the commit, which would name `currentHead`, never ran.
        assert!(!res.ok, "{res:?}");
        assert!(!is_stale_head(&res.json_with_lf), "{res:?}");
        assert_eq!(reads, 1);
        assert_eq!(writer.head_hash().unwrap(), head);
    }
}
