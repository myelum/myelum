//! Conformance tests for AW5b: boot hides a revision that a live memory supersedes and labels a
//! contradicted row with up to three `contradictedBy` ids. A link lasts while the target keeps its
//! title and text; only a pin supersedes a pin. Drafts and expired memories assert nothing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{decode_and_validate_request, format_utc_timestamp};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;

/// Advances one second per commit, so a touch or re-put really makes a new revision.
struct TestClock(Arc<AtomicI64>);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Project {
    _tmp: TempDir,
    app: AppDispatcher,
    now: Arc<AtomicI64>,
    requests: u32,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let now = Arc::new(AtomicI64::new(T0));
        let clock = Arc::new(TestClock(Arc::clone(&now)));
        let app = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
        Self {
            _tmp: tmp,
            app,
            now,
            requests: 0,
        }
    }

    fn run(&mut self, op: &str, args: Value) -> Value {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": op, "args": args})).unwrap();
        let res = self
            .app
            .dispatch(decode_and_validate_request(&raw).unwrap());
        assert_eq!(res.exit_code, 0, "{op} must succeed: {}", res.json_with_lf);
        serde_json::from_str(&res.json_with_lf).unwrap()
    }

    fn commit(&mut self, changes: Value) {
        self.requests += 1;
        self.now.fetch_add(1, Ordering::SeqCst);
        let request_id = format!("165b0000-0000-4000-8000-{:012}", self.requests);
        let head = self.app.head_hash().unwrap();
        self.run(
            "commit",
            json!({"expectHead": head, "requestId": request_id,
                   "message": "aw5b commit", "changes": changes}),
        );
    }

    /// The current revision hash of one memory, as links name it.
    fn rev(&mut self, id: &str) -> String {
        let found = self.run("inspect", json!({"kind": "memory", "id": id}));
        found["data"]["item"]["rev"].as_str().unwrap().to_owned()
    }

    fn boot(&mut self, args: Value) -> Value {
        self.run("boot", args)["data"].clone()
    }
}

fn finding(id: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "finding", "text": format!("aw5b {id}.")})
}

/// A finding carrying one extra field, such as `supersedes` or `draft`.
fn finding_with(id: &str, field: &str, value: Value) -> Value {
    let mut change = finding(id);
    change[field] = value;
    change
}

fn touch(id: &str) -> Value {
    json!({"type": "memory.touch", "id": id})
}

fn set_pin(id: &str, pinned: bool) -> Value {
    json!({"type": "memory.pin", "id": id, "pinned": pinned})
}

fn titled(id: &str, title: &str, text: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "finding", "title": title, "text": text})
}

fn hot_ids(data: &Value) -> Vec<&str> {
    let mut ids: Vec<&str> = data["hot"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

fn row<'a>(data: &'a Value, id: &str) -> &'a Value {
    data["hot"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("{id} missing from {data}"))
}

#[test]
fn v16_boot_hides_superseded() {
    let mut proj = Project::init();
    proj.commit(json!([
        {"type": "ticket.put", "id": "E-AW5B", "kind": "epic", "title": "AW5b epic"},
        {"type": "ticket.put", "id": "S-AW5B", "kind": "story", "epic": "E-AW5B",
         "title": "AW5b story", "status": "todo", "priority": 2},
        finding("FND-OLD"),
        finding("FND-OTHER")
    ]));
    let before = proj.boot(json!({}));
    let old = proj.rev("FND-OLD");
    proj.commit(json!([finding_with("FND-NEW", "supersedes", json!([old]))]));

    for args in [
        json!({}),
        json!({"story": "S-AW5B"}),
        json!({"epic": "E-AW5B"}),
    ] {
        let data = proj.boot(args);
        assert_eq!(hot_ids(&data), ["FND-NEW", "FND-OTHER"], "{data}");
    }

    // Links are read from the snapshot, so a replay from before the link is unchanged.
    let replay = proj.boot(json!({"snapshot": before["snapshot"], "asOf": before["asOf"]}));
    assert_eq!(replay, before);

    // A touch keeps the link on the superseder's new revision.
    proj.commit(json!([{"type": "memory.touch", "id": "FND-NEW"}]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-NEW", "FND-OTHER"]);

    // Only an active superseder counts.
    proj.commit(json!([{"type": "memory.archive", "id": "FND-NEW"}]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-OLD", "FND-OTHER"]);
    proj.commit(json!([{"type": "memory.restore", "id": "FND-NEW"}]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-NEW", "FND-OTHER"]);

    // A superseded superseder still supersedes: the whole chain stays hidden.
    let new = proj.rev("FND-NEW");
    proj.commit(json!([finding_with(
        "FND-NEWEST",
        "supersedes",
        json!([new])
    )]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-NEWEST", "FND-OTHER"]);

    // New text is a new statement: the link on the old wording no longer applies.
    proj.commit(json!([finding_with(
        "FND-OLD",
        "text",
        json!("aw5b FND-OLD revised.")
    )]));
    let data = proj.boot(json!({}));
    assert_eq!(
        hot_ids(&data),
        ["FND-NEWEST", "FND-OLD", "FND-OTHER"],
        "{data}"
    );
}

#[test]
fn v16_boot_labels_contradicted_rows_with_at_most_three_ids() {
    let mut proj = Project::init();
    proj.commit(json!([finding("FND-TARGET")]));
    let target = proj.rev("FND-TARGET");
    let against = |id: &str| finding_with(id, "contradicts", json!([target]));

    // A repeated link names its source once. Ids are listed in byte order, not commit order.
    proj.commit(json!([finding_with(
        "CON-D",
        "contradicts",
        json!([target, target])
    )]));
    let data = proj.boot(json!({}));
    assert_eq!(
        row(&data, "FND-TARGET")["contradictedBy"],
        json!(["CON-D"]),
        "{data}"
    );
    assert!(
        row(&data, "CON-D").get("contradictedBy").is_none(),
        "{data}"
    );

    for (id, expected) in [
        ("CON-C", json!(["CON-C", "CON-D"])),
        ("CON-B", json!(["CON-B", "CON-C", "CON-D"])),
        ("CON-A", json!(["CON-A", "CON-B", "CON-C"])),
    ] {
        proj.commit(json!([against(id)]));
        let data = proj.boot(json!({}));
        assert_eq!(
            row(&data, "FND-TARGET")["contradictedBy"],
            expected,
            "{data}"
        );
        // A contradiction annotates; it never hides.
        assert!(hot_ids(&data).contains(&id), "{data}");
    }

    proj.commit(json!([{"type": "memory.archive", "id": "CON-A"}]));
    let data = proj.boot(json!({}));
    assert_eq!(
        row(&data, "FND-TARGET")["contradictedBy"],
        json!(["CON-B", "CON-C", "CON-D"])
    );
}

#[test]
fn v16_boot_ignores_links_from_drafts_and_expired_memories() {
    let mut proj = Project::init();
    proj.commit(json!([finding("FND-KEPT"), finding("FND-AGED")]));
    let kept = proj.rev("FND-KEPT");
    let aged = proj.rev("FND-AGED");
    let expires = T0 + 3_600;
    let mut expiring = finding_with("FND-TEMP", "supersedes", json!([aged]));
    expiring["contradicts"] = json!([kept]);
    expiring["expiresAt"] = json!(format_utc_timestamp(expires));
    let mut draft = finding_with("FND-DRAFT", "supersedes", json!([kept]));
    draft["contradicts"] = json!([aged]);
    draft["draft"] = json!(true);
    proj.commit(json!([expiring, draft]));

    // Boot never shows the draft, so it must not take the row it claims to replace with it.
    let live = proj.boot(json!({"asOf": format_utc_timestamp(expires - 1)}));
    assert_eq!(hot_ids(&live), ["FND-KEPT", "FND-TEMP"], "{live}");
    assert_eq!(
        row(&live, "FND-KEPT")["contradictedBy"],
        json!(["FND-TEMP"])
    );

    // At `expiresAt` the superseder leaves boot and both its links lapse.
    let lapsed = proj.boot(json!({"asOf": format_utc_timestamp(expires)}));
    assert_eq!(hot_ids(&lapsed), ["FND-AGED", "FND-KEPT"], "{lapsed}");
    for id in ["FND-AGED", "FND-KEPT"] {
        assert!(row(&lapsed, id).get("contradictedBy").is_none(), "{lapsed}");
    }
}

#[test]
fn v16_boot_links_apply_to_pins_before_scoped_omission() {
    let mut proj = Project::init();
    proj.commit(json!([
        {"type": "memory.put", "id": "INV-OLD", "kind": "invariant", "pinned": true,
         "text": "aw5b old pin."},
        {"type": "memory.put", "id": "INV-DISPUTED", "kind": "invariant", "pinned": true,
         "text": "aw5b disputed pin."},
        {"type": "memory.put", "id": "DEC-SCOPED", "kind": "decision", "pinned": true,
         "scopePaths": ["src/"], "text": "aw5b scoped pin."}
    ]));
    let old = proj.rev("INV-OLD");
    let disputed = proj.rev("INV-DISPUTED");
    let scoped = proj.rev("DEC-SCOPED");
    assert_eq!(proj.boot(json!({}))["scopedOmitted"], 1);

    let mut successor = finding_with("FND-NEXT", "supersedes", json!([old, scoped]));
    successor["contradicts"] = json!([disputed]);
    successor["pinned"] = json!(true);
    proj.commit(json!([successor]));

    let data = proj.boot(json!({}));
    assert_eq!(hot_ids(&data), ["FND-NEXT", "INV-DISPUTED"], "{data}");
    assert_eq!(
        row(&data, "INV-DISPUTED")["contradictedBy"],
        json!(["FND-NEXT"])
    );
    assert!(data.get("scopedOmitted").is_none(), "{data}");
}

#[test]
fn v16_boot_unpinned_memory_never_hides_a_pin() {
    let mut proj = Project::init();
    proj.commit(json!([finding_with("INV-OWNER", "pinned", json!(true))]));
    let owner = proj.rev("INV-OWNER");
    proj.commit(json!([finding_with(
        "FND-AGENT",
        "supersedes",
        json!([owner])
    )]));
    let data = proj.boot(json!({}));
    assert_eq!(hot_ids(&data), ["FND-AGENT", "INV-OWNER"], "{data}");

    // One pinned superseder is enough, whatever unpinned memories also name the pin.
    let mut successor = finding_with("INV-NEXT", "supersedes", json!([owner]));
    successor["pinned"] = json!(true);
    proj.commit(json!([successor]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-AGENT", "INV-NEXT"]);

    // The superseder's current pin state decides.
    proj.commit(json!([set_pin("INV-NEXT", false)]));
    assert_eq!(
        hot_ids(&proj.boot(json!({}))),
        ["FND-AGENT", "INV-NEXT", "INV-OWNER"]
    );
}

#[test]
fn v16_boot_links_last_while_title_and_text_are_unchanged() {
    let mut proj = Project::init();
    let old_put = titled("FND-OLD", "Old", "aw5b old.");
    let doubt_put = titled("FND-DOUBT", "Doubt", "aw5b doubt.");
    proj.commit(json!([old_put, doubt_put]));
    let old = proj.rev("FND-OLD");
    let doubt = proj.rev("FND-DOUBT");
    let mut successor = finding_with("FND-NEW", "supersedes", json!([old]));
    successor["contradicts"] = json!([doubt]);
    proj.commit(json!([successor]));
    let assert_linked = |proj: &mut Project| {
        let data = proj.boot(json!({}));
        assert_eq!(hot_ids(&data), ["FND-DOUBT", "FND-NEW"], "{data}");
        let by = &row(&data, "FND-DOUBT")["contradictedBy"];
        assert_eq!(by, &json!(["FND-NEW"]), "{data}");
    };

    proj.commit(json!([touch("FND-OLD"), touch("FND-DOUBT")]));
    assert_ne!(proj.rev("FND-OLD"), old);
    assert_ne!(proj.rev("FND-DOUBT"), doubt);
    assert_linked(&mut proj);

    // Pinning the target shows it again only because its superseder is unpinned.
    proj.commit(json!([
        set_pin("FND-OLD", true),
        set_pin("FND-DOUBT", true)
    ]));
    let data = proj.boot(json!({}));
    assert_eq!(
        hot_ids(&data),
        ["FND-DOUBT", "FND-NEW", "FND-OLD"],
        "{data}"
    );
    proj.commit(json!([set_pin("FND-OLD", false)]));
    assert_linked(&mut proj);
    proj.commit(json!([set_pin("FND-NEW", true)]));
    proj.commit(json!([set_pin("FND-OLD", true)]));
    assert_linked(&mut proj);

    // A put with the same title and text keeps both links.
    proj.commit(json!([old_put, doubt_put]));
    assert_linked(&mut proj);

    // A new title or new text lifts them.
    proj.commit(json!([
        titled("FND-OLD", "Old, revised", "aw5b old."),
        titled("FND-DOUBT", "Doubt", "aw5b doubt revised.")
    ]));
    let data = proj.boot(json!({}));
    assert_eq!(
        hot_ids(&data),
        ["FND-DOUBT", "FND-NEW", "FND-OLD"],
        "{data}"
    );
    assert!(
        row(&data, "FND-DOUBT").get("contradictedBy").is_none(),
        "{data}"
    );
}

#[test]
fn v16_boot_ignores_a_memory_linking_to_itself() {
    let mut proj = Project::init();
    proj.commit(json!([finding("FND-SELF")]));
    let own = proj.rev("FND-SELF");
    let mut again = finding_with("FND-SELF", "supersedes", json!([own]));
    again["contradicts"] = json!([own]);
    proj.commit(json!([again]));

    let data = proj.boot(json!({}));
    assert_eq!(hot_ids(&data), ["FND-SELF"], "{data}");
    assert!(
        row(&data, "FND-SELF").get("contradictedBy").is_none(),
        "{data}"
    );
}

#[test]
fn v16_boot_mutual_supersede_hides_neither() {
    let mut proj = Project::init();
    proj.commit(json!([finding("FND-A"), finding("FND-B")]));
    let b = proj.rev("FND-B");
    proj.commit(json!([finding_with("FND-A", "supersedes", json!([b]))]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-A"]);

    let a = proj.rev("FND-A");
    proj.commit(json!([finding_with("FND-B", "supersedes", json!([a]))]));
    let data = proj.boot(json!({}));
    assert_eq!(hot_ids(&data), ["FND-A", "FND-B"], "{data}");

    // Only the two-way pair is cancelled: a third memory still supersedes either side.
    proj.commit(json!([finding_with("FND-C", "supersedes", json!([a]))]));
    assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-B", "FND-C"]);
}

#[test]
fn v16_boot_supersede_cycle_hides_none() {
    let all = ["FND-A", "FND-B", "FND-C"];
    for pins in [&all[..0], &all[..1], &all[..]] {
        let mut proj = Project::init();
        let put = |id: &str, links: Value| {
            let mut put = finding_with(id, "supersedes", links);
            put["pinned"] = json!(pins.contains(&id));
            put
        };
        proj.commit(json!([put("FND-A", json!([]))]));
        let a = proj.rev("FND-A");
        proj.commit(json!([put("FND-B", json!([a]))]));
        let b = proj.rev("FND-B");
        proj.commit(json!([put("FND-C", json!([b]))]));
        let c = proj.rev("FND-C");
        // Re-putting A with unchanged wording closes the cycle A -> C -> B -> A.
        proj.commit(json!([put("FND-A", json!([c]))]));
        let data = proj.boot(json!({}));
        assert_eq!(hot_ids(&data), all, "pins={pins:?} {data}");

        // A memory outside the cycle still supersedes one of its members.
        let mut outside = finding_with("FND-D", "supersedes", json!([a]));
        outside["pinned"] = json!(true);
        proj.commit(json!([outside]));
        assert_eq!(hot_ids(&proj.boot(json!({}))), ["FND-B", "FND-C", "FND-D"]);
    }
}
