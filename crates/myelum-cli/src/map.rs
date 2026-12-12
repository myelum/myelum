//! Offline deterministic 3D topological codebase map (`myelum map`, `Pilon 4`).
//!
//! Combines root-confined read-only repo scanning, fixed-point integer Q15 Poincare `D^2`
//! layout, Tarjan SCC topological altitude `z` with upward `Delta z > 0` dependency
//! inversion flagging, a 32-byte/node Morton 3D LBVH, and a `< 60 KiB` self-contained
//! offline WebGL2 HTML emitter.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use myelum_core::language::SUPPORTED_LANGUAGE_IDS;
use serde_json::{Value, json};

use crate::guard::emit_error;
use crate::map_diagnostics::{
    MapBuildError, emit_mixed_coverage_warning, emit_no_supported_sources,
};
use crate::map_html::render_map_html;
use crate::map_layout::{MapLayout, compute_layout};
use crate::map_lbvh::LbvhNode;
use crate::map_scan::{RepoScan, scan_repository};

const DEFAULT_SNAPSHOTS: usize = 12;
const MAX_SNAPSHOTS: usize = 24;

const MAP_HELP: &str = "\
myelum map - Deterministic offline Poincare D^2 x altitude 3D repository map (zero-egress)

USAGE:
  myelum map [--root <PATH>] [--html <OUT.HTML>] [--snapshots <N>] [--json]

OPTIONS:
  --root <PATH>       Repository root to scan read-only (default: current directory)
  --html <OUT.HTML>   Write self-contained offline WebGL2 HTML map (< 60 KiB)
  --snapshots <N>     Recent git commit snapshots for timeline slider (0..=24, default: 12)
  --json              Emit structured JSON envelope on stdout (including error diagnostics)
  -h, --help          Print this help message
";

#[derive(Debug)]
struct MapCliArgs {
    root: PathBuf,
    html_out: Option<PathBuf>,
    max_snapshots: usize,
    json_output: bool,
    show_help: bool,
}

/// Complete built repository map artifact (scan + layout).
#[derive(Debug, Clone)]
pub(crate) struct RepoMap {
    pub(crate) label: String,
    pub(crate) scan: RepoScan,
    pub(crate) layout: MapLayout,
}

/// Entrypoint for `myelum map ...`.
pub fn run(args: &[OsString]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(msg) => return emit_error(&msg),
    };
    if parsed.show_help {
        let _ = io::stdout().write_all(MAP_HELP.as_bytes());
        return ExitCode::SUCCESS;
    }

    let repo_map = match build_repo_map(&parsed.root, parsed.max_snapshots) {
        Ok(m) => m,
        Err(MapBuildError::NoSupportedSources(diag)) => {
            return emit_no_supported_sources(&diag, parsed.json_output);
        }
        Err(MapBuildError::Other(msg)) => return emit_error(&msg),
    };

    let mut html_bytes: Option<usize> = None;
    let mut html_path_str: Option<String> = None;
    if let Some(out_path) = parsed.html_out {
        let html = render_map_html(&repo_map.label, &repo_map.scan, &repo_map.layout);
        if let Err(msg) = write_html_atomic(&out_path, html.as_bytes()) {
            return emit_error(&msg);
        }
        html_bytes = Some(html.len());
        html_path_str = Some(out_path.to_string_lossy().into_owned());
    }

    emit_mixed_coverage_warning(&repo_map.scan.diagnostics);
    let payload = build_json_envelope(&repo_map, html_path_str.as_deref(), html_bytes);
    let _ = writeln!(io::stdout(), "{payload}");
    ExitCode::SUCCESS
}

/// Build the full deterministic repository map for `root`.
pub(crate) fn build_repo_map(root: &Path, max_snapshots: usize) -> Result<RepoMap, MapBuildError> {
    let canon = root
        .canonicalize()
        .map_err(|err| MapBuildError::Other(format!("failed to canonicalize root: {err}")))?;
    let label = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository")
        .to_owned();
    let scan =
        scan_repository(&canon, max_snapshots.min(MAX_SNAPSHOTS)).map_err(MapBuildError::Other)?;
    if scan.files.is_empty() {
        return Err(MapBuildError::NoSupportedSources(scan.diagnostics));
    }
    let layout = compute_layout(&scan);
    Ok(RepoMap {
        label,
        scan,
        layout,
    })
}

fn parse_args(args: &[OsString]) -> Result<MapCliArgs, String> {
    let mut root = PathBuf::from(".");
    let mut html_out: Option<PathBuf> = None;
    let mut max_snapshots = DEFAULT_SNAPSHOTS;
    let mut json_output = false;
    let mut i = 0usize;

    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            return Err("non-UTF-8 argument passed to `myelum map`".to_owned());
        };
        if let Some(val) = tok.strip_prefix("--root=") {
            root = PathBuf::from(val);
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--html=") {
            html_out = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--snapshots=") {
            max_snapshots = parse_snapshots(val)?;
            i += 1;
            continue;
        }
        match tok {
            "-h" | "--help" => {
                return Ok(MapCliArgs {
                    root,
                    html_out,
                    max_snapshots,
                    json_output,
                    show_help: true,
                });
            }
            "--json" => {
                json_output = true;
            }
            "--root" => {
                i += 1;
                root = PathBuf::from(next_arg(args, i, "--root requires a directory path")?);
            }
            "--html" => {
                i += 1;
                html_out = Some(PathBuf::from(next_arg(
                    args,
                    i,
                    "--html requires an output file path",
                )?));
            }
            "--snapshots" => {
                i += 1;
                let raw = next_arg(args, i, "--snapshots requires an integer 0..=24")?
                    .to_str()
                    .ok_or_else(|| "non-UTF-8 --snapshots value".to_owned())?;
                max_snapshots = parse_snapshots(raw)?;
            }
            other => {
                return Err(format!("unknown flag '{other}' for `myelum map`"));
            }
        }
        i += 1;
    }

    Ok(MapCliArgs {
        root,
        html_out,
        max_snapshots,
        json_output,
        show_help: false,
    })
}

fn next_arg<'a>(args: &'a [OsString], idx: usize, err: &str) -> Result<&'a OsString, String> {
    args.get(idx).ok_or_else(|| err.to_owned())
}

fn parse_snapshots(raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .parse()
        .map_err(|_| format!("invalid --snapshots value '{raw}': expected integer 0..=24"))?;
    if n > MAX_SNAPSHOTS {
        return Err(format!("--snapshots must be <= {MAX_SNAPSHOTS}"));
    }
    Ok(n)
}

fn write_html_atomic(out_path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to write --html through a symlink target".to_owned());
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = parent
        .canonicalize()
        .map_err(|err| format!("--html parent directory does not exist: {err}"))?;
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| "invalid --html output filename".to_owned())?;

    let (tmp_path, mut f) = create_unique_temp_file(&canon_parent, file_name)?;
    let write_res = (|| -> io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing --html temp file: {err}"));
    }
    let final_path = canon_parent.join(file_name);
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed replacing --html target: {err}"));
    }
    Ok(())
}

fn create_unique_temp_file(dir: &Path, file_name: &str) -> Result<(PathBuf, fs::File), String> {
    let pid = std::process::id();
    for attempt in 0..32u32 {
        let suffix = if attempt == 0 {
            format!(".{file_name}.myelum-map.{pid}.tmp")
        } else {
            format!(".{file_name}.myelum-map.{pid}.{attempt}.tmp")
        };
        let cand = dir.join(suffix);
        match OpenOptions::new().write(true).create_new(true).open(&cand) {
            Ok(file) => return Ok((cand, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed creating --html temp file: {err}")),
        }
    }
    Err("failed creating unique --html temp file after 32 attempts".to_owned())
}

fn build_json_envelope(
    repo_map: &RepoMap,
    html_path: Option<&str>,
    html_bytes: Option<usize>,
) -> Value {
    let nodes: Vec<Value> = repo_map
        .scan
        .files
        .iter()
        .zip(&repo_map.layout.nodes)
        .map(|(f, ln)| {
            json!({
                "id": ln.id,
                "path": f.rel_path,
                "crate": f.crate_name,
                "xQ15": ln.x_q15,
                "yQ15": ln.y_q15,
                "zQ15": ln.z_q15,
                "sccId": ln.scc_id,
                "sccSize": ln.scc_size,
                "heatU16": ln.heat_u16,
                "morton": ln.morton,
                "loc": f.loc,
                "symbolCount": f.symbol_count,
                "scarFlags": ln.scar_flags,
                "inDeg": ln.in_deg,
                "outDeg": ln.out_deg,
            })
        })
        .collect();

    let upward_edges: Vec<Value> = repo_map
        .layout
        .edges
        .iter()
        .filter(|e| e.is_upward)
        .map(|e| {
            json!({
                "src": repo_map.scan.files[e.src as usize].rel_path,
                "dst": repo_map.scan.files[e.dst as usize].rel_path,
                "deltaZ": e.delta_z,
                "inCycle": e.in_cycle,
            })
        })
        .collect();

    json!({
        "v": 1,
        "ok": true,
        "data": {
            "repo": repo_map.label,
            "fileCount": repo_map.scan.files.len(),
            "edgeCount": repo_map.layout.edges.len(),
            "sccCount": repo_map.layout.scc_count,
            "cycleSccCount": repo_map.layout.cycle_scc_count,
            "upwardEdgeCount": repo_map.layout.upward_edge_count,
            "maxAltitudeRank": repo_map.layout.max_altitude_rank,
            "snapshotCount": repo_map.scan.snapshots.len(),
            "lbvhNodeCount": repo_map.layout.lbvh.len(),
            "lbvhNodeBytes": std::mem::size_of::<LbvhNode>(),
            "htmlPath": html_path,
            "htmlBytes": html_bytes,
            "supportedLanguages": SUPPORTED_LANGUAGE_IDS,
            "unsupportedLanguages": repo_map.scan.diagnostics.unsupported_languages,
            "upwardEdges": upward_edges,
            "nodes": nodes,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map_html::MAX_HTML_BYTES;
    use crate::map_lbvh::{LbvhNode, query_lbvh_aabb};

    fn write_file(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(p, body).expect("write");
    }

    fn make_synthetic_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(
            dir.path(),
            "crates/alpha/src/core/base.rs",
            "pub struct Base;\npub fn base_fn() -> u32 { 1 }\n",
        );
        write_file(
            dir.path(),
            "crates/alpha/src/core/math.rs",
            "use crate::base::Base;\npub fn calc() -> Base { Base }\n",
        );
        write_file(
            dir.path(),
            "crates/alpha/src/store/db.rs",
            "use crate::math::calc;\npub fn load() { let _ = calc(); }\n",
        );
        write_file(
            dir.path(),
            "crates/alpha/src/app/svc.rs",
            "use crate::db::load;\npub fn run() { load(); }\n",
        );
        write_file(
            dir.path(),
            "crates/beta/src/transport/cli.rs",
            "pub fn main_entry() {}\n",
        );
        write_file(
            dir.path(),
            "crates/beta/src/transport/fmt.rs",
            "use crate::cli::main_entry;\npub fn show() { main_entry(); }\n",
        );
        dir
    }

    #[test]
    fn lbvh_node_is_exactly_32_bytes_and_queries_match_bruteforce() {
        assert_eq!(std::mem::size_of::<LbvhNode>(), 32);
        let repo = make_synthetic_repo();
        let map = build_repo_map(repo.path(), 0).expect("build map");
        assert_eq!(map.layout.lbvh.len(), map.layout.nodes.len() * 2 - 1);

        let root_bvh = map.layout.lbvh[0];
        assert_eq!(root_bvh.parent, u32::MAX);
        for n in &map.layout.nodes {
            assert!(n.x_q15 >= root_bvh.min_q15[0] && n.x_q15 <= root_bvh.max_q15[0]);
            assert!(n.y_q15 >= root_bvh.min_q15[1] && n.y_q15 <= root_bvh.max_q15[1]);
            assert!(n.z_q15 >= root_bvh.min_q15[2] && n.z_q15 <= root_bvh.max_q15[2]);
        }

        let q_min = [-20_000i16, -20_000, 0];
        let q_max = [20_000i16, 20_000, 20_000];
        let got = query_lbvh_aabb(&map.layout.lbvh, q_min, q_max);
        let mut expected: Vec<u32> = map
            .layout
            .nodes
            .iter()
            .filter(|n| {
                n.x_q15 >= q_min[0]
                    && n.x_q15 <= q_max[0]
                    && n.y_q15 >= q_min[1]
                    && n.y_q15 <= q_max[1]
                    && n.z_q15 >= q_min[2]
                    && n.z_q15 <= q_max[2]
            })
            .map(|n| n.id)
            .collect();
        expected.sort_unstable();
        assert_eq!(got, expected);
    }

    #[test]
    fn tarjan_scc_detects_cycles_and_upward_delta_z_edges() {
        let clean = make_synthetic_repo();
        let clean_map = build_repo_map(clean.path(), 0).expect("clean map");
        assert_eq!(clean_map.layout.cycle_scc_count, 0);
        assert_eq!(clean_map.layout.upward_edge_count, 0);

        // Introduce a real cycle AND a core -> store architectural inversion.
        write_file(
            clean.path(),
            "crates/alpha/src/core/base.rs",
            "use crate::db::load;\npub fn base_fn() { load(); }\n",
        );
        let cyclic_map = build_repo_map(clean.path(), 0).expect("cyclic map");
        assert!(cyclic_map.layout.cycle_scc_count >= 1);
        assert!(cyclic_map.layout.upward_edge_count >= 1);
        assert!(
            cyclic_map
                .layout
                .edges
                .iter()
                .any(|e| e.is_upward && e.delta_z > 0)
        );
    }

    #[test]
    fn poincare_layout_and_html_are_byte_identical_across_runs() {
        let repo = make_synthetic_repo();
        let m1 = build_repo_map(repo.path(), 4).expect("map1");
        let m2 = build_repo_map(repo.path(), 4).expect("map2");
        let j1 = build_json_envelope(&m1, None, None).to_string();
        let j2 = build_json_envelope(&m2, None, None).to_string();
        assert_eq!(j1, j2);
        let h1 = render_map_html(&m1.label, &m1.scan, &m1.layout);
        let h2 = render_map_html(&m2.label, &m2.scan, &m2.layout);
        assert_eq!(h1, h2);
    }

    #[test]
    fn one_file_insertion_layout_shift_is_strictly_bounded() {
        let repo = make_synthetic_repo();
        let before = build_repo_map(repo.path(), 0).expect("before");
        let before_pos: std::collections::BTreeMap<String, (i16, i16)> = before
            .scan
            .files
            .iter()
            .zip(&before.layout.nodes)
            .map(|(f, n)| (f.rel_path.clone(), (n.x_q15, n.y_q15)))
            .collect();

        write_file(
            repo.path(),
            "crates/alpha/src/core/extra_probe.rs",
            "pub fn probe() -> u32 { 7 }\n",
        );
        let after = build_repo_map(repo.path(), 0).expect("after");

        let mut max_shift = 0.0f64;
        let mut total_shift = 0.0f64;
        let mut count = 0usize;
        for (f, n) in after.scan.files.iter().zip(&after.layout.nodes) {
            let Some(&(bx, by)) = before_pos.get(&f.rel_path) else {
                continue;
            };
            let dx = f64::from(i32::from(n.x_q15) - i32::from(bx)) / 32_768.0;
            let dy = f64::from(i32::from(n.y_q15) - i32::from(by)) / 32_768.0;
            let d = dx.hypot(dy);
            if !f.rel_path.starts_with("crates/alpha/src/core/") {
                assert_eq!(
                    (n.x_q15, n.y_q15),
                    (bx, by),
                    "untouched directory file shifted: {}",
                    f.rel_path
                );
            }
            max_shift = max_shift.max(d);
            total_shift += d;
            count += 1;
        }
        let mean_shift = total_shift / (count.max(1) as f64);
        assert!(max_shift < 0.12, "max shift {max_shift} exceeded bound");
        assert!(mean_shift < 0.03, "mean shift {mean_shift} exceeded bound");
    }

    #[test]
    fn html_is_under_60kb_zero_external_urls_xss_safe_and_no_fullscreen_flash() {
        let repo = make_synthetic_repo();
        let map = build_repo_map(repo.path(), 0).expect("map");
        let html = render_map_html("repo</script><img onerror=1>", &map.scan, &map.layout);
        assert!(html.len() < MAX_HTML_BYTES, "HTML {} >= 60KiB", html.len());
        let lower = html.to_ascii_lowercase();
        for forbidden in [
            "http://",
            "https://",
            "cdn.",
            "googleapis",
            "@import",
            "innerhtml",
            "setinterval",
            "@keyframes",
            "</script><img",
        ] {
            assert!(
                !lower.contains(forbidden),
                "forbidden token in HTML: {forbidden}"
            );
        }
        assert!(html.contains("webgl2"));
        assert!(html.contains("prefers-reduced-motion"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_html_target_and_ignores_escaping_repo_symlinks() {
        let repo = make_synthetic_repo();
        let outside = tempfile::tempdir().expect("outside");
        let secret = outside.path().join("outside.rs");
        fs::write(&secret, "pub fn leaked() {}\n").expect("write outside");
        std::os::unix::fs::symlink(&secret, repo.path().join("crates/alpha/src/core/link.rs"))
            .expect("symlink");

        let map = build_repo_map(repo.path(), 0).expect("map");
        assert!(
            !map.scan
                .files
                .iter()
                .any(|f| f.rel_path.contains("link.rs"))
        );

        let link_out = outside.path().join("out_link.html");
        std::os::unix::fs::symlink(outside.path().join("real.html"), &link_out)
            .expect("symlink out");
        let err = write_html_atomic(&link_out, b"<html/>").expect_err("must reject symlink");
        assert!(err.contains("symlink"));
    }

    #[test]
    fn write_html_atomic_does_not_delete_preexisting_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("out.html");
        let existing_tmp = dir
            .path()
            .join(format!(".out.html.myelum-map.{}.tmp", std::process::id()));
        fs::write(&existing_tmp, b"sentinel-preserve").expect("seed tmp");

        write_html_atomic(&target, b"<html>ok</html>").expect("write html");
        assert_eq!(
            fs::read(&existing_tmp).expect("preexisting tmp deleted!"),
            b"sentinel-preserve"
        );
        assert_eq!(fs::read(&target).expect("read out"), b"<html>ok</html>");
    }

    #[test]
    fn html_enforces_60kb_cap_even_with_250_long_path_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        for i in 0..250 {
            let rel = format!(
                "crates/long_workspace_crate_segment_{i:03}/nested_subdir_alpha_beta_gamma_{i:03}/deep_module_hierarchy_delta_epsilon_{i:03}/source_file_unit_{i:03}.rs"
            );
            write_file(dir.path(), &rel, "pub fn f() -> u32 { 1 }\n");
        }
        let map = build_repo_map(dir.path(), 0).expect("build large-path map");
        let html = render_map_html("long-paths-repo", &map.scan, &map.layout);
        assert!(
            html.len() < MAX_HTML_BYTES,
            "fallback HTML {} exceeded 60KiB cap",
            html.len()
        );
    }

    #[test]
    fn rust_2018_nested_mod_and_super_import_resolve_accurately() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(dir.path(), "src/foo.rs", "mod bar;\npub fn top() {}\n");
        write_file(
            dir.path(),
            "src/foo/bar.rs",
            "use super::baz::leaf;\npub fn inner() { leaf(); }\n",
        );
        write_file(dir.path(), "src/foo/baz.rs", "pub fn leaf() {}\n");

        let map = build_repo_map(dir.path(), 0).expect("map");
        let idx_of = |p: &str| {
            map.scan
                .files
                .iter()
                .position(|f| f.rel_path == p)
                .expect("file present") as u32
        };
        let foo = idx_of("src/foo.rs");
        let bar = idx_of("src/foo/bar.rs");
        let baz = idx_of("src/foo/baz.rs");
        assert!(
            map.layout
                .edges
                .iter()
                .any(|e| e.src == foo && e.dst == bar),
            "missing Rust 2018 nested mod edge foo.rs -> foo/bar.rs"
        );
        assert!(
            map.layout
                .edges
                .iter()
                .any(|e| e.src == bar && e.dst == baz),
            "missing super:: same-dir edge foo/bar.rs -> foo/baz.rs"
        );
    }

    #[test]
    fn workspace_crates_distribute_across_poincare_quadrants() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["alpha", "beta", "gamma", "delta"] {
            write_file(
                dir.path(),
                &format!("crates/{name}/src/lib.rs"),
                "pub fn entry() -> u32 { 1 }\n",
            );
        }
        let map = build_repo_map(dir.path(), 0).expect("build map");
        let mut quadrants = std::collections::BTreeSet::new();
        for n in &map.layout.nodes {
            quadrants.insert((n.x_q15 >= 0, n.y_q15 >= 0));
        }
        assert!(
            quadrants.len() >= 3,
            "workspace crates collapsed into too few Poincare quadrants: {quadrants:?}"
        );
    }
}
