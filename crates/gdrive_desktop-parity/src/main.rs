#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use gdrive_desktop_core::{
    disambiguate_local_names, plan_drive_sync, plan_resumable_upload, plan_sync_v3, ChangeListPage,
    DriveFile, DriveItem, DriveTree, RootMode, SharedDrive, ShortcutResolution, SimOp, SyncAction,
    SyncPlanConfig, SyncSimulator, SyncSnapshot, TreeConfig, UploadChunk, WorkspaceStub,
    MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(name = "gdrive_desktop-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    description: String,
    fixture: String,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    live_oracle: bool,
    cases: Vec<CaseReport>,
}

#[derive(Debug, Deserialize)]
struct TreeMaterializeFixture {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    files: Vec<DriveFile>,
    #[serde(default)]
    config: TreeConfig,
    expected_paths: BTreeMap<String, String>,
    #[serde(default)]
    expected_shortcuts: Option<BTreeMap<String, ShortcutResolution>>,
    #[serde(default)]
    expected_stubs: Option<BTreeMap<String, WorkspaceStub>>,
    #[serde(default)]
    expected_export_mimes: Option<BTreeMap<String, String>>,
    #[serde(default)]
    expected_parent_cycles: Option<Vec<Vec<String>>>,
    #[serde(default)]
    expected_orphans: Option<Vec<String>>,
    #[serde(default)]
    expected_remote_names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct SyncV3Fixture {
    snapshot: SyncSnapshot,
    expected_actions: Vec<SyncAction>,
}

#[derive(Debug, Deserialize)]
struct ChangeStreamFixture {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    pages: Vec<ChangeListPage>,
    #[serde(default)]
    config: TreeConfig,
    expected_final_token: String,
    expected_paths: BTreeMap<String, String>,
    #[serde(default)]
    expected_absent_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ResumableChunkCase {
    total_bytes: u64,
    chunk_size: u64,
    expected_chunks: Vec<UploadChunk>,
}

#[derive(Debug, Deserialize)]
struct ResumableChunksFixture {
    cases: Vec<ResumableChunkCase>,
}

#[derive(Debug, Deserialize)]
struct SimCrashFixture {
    clients: Vec<String>,
    #[serde(default = "default_page_size")]
    page_size: usize,
    ops: Vec<SimOp>,
    expected_min_crashes_recovered: usize,
    expected_surviving_hashes: Vec<String>,
}

fn default_page_size() -> usize {
    2
}

#[derive(Debug, Deserialize)]
struct ScaleTreeFixture {
    folder_count: usize,
    file_count: usize,
    expected_total_entries: usize,
}

fn build_scale_tree(folder_count: usize, file_count: usize) -> DriveTree {
    let sds = vec![
        SharedDrive {
            id: "sd_eng".into(),
            name: "Engineering".into(),
        },
        SharedDrive {
            id: "sd_ops".into(),
            name: "Operations".into(),
        },
    ];
    let mut files = Vec::with_capacity(folder_count + file_count);
    for d in 0..folder_count {
        let drive = match d % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut folder = DriveFile::folder(format!("dir_{d:04}"), format!("Project_{}", d % 12));
        if let Some(sd) = drive {
            folder.drive_id = Some(sd.into());
            folder.parents = vec![sd.into()];
        }
        files.push(folder);
    }

    for i in 0..file_count {
        let dir_idx = i % folder_count.max(1);
        let drive = match dir_idx % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut file = match i % 20 {
            0 => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Spec_{}", i % 25),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_DOC),
            1 => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Budget_{}", i % 25),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_SHEET),
            2 => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Deck_{}", i % 25),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_SLIDES),
            3 if i > 0 => DriveFile::shortcut(
                format!("f_{i:05}"),
                format!("Shortcut_{}", i % 15),
                format!("f_{:05}", i - 1),
                None,
            ),
            _ => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Report_{}.pdf", i % 18),
                format!("md5_{i}"),
            )
            .with_size(4096 + (i as u64)),
        };
        if folder_count > 0 {
            file.parents = vec![format!("dir_{dir_idx:04}")];
        }
        if let Some(sd) = drive {
            file.drive_id = Some(sd.into());
        }
        files.push(file);
    }

    DriveTree::from_files(&files, &sds)
}

fn eval_fixture(fixture: serde_json::Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(kind) = fixture.get("kind").and_then(|v| v.as_str()) {
        return match kind {
            "tree_materialize" => eval_tree_materialize(fixture),
            "sync_v3" => eval_sync_v3(fixture),
            "change_stream" => eval_change_stream(fixture),
            "resumable_chunks" => eval_resumable_chunks(fixture),
            "sim_crash" => eval_sim_crash(fixture),
            "scale_tree" => eval_scale_tree(fixture),
            other => Err(format!("unknown fixture kind: {other}").into()),
        };
    }

    // Backward-compatible v0.1 fixture formats (01 & 02).
    if let Some(rf) = fixture.get("remote_files") {
        let items: Vec<DriveItem> = serde_json::from_value(rf.clone())?;
        let names = disambiguate_local_names(&items);
        let expected: Vec<String> =
            serde_json::from_value(fixture["expected_local_paths"].clone())?;
        Ok((names == expected, format!("names={names:?}")))
    } else {
        let b: Vec<DriveItem> = serde_json::from_value(fixture["baseline"].clone())?;
        let l: Vec<DriveItem> = serde_json::from_value(fixture["local"].clone())?;
        let r: Vec<DriveItem> = serde_json::from_value(fixture["remote"].clone())?;
        let acts = plan_drive_sync(&b, &l, &r);
        let expected: Vec<String> = serde_json::from_value(fixture["expected_actions"].clone())?;
        Ok((acts == expected, format!("actions={acts:?}")))
    }
}

fn eval_tree_materialize(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TreeMaterializeFixture = serde_json::from_value(fixture)?;
    let tree = DriveTree::from_files(&f.files, &f.shared_drives);
    let mat = tree.materialize(&f.config)?;
    let mat_rescan = tree.materialize(&f.config)?;

    let actual_paths: BTreeMap<String, String> = mat
        .entries
        .iter()
        .map(|(id, e)| (id.clone(), e.local_path.clone()))
        .collect();

    let mut ok = mat.is_bijective() && mat == mat_rescan && actual_paths == f.expected_paths;

    if let Some(exp_sc) = &f.expected_shortcuts {
        if &mat.shortcuts != exp_sc {
            ok = false;
        }
    }
    if let Some(exp_stubs) = &f.expected_stubs {
        for (id, expected_stub) in exp_stubs {
            let actual_stub = mat
                .entries
                .get(id)
                .and_then(|e| e.workspace.as_ref())
                .and_then(|w| w.stub_json.as_deref())
                .and_then(|raw| serde_json::from_str::<WorkspaceStub>(raw).ok());
            if actual_stub.as_ref() != Some(expected_stub) {
                ok = false;
            }
        }
    }
    if let Some(exp_mimes) = &f.expected_export_mimes {
        for (id, expected_mime) in exp_mimes {
            let actual_mime = mat
                .entries
                .get(id)
                .and_then(|e| e.workspace.as_ref())
                .and_then(|w| w.export_mime_type.as_deref());
            if actual_mime != Some(expected_mime.as_str()) {
                ok = false;
            }
        }
    }
    if let Some(exp_cycles) = &f.expected_parent_cycles {
        if &mat.parent_cycles != exp_cycles {
            ok = false;
        }
    }
    if let Some(exp_orphans) = &f.expected_orphans {
        let actual_orphans: Vec<String> = mat.orphaned_ids.iter().cloned().collect();
        if &actual_orphans != exp_orphans {
            ok = false;
        }
    }
    if let Some(exp_remote_names) = &f.expected_remote_names {
        for (id, expected_remote) in exp_remote_names {
            let actual_remote = mat.entries.get(id).map(|e| e.remote_name.as_str());
            if actual_remote != Some(expected_remote.as_str()) {
                ok = false;
            }
        }
    }

    let detail = format!(
        "entries={}, bijective={}, shortcuts={}, cycles={}",
        mat.entries.len(),
        mat.is_bijective(),
        mat.shortcuts.len(),
        mat.parent_cycles.len()
    );
    Ok((ok, detail))
}

fn eval_sync_v3(fixture: serde_json::Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SyncV3Fixture = serde_json::from_value(fixture)?;
    let plan = plan_sync_v3(&f.snapshot)?;
    let ok = plan.actions == f.expected_actions
        && plan.remote_tree.is_bijective()
        && plan.local_tree.is_bijective();
    let names: Vec<String> = plan.actions.iter().map(short_action_label).collect();
    Ok((ok, format!("actions={names:?}")))
}

fn short_action_label(a: &SyncAction) -> String {
    match a {
        SyncAction::Upload { file_id, .. } => format!("upload:{file_id}"),
        SyncAction::Download { file_id, .. } => format!("download:{file_id}"),
        SyncAction::UpdateRemote { file_id, .. } => format!("update_remote:{file_id}"),
        SyncAction::UpdateLocal { file_id, .. } => format!("update_local:{file_id}"),
        SyncAction::RenameLocal { file_id, .. } => format!("rename_local:{file_id}"),
        SyncAction::RenameRemote { file_id, .. } => format!("rename_remote:{file_id}"),
        SyncAction::MoveLocal { file_id, .. } => format!("move_local:{file_id}"),
        SyncAction::MoveRemote { file_id, .. } => format!("move_remote:{file_id}"),
        SyncAction::TrashLocal { file_id, .. } => format!("trash_local:{file_id}"),
        SyncAction::TrashRemote { file_id, .. } => format!("trash_remote:{file_id}"),
        SyncAction::PreserveConflictCopy {
            file_id, reason, ..
        } => format!("conflict:{file_id}:{reason:?}"),
        SyncAction::ResolveShortcut { file_id, .. } => format!("shortcut:{file_id}"),
    }
}

fn eval_change_stream(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ChangeStreamFixture = serde_json::from_value(fixture)?;
    let mut tree = DriveTree::new();
    for sd in f.shared_drives {
        tree.register_shared_drive(sd);
    }
    let summaries = tree.apply_change_pages(&f.pages)?;
    let mat = tree.materialize(&f.config)?;
    let actual_paths: BTreeMap<String, String> = mat
        .entries
        .iter()
        .map(|(id, e)| (id.clone(), e.local_path.clone()))
        .collect();
    let absent_ok = f
        .expected_absent_ids
        .iter()
        .all(|id| !mat.entries.contains_key(id));
    let ok = tree.page_token.as_deref() == Some(f.expected_final_token.as_str())
        && actual_paths == f.expected_paths
        && absent_ok
        && mat.is_bijective();
    Ok((
        ok,
        format!(
            "pages={}, final_token={:?}, active={}",
            summaries.len(),
            tree.page_token,
            mat.entries.len()
        ),
    ))
}

fn eval_resumable_chunks(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ResumableChunksFixture = serde_json::from_value(fixture)?;
    let mut ok = true;
    let mut total_chunks = 0usize;
    for case in &f.cases {
        let actual = plan_resumable_upload(case.total_bytes, case.chunk_size)?;
        total_chunks += actual.len();
        if actual != case.expected_chunks {
            ok = false;
        }
    }
    Ok((
        ok,
        format!("cases={}, total_chunks={total_chunks}", f.cases.len()),
    ))
}

fn eval_sim_crash(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SimCrashFixture = serde_json::from_value(fixture)?;
    let client_refs: Vec<&str> = f.clients.iter().map(String::as_str).collect();
    let mut sim =
        SyncSimulator::new(&client_refs, SyncPlanConfig::default()).with_page_size(f.page_size);
    for op in &f.ops {
        sim.apply_op(op)?;
    }
    let report = sim.run_to_convergence(16)?;
    let final_hashes: std::collections::BTreeSet<String> = sim
        .server
        .files
        .values()
        .filter(|file| !file.trashed)
        .filter_map(|file| file.md5_checksum.clone())
        .collect();
    let hashes_ok = f
        .expected_surviving_hashes
        .iter()
        .all(|h| final_hashes.contains(h));
    let ok = report.converged
        && report.all_paths_unique
        && report.zero_silent_data_loss
        && report.total_crashes_recovered >= f.expected_min_crashes_recovered
        && hashes_ok;
    Ok((
        ok,
        format!(
            "converged={}, crashes_recovered={}, active={}, conflicts={}",
            report.converged,
            report.total_crashes_recovered,
            report.active_file_count,
            report.conflict_copy_count
        ),
    ))
}

fn eval_scale_tree(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScaleTreeFixture = serde_json::from_value(fixture)?;
    let tree = build_scale_tree(f.folder_count, f.file_count);
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };
    let t0 = Instant::now();
    let mat1 = tree.materialize(&cfg)?;
    let mat_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mat2 = tree.materialize(&cfg)?;
    let ok = mat1.entries.len() == f.expected_total_entries && mat1.is_bijective() && mat1 == mat2;
    Ok((
        ok,
        format!(
            "items={}, bijective={}, materialize={mat_ms:.2} ms",
            mat1.entries.len(),
            mat1.is_bijective()
        ),
    ))
}

fn run_verify(strict: bool, live_oracle: bool) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::new();
    let mut passed = 0usize;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: serde_json::Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, detail) = eval_fixture(fixture)?;
        let elapsed_us = t0.elapsed().as_micros();
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            detail,
        });
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        live_oracle,
        cases: results,
    };

    fs::write(
        "parity/parity-report.json",
        serde_json::to_string_pretty(&report)?,
    )?;

    let mut md = format!(
        "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%)\n\n| Case | Status | Time (us) | Detail |\n|---|---|---:|---|\n",
        report.repo, report.upstream, report.passed, report.total, report.pass_rate_pct
    );
    for c in &report.cases {
        let icon = if c.passed { "PASS" } else { "FAIL" };
        md.push_str(&format!(
            "| `{}` | {icon} | {} | {} |\n",
            c.id,
            c.elapsed_us,
            c.detail.replace('|', "\\|")
        ));
    }
    fs::write("PARITY.md", md)?;
    println!(
        "Parity: {}/{} ({:.1}%)",
        report.passed, report.total, report.pass_rate_pct
    );

    if strict && passed != total {
        return Err(format!("parity gate failed: {}/{}", passed, total).into());
    }
    Ok(())
}

fn read_peak_rss_mb() -> Option<f64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

fn run_bench() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Dedicated 5,000-item Drive tree materialization benchmark (10 iterations).
    let scale_tree = build_scale_tree(50, 4950);
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };
    let mut scale_total_ms = 0.0f64;
    let iters = 10usize;
    for _ in 0..iters {
        let t0 = Instant::now();
        let mat = scale_tree.materialize(&cfg)?;
        assert_eq!(mat.entries.len(), 5000);
        assert!(mat.is_bijective());
        scale_total_ms += t0.elapsed().as_secs_f64() * 1000.0;
    }
    let scale_avg_ms = scale_total_ms / (iters as f64);
    let items_per_sec = 5000.0 / (scale_avg_ms / 1000.0);
    println!(
        "5,000-item Drive tree materialization: avg {:.2} ms/run ({:.0} items/sec over {} runs)",
        scale_avg_ms, items_per_sec, iters
    );

    // 2. Full parity corpus benchmark (20 full iterations across all 17 fixtures including 5k tree).
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string("parity/manifest.json")?)?;
    let loaded: Vec<serde_json::Value> = manifest
        .cases
        .iter()
        .map(|c| {
            let raw = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
            Ok::<_, Box<dyn std::error::Error>>(serde_json::from_str(&raw)?)
        })
        .collect::<Result<_, _>>()?;

    let t0 = Instant::now();
    let corpus_iters = 20usize;
    for _ in 0..corpus_iters {
        for fixture in &loaded {
            let (ok, detail) = eval_fixture(fixture.clone())?;
            if !ok {
                return Err(format!("bench parity failure: {detail}").into());
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{} full parity corpus iterations ({} fixtures each) completed in {:.2} ms ({:.2} ms/iter)",
        corpus_iters,
        loaded.len(),
        elapsed_ms,
        elapsed_ms / (corpus_iters as f64)
    );

    if let Some(rss_mb) = read_peak_rss_mb() {
        println!("Peak RSS (VmHWM): {:.2} MiB", rss_mb);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => run_verify(strict, live_oracle),
        Command::Bench => run_bench(),
    }
}
