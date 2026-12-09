# google-drive-desktop-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Google Drive for Desktop.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust Google Drive desktop sync engine built around Google Drive API v3 (`changes.list`, resumable `308` chunked uploads, streaming MD5 downloads, Workspace `/export`), a persistent SQLite WAL sync database, an ID-addressed virtual filesystem graph, and a verified three-way state machine.

**Why:** Google Drive for Desktop consumes gigabytes of RAM, burns CPU re-scanning large mounts, and struggles with duplicate sibling filenames, shortcut cycles, and Shared Drives.

---

## Copy-Paste Prompt to Accelerate Development (Claude Code / Codex / Gemini CLI / Antigravity / Cursor)

Paste this prompt directly into your coding agent after cloning the repo to implement the next highest-impact feature and prove 100% parity automatically:

```text
Clone and work on https://github.com/louismarie/google-drive-desktop-rs.

1. Read AGENTS.md, PARITY.md, and parity/manifest.json first.
2. Run `./scripts/verify-parity.sh` to see the current parity score, failing/unimplemented cases, and stability checks.
3. Pick the highest-priority unimplemented parity category from PARITY.md (or add real edge-case fixtures recorded from the upstream oracle: `google-drive-desktop-rs sync --dry-run`).
4. Implement the missing behavior in pure, idiomatic Rust inside `crates/gdrive_desktop-core` and wire it into `crates/gdrive_desktop-cli`:
   - Zero `unsafe` code, zero `.unwrap()`/`.expect()` in library code, deterministic outputs.
   - Add unit tests, proptest fuzz/property tests, and differential parity cases proving exact behavioral equivalence.
5. Run `./scripts/verify-parity.sh` (which runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, the differential parity harness, and updates `PARITY.md`).
6. Do not mark the task done until every gate passes with zero regressions. Open a PR with the before/after PARITY.md diff and benchmark numbers (`./scripts/bench.sh`).
```

---

## Current Parity & Benchmark Snapshot (v0.2.0 — Pass 2)

| Metric | Result |
|---|---|
| **Parity Corpus Score** | **28 / 28 (100.0%)** — see [PARITY.md](./PARITY.md) |
| **Core Unit Tests** | **42 / 42 PASS** (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/unchecked indexing in lib) |
| **Live 2-Client HTTP Disk Tests** | **7 / 7 PASS** (real SQLite WAL DBs + live TCP/HTTP Drive v3 mock server + `308` crash recovery) |
| **CLI Integration Tests** | **3 / 3 PASS** (`plan`, `tree`, `sync --dry-run` & apply with conflict copy preservation) |
| **Randomized Fuzzing (`proptest`)** | **6 suites PASS** (`PROPTEST_CASES=1000` verified — Drive v3 change streams, multi-client crash traces, sanitizer, chunks, streaming MD5, `Range` header parser) |
| **5,000-Item Tree Materialization** | **27.92 ms/run** (**179,094 items/sec** avg over 10 release runs) |
| **Full 28-Fixture Corpus (20 runs)** | **944.94 ms/iter** (includes live HTTP server, SQLite WAL, 600 KiB `308` upload recovery & 5k tree) |
| **Peak RSS (`VmHWM`)** | **26.55 MiB** |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`), **live two-client on-disk HTTP integration tests**, and **property-based stability tests** (`proptest`):

- **Oracle:** Deterministic Drive v3 sync state-machine oracle + real stateful in-process HTTP Google Drive API v3 mock server (`changes.list`, `fileId`-keyed duplicate siblings, Shared Drives, Shortcuts, Workspace `/export`, `308 Resume Incomplete` chunked uploads, `403`/`429`/`5xx` fault injection) + SQLite WAL persistence + multi-client crash-safe `proptest` fuzzing.
- **Modes:**
  - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all 28 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs the parity verification harness in live-oracle mode.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, live HTTP tests, parity harness, release binary check).
  - `./scripts/bench.sh` — reproducible latency and peak-RSS benchmark suite.

### Parity Matrix Targets

- [x] Persistent SQLite WAL sync database (`rusqlite` bundled): `startPageToken` per My Drive & per Shared Drive (`driveId`), ID-indexed metadata (`file_id`, `parent_id`, `drive_id`, `remote_name`, `local_rel_path`, `mime_type`, `md5_checksum`, `size`, `mtime_ns`, `trashed`, `shortcut_target_id`, `placeholder_mode`), atomic transactions, and crash-surviving pending resumable upload sessions
- [x] Real Google Drive API v3 HTTP client: `changes/startPageToken`, paginated `changes.list` (`includeItemsFromAllDrives=true&supportsAllDrives=true`), streaming `?alt=media` downloads with O(1)-RAM RFC 1321 MD5 verification & atomic temp-file rename, `/export?mimeType=...` vs `.gdoc`/`.gsheet` stubs, `POST`/`PATCH` `?uploadType=resumable` + 256 KiB chunked `PUT` (`308 Resume Incomplete` + `Content-Range: bytes */total` crash probe), `PATCH /drive/v3/files/{fileId}` (rename, `addParents`/`removeParents`, `trashed`), and automatic `403 userRateLimitExceeded` / `429` / `5xx` exponential backoff
- [x] Real on-disk two-client live HTTP sync & crash-recovery suite (`client_a/` & `client_b/` with independent SQLite WAL DBs): duplicate sibling `Report.pdf` materialization without overwrite, forced mid-resumable-upload crash + `308` resume + MD5 match, remote trash vs local edit preservation, Workspace stub vs `.docx`/`.xlsx`/`.pptx` export, Shared Drive isolation, and circular shortcut cycle breaking
- [x] ID-addressed tree model: deterministic sibling duplicate disambiguation (`Report.pdf`, `Report (f2).pdf`, adversarial collision safety), OS-illegal & Windows reserved filename escaping preserving remote `name` by `fileId`
- [x] Three-way conflict resolution (remote trash vs local edit protection, edit-edit conflict copies, rename/move tracking by `fileId`) + multi-client crash-safe sync simulator & `proptest` fuzz gate (`PROPTEST_CASES=1000`)
- [ ] Interactive OAuth2 PKCE login flow + native OS VFS/FUSE/FileProvider mount daemon

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Compute a deterministic three-way Drive v3 sync plan from a state JSON file
google-drive-desktop-rs plan --state state.json --json

# Materialize and inspect a disambiguated virtual filesystem tree from changes.list JSON
google-drive-desktop-rs tree --changes changes.json
google-drive-desktop-rs tree --changes changes.json --export-office

# Synchronize a local directory against a live Drive v3 HTTP endpoint with SQLite WAL state
google-drive-desktop-rs sync --local ./my_drive --drive-url https://www.googleapis.com --db ./sync.db --bearer-token "$TOKEN"
google-drive-desktop-rs sync --local ./my_drive --drive-url http://127.0.0.1:8080 --db ./sync.db --export-office

# Sync a local directory against an offline mock remote directory (dry-run or apply)
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir --dry-run
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir
```

## Workspace Layout

```text
google-drive-desktop-rs/
├── crates/
│   ├── gdrive_desktop-core/     # Pure Rust Drive v3 engine, SQLite WAL DB, live HTTP client, on-disk sync + 42 unit & 6 proptest suites
│   ├── gdrive_desktop-cli/      # CLI binary (`google-drive-desktop-rs`: plan, tree, sync --drive-url / --mock-remote)
│   └── gdrive_desktop-parity/   # Stateful HTTP Drive v3 mock server, 2-client disk sync tests, 28-fixture parity runner & bench
├── parity/
│   ├── manifest.json            # 28-case fixture registry
│   ├── parity-report.json       # Machine-readable parity report
│   └── fixtures/                # Drive v3, SQLite WAL, HTTP resumable/backoff & live 2-client disk sync fixtures
├── scripts/
│   ├── verify-parity.sh         # Complete verification gate (used by CI & agents)
│   └── bench.sh                 # Latency & peak-RSS benchmark runner
├── AGENTS.md                    # Rules & workflow for AI coding agents
├── PARITY.md                    # Auto-generated parity scoreboard
└── .github/workflows/
    ├── ci.yml                   # Automated CI & parity gate
    └── release.yml              # Multi-platform release binary builder
```

## Quickstart

```bash
PROPTEST_CASES=1000 cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
