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

## Current Parity & Benchmark Snapshot (v0.3.0 — Pass 3)

| Metric | Result |
|---|---|
| **Parity Corpus Score** | **41 / 41 (100.0%)** — see [PARITY.md](./PARITY.md) |
| **Core Unit Tests** | **54 / 54 PASS** (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/unchecked indexing in lib) |
| **Live HTTP & Watch Daemon Tests** | **13 / 13 PASS** (real SQLite WAL DBs, live `WatchDaemon` OS + poll fallback, Shared Drive 403/capabilities, `410`/`400` resync, security confinement, `308` crash recovery) |
| **CLI Integration Tests** | **5 / 5 PASS** (`plan`, `tree`, `sync`, `watch` flags & Shared Drive read-only enforcement) |
| **Randomized Fuzzing (`proptest`)** | **10 suites PASS** (`PROPTEST_CASES=1000` verified — adversarial Drive v3 JSON & confinement, Shared Drive capability matrices, `410` resync dirty-edit preservation, watch event coalescer, change streams, crash traces, sanitizer, chunks, streaming MD5, `Range` parser) |
| **5,000-Item Tree Materialization** | **56.61 ms/run** (**88,317 items/sec** avg over 10 release runs) |
| **10,000-Item Tree Materialization** | **108.64 ms/run** (**92,045 items/sec** avg over 10 release runs) |
| **10,000-Row SQLite WAL Bulk Commit / Reload** | **381.51 ms** commit / **26.19 ms** full reload |
| **Full 41-Fixture Corpus (5 runs)** | **7,163.85 ms/iter** (includes live `WatchDaemon` tests, HTTP server, SQLite WAL, `308` recovery, `410`/`400` resyncs, 5k & 10k trees) |
| **Peak RSS (`VmHWM`)** | **62.94 MiB** |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`), **live two-client on-disk HTTP & watch daemon integration tests**, and **property-based stability tests** (`proptest`):

- **Oracle:** Deterministic Drive v3 sync state-machine oracle + real stateful in-process HTTP Google Drive API v3 mock server (`changes.list`, `fileId`-keyed duplicate siblings, Shared Drives capabilities/roles, Shortcuts, Workspace `/export`, `308 Resume Incomplete` chunked uploads, `403`/`410`/`429`/`5xx` fault & token-expiry injection) + SQLite WAL persistence + live `WatchDaemon` + `proptest` fuzzing.
- **Modes:**
  - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all 41 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs the parity verification harness in live-oracle mode.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, live HTTP tests, parity harness, release binary check).
  - `./scripts/bench.sh` — reproducible 5k/10k tree, SQLite WAL, latency, and peak-RSS benchmark suite.

### Parity Matrix Targets

- [x] **Continuous Watch Daemon (`watch` subcommand & event coalescer):** OS native filesystem watcher (`notify`) + automatic deterministic `PollWatcher` fallback, burst debouncing (`debounce_ms` + anti-starvation `max_batch_wait_ms`), atomic editor-save coalescing (suppressing `.swp`/`~`/`.tmp`/`___jb_tmp___`/`~$*`/`.goutputstream-*`/`4913` until renamed into place), ephemeral create+delete cancellation, echo suppression, periodic remote polling, and graceful shutdown
- [x] **Shared Drives (`supportsAllDrives=true`) Capabilities & Role Enforcement:** Full Drive v3 `capabilities` (`canEdit`, `canDelete`, `canTrash`, `canRename`, `canAddChildren`, `canMoveItemWithinDrive`) across `reader`, `commenter`, `writer`, `fileOrganizer`, and `organizer` roles — proactive enforcement plus reactive dynamic-403 fallback with zero infinite 403 retry loops, local edit preservation in `.gdrive-local-copies/`, canonical read-only restoration, and persistent SQLite `audit_log`
- [x] **Expired `pageToken` (`410 Gone` / `400 invalidPageToken`) Full Resync Recovery:** Automatic detection across My Drive & Shared Drives, full `files.list` re-enumeration + delta drain reconciled against SQLite WAL baseline to protect local dirty edits from silent overwrite, then seamless resumption of incremental `changes.list`
- [x] **Adversarial Security & OS Edge-Case Hardening:** Strict path confinement (`confine_relative_path`) blocking traversal (`../../etc/passwd`), NUL/slash/Bidi injection, Windows reserved device names (`CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`), >200-byte filename truncation, multi-parent & circular folder graphs, and `lstat`-based safe local disk scanning (never following escaping/cyclic symlinks or hanging on POSIX FIFOs/devices)
- [x] **Persistent SQLite WAL sync database (`rusqlite` bundled):** `startPageToken` per My Drive & per Shared Drive (`driveId`), ID-indexed metadata + persisted capabilities/roles, atomic transactions, `audit_log`, and crash-surviving pending resumable upload sessions
- [x] **Real Google Drive API v3 HTTP client:** `changes/startPageToken`, paginated `changes.list`, streaming `?alt=media` downloads with O(1)-RAM RFC 1321 MD5 verification & atomic temp-file rename, `/export?mimeType=...` vs `.gdoc`/`.gsheet` stubs, `POST`/`PATCH` `?uploadType=resumable` + 256 KiB chunked `PUT` (`308 Resume Incomplete` + `Content-Range: bytes */total` crash probe), `PATCH /drive/v3/files/{fileId}`, and automatic `403 userRateLimitExceeded` / `429` / `5xx` exponential backoff
- [x] **ID-addressed tree model & three-way conflict resolution:** Deterministic sibling duplicate disambiguation, Workspace placeholders/exports, shortcut cycle breaking, zero silent data loss, and 10,000-item tree + SQLite WAL scale proof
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

# Run the continuous watch daemon with debouncing, atomic editor-save coalescing, and remote polling
google-drive-desktop-rs watch --local ./my_drive --drive-url https://www.googleapis.com --db ./sync.db --debounce-ms 250 --poll-interval-ms 5000
google-drive-desktop-rs watch --local ./my_drive --drive-url http://127.0.0.1:8080 --poll-fallback --max-cycles 10 --json

# Sync a local directory against an offline mock remote directory (dry-run or apply)
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir --dry-run
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir
```

## Workspace Layout

```text
google-drive-desktop-rs/
├── crates/
│   ├── gdrive_desktop-core/     # Pure Rust Drive v3 engine, SQLite WAL DB, HTTP client, WatchDaemon, security confinement + 54 unit & 10 proptest suites
│   ├── gdrive_desktop-cli/      # CLI binary (`google-drive-desktop-rs`: plan, tree, sync, watch)
│   └── gdrive_desktop-parity/   # Stateful HTTP Drive v3 mock server, 13 live HTTP/watch tests, 41-fixture parity runner & 10k scale bench
├── parity/
│   ├── manifest.json            # 41-case fixture registry
│   ├── parity-report.json       # Machine-readable parity report
│   └── fixtures/                # Drive v3, WatchDaemon, Shared Drive roles, 410/400 resync, security, SQLite WAL & 10k scale fixtures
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
