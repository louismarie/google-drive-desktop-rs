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

## Current Parity & Benchmark Snapshot (v0.4.0 — Pass 4)

| Metric | Result |
|---|---|
| **Parity Corpus Score** | **56 / 56 (100.0%)** — see [PARITY.md](./PARITY.md) |
| **Core Unit Tests** | **60 / 60 PASS** (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/unchecked indexing in lib) |
| **Live HTTP & Watch Daemon Tests** | **17 / 17 PASS** (Stream Files LRU cache/hydration, HTTP `Range` download resume & version-change restart, OAuth2 `401` refresh + `0600` token store, Workspace stale export re-sync & `convert=true` upload, live `WatchDaemon` OS + poll fallback, Shared Drive 403/capabilities, `410`/`400` resync, security confinement, `308` crash recovery) |
| **CLI Integration Tests** | **6 / 6 PASS** (`plan`, `tree`, `sync`, `hydrate`, `evict-cache`, `watch` flags & Shared Drive read-only enforcement) |
| **Randomized Fuzzing (`proptest`)** | **16 suites PASS** (`PROPTEST_CASES=2000` verified — 99 workspace tests total: Stream Files LRU dirty/pinned protection, streaming SHA-256 & MD5, `Content-Range` & `Range` parsers, Workspace stub/conversion matrix, OAuth secret redaction, deterministic jitter backoff, adversarial Drive v3 JSON & confinement, Shared Drive capability matrices, `410` resync, watch coalescer, change streams, crash traces, sanitizer, chunks) |
| **5,000-Item Tree Materialization** | **51.51 ms/run** (**97,072 items/sec** avg over 10 release runs) |
| **10,000-Item Tree Materialization** | **105.20 ms/run** (**95,056 items/sec** avg over 10 release runs) |
| **10,000-Row SQLite WAL Bulk Commit / Reload** | **271.53 ms** commit / **30.13 ms** full reload |
| **Full 56-Fixture Corpus (5 runs)** | **5,109.59 ms/iter** (includes Stream Files hydration/eviction, HTTP `Range` resume, OAuth2 `401` refresh, Workspace export matrix, live `WatchDaemon`, SQLite WAL, `308` recovery, `410`/`400` resyncs, 5k & 10k trees) |
| **Peak RSS (`VmHWM`)** | **69.64 MiB** |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`), **live two-client on-disk HTTP & watch daemon integration tests**, and **property-based stability tests** (`proptest`):

- **Oracle:** Deterministic Drive v3 sync state-machine oracle + real stateful in-process HTTP Google Drive API v3 mock server (`changes.list`, `fileId`-keyed duplicate siblings, Shared Drives capabilities/roles, Shortcuts, Workspace `/export`, `308 Resume Incomplete` chunked uploads, `403`/`410`/`429`/`5xx` fault & token-expiry injection) + SQLite WAL persistence + live `WatchDaemon` + `proptest` fuzzing.
- **Modes:**
  - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all 56 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs the parity verification harness in live-oracle mode.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, live HTTP tests, parity harness, release binary check).
  - `./scripts/bench.sh` — reproducible 5k/10k tree, SQLite WAL, latency, and peak-RSS benchmark suite.

### Parity Matrix Targets

- [x] **Stream Files Mode (LRU Cache Budget, Hydration/Dehydration & Offline Pinning):** Per-file residency tracking (`CloudStub`, `Cached`, `PinnedOffline`) in SQLite WAL, on-demand `hydrate <file-id|path>` (streaming HTTP `Range` download with MD5 + SHA-256 verification and atomic temp swap), offline pinning (`--pin`), and `evict-cache --limit-bytes <N>` deterministic LRU dehydration guaranteeing locally dirty/unsynced and `PinnedOffline` files are NEVER evicted (zero data loss)
- [x] **Bidirectional Google Workspace Matrix & `.gdoc`/`.gsheet`/`.gslides` Stub Parity:** Full export matrix (`Docs -> docx/pdf/md`, `Sheets -> xlsx/csv/ods`, `Slides -> pptx/pdf`, `Drawings -> svg/png`), automatic stale-export re-sync on `modifiedTime` / `version` bump, exact `.gdoc`/`.gsheet`/`.gslides` JSON shortcut stub round-trip, and upload conversion hints (`convert: true` MIME mapping)
- [x] **Hardened Transfer Engine & OAuth2 Refresh Lifecycle:** Resumable `.part` downloads via HTTP `Range: bytes=<offset>-` (`206 Partial Content`) with remote `version`/`md5Checksum` consistency check (cleanly restarting from byte `0` on mid-download mutation), O(1)-RAM streaming MD5 + SHA-256 integrity verification, token-bucket bandwidth throttling (`--max-upload-bps`, `--max-download-bps`), bounded concurrent transfer pool, `403 userRateLimitExceeded` / `429` / `503` exponential backoff with deterministic jitter, OAuth2 `401` token refresh with `0600` atomic token storage, zero-secret-leak redaction in logs/errors/SQLite, and multi-account isolation
- [x] **Continuous Watch Daemon (`watch` subcommand & event coalescer):** OS native filesystem watcher (`notify`) + automatic deterministic `PollWatcher` fallback, burst debouncing (`debounce_ms` + anti-starvation `max_batch_wait_ms`), atomic editor-save coalescing (suppressing `.swp`/`~`/`.tmp`/`___jb_tmp___`/`~$*`/`.goutputstream-*`/`4913` until renamed into place), ephemeral create+delete cancellation, echo suppression, periodic remote polling, and graceful shutdown
- [x] **Shared Drives (`supportsAllDrives=true`) Capabilities & Role Enforcement:** Full Drive v3 `capabilities` (`canEdit`, `canDelete`, `canTrash`, `canRename`, `canAddChildren`, `canMoveItemWithinDrive`) across `reader`, `commenter`, `writer`, `fileOrganizer`, and `organizer` roles — proactive enforcement plus reactive dynamic-403 fallback with zero infinite 403 retry loops, local edit preservation in `.gdrive-local-copies/`, canonical read-only restoration, and persistent SQLite `audit_log`
- [x] **Expired `pageToken` (`410 Gone` / `400 invalidPageToken`) Full Resync Recovery:** Automatic detection across My Drive & Shared Drives, full `files.list` re-enumeration + delta drain reconciled against SQLite WAL baseline to protect local dirty edits from silent overwrite, then seamless resumption of incremental `changes.list`
- [x] **Adversarial Security & OS Edge-Case Hardening:** Strict path confinement (`confine_relative_path`) blocking traversal (`../../etc/passwd`), NUL/slash/Bidi injection, Windows reserved device names (`CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`), >200-byte filename truncation, multi-parent & circular folder graphs, and `lstat`-based safe local disk scanning (never following escaping/cyclic symlinks or hanging on POSIX FIFOs/devices)
- [x] **Persistent SQLite WAL sync database (`rusqlite` bundled):** `startPageToken` per My Drive & per Shared Drive (`driveId`), ID-indexed metadata + residency/LRU/capabilities/roles, atomic transactions, `audit_log` (with automatic secret redaction), and crash-surviving pending resumable upload & download sessions
- [x] **ID-addressed tree model & three-way conflict resolution:** Deterministic sibling duplicate disambiguation, Workspace placeholders/exports, shortcut cycle breaking, zero silent data loss, and 10,000-item tree + SQLite WAL scale proof
- [ ] Interactive OAuth2 PKCE browser login flow + native OS VFS/FUSE/FileProvider mount daemon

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

# Synchronize in Stream Files mode with bandwidth throttling, hydrate/pin on demand, and enforce LRU budget
google-drive-desktop-rs sync --local ./my_drive --drive-url https://www.googleapis.com --stream-files --max-download-bps 5242880 --max-upload-bps 2097152
google-drive-desktop-rs hydrate "Shared Drives/Engineering/Spec.pdf" --local ./my_drive --drive-url https://www.googleapis.com --pin
google-drive-desktop-rs evict-cache --local ./my_drive --limit-bytes 1073741824 --json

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
│   ├── gdrive_desktop-core/     # Pure Rust Drive v3 engine, Stream Files LRU cache, SQLite WAL DB, HTTP Range/OAuth2 client, WatchDaemon, security confinement + 60 unit & 16 proptest suites
│   ├── gdrive_desktop-cli/      # CLI binary (`google-drive-desktop-rs`: plan, tree, sync, hydrate, evict-cache, watch)
│   └── gdrive_desktop-parity/   # Stateful HTTP Drive v3 + OAuth2 mock server, 17 live HTTP/watch tests, 56-fixture parity runner & 10k scale bench
├── parity/
│   ├── manifest.json            # 56-case fixture registry
│   ├── parity-report.json       # Machine-readable parity report
│   └── fixtures/                # Stream Files LRU, Workspace export matrix, HTTP Range resume, OAuth2 401 refresh, WatchDaemon, Shared Drives, 410/400 resync, security, SQLite WAL & 10k scale fixtures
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
PROPTEST_CASES=2000 cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
