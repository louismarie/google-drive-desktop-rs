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

## Current Parity & Benchmark Snapshot (v0.7.0 — Pass 7)

| Metric | Result |
|---|---|
| **Parity Corpus Score** | **126 / 126 (100.0%)** — see [PARITY.md](./PARITY.md) |
| **Core Unit Tests** | **73 / 73 PASS** (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/unchecked indexing in lib) |
| **Live HTTP, VFS, 3-Client Chaos & Watch Tests** | **24 / 24 PASS** (Drive v3 `q=` local query engine, mass-delete circuit breaker, `share` ACL grant/revoke, `trash` restore with disambiguation, `scrub` bit-rot detection & auto-rehydration, live POSIX VFS <-> Drive v3 HTTP round-trip with Stream Files hydration, HTTP `Range` partial reads, `create`/`write`/`truncate`/`flush`, `rename`/`mkdir`/`unlink`/`rmdir`, duplicate-name disambiguation, read-only Shared Drive `EACCES`, CAS dedup/COW/GC, Drive v3 `comments.list` + Workspace sidecar export, `appProperties`/`properties` & `modifyLabels`, cross-drive shortcut RBAC, 3-client real-disk chaos convergence, conflict resolver strategies, Drive v3 revisions list/restore/`keepForever`, `403 storageQuotaExceeded` / `teamDriveFileLimitExceeded` pause & auto-resume, Stream Files LRU cache/hydration, OAuth2 `401` refresh + `0600` token store, Workspace stale export re-sync & `convert=true`, live `WatchDaemon`, security confinement) |
| **CLI Integration Tests** | **9 / 9 PASS** (`plan`, `tree`, `sync`, `hydrate`, `evict-cache`, `watch`, `conflicts`, `resolve`, `revisions`, `about`, `status --json`, `doctor --repair`, `metrics`, `search`, `trash`, `share`, `scrub`) |
| **Randomized Fuzzing (`proptest`)** | **28 suites PASS** (`PROPTEST_CASES=2000` verified — 134 workspace tests total: Drive v3 `q=` SQLite-vs-AST differential equivalence, arbitrary `q=` fuzzing & SQL-injection safety, mass-delete circuit breaker exact rational threshold, randomized POSIX VFS model checking, CAS dedup/COW/GC invariants, Drive v3 `appProperties` validation & diff round-trip, cross-drive shortcut cycle/capability enforcement, comments export permutation determinism, quota/permission classifier mutual exclusion, Drive v3 revision & storageQuota string/int serde, Prometheus label escaping & exposition format, remote untrash/restore safety, Stream Files LRU dirty/pinned protection, streaming SHA-256 & MD5, `Content-Range` & `Range` parsers, Workspace stub/conversion matrix, OAuth secret redaction, deterministic jitter backoff, adversarial Drive v3 JSON & confinement, Shared Drive capability matrices, `410` resync, watch coalescer, change streams, crash traces, sanitizer, chunks) |
| **5,000-Item Tree Materialization** | **66.91 ms/run** (**74,723 items/sec** avg over 10 release runs) |
| **10,000-Item Tree Materialization** | **165.52 ms/run** (**60,415 items/sec** avg over 10 release runs) |
| **10,000-Row SQLite WAL Bulk Commit / Reload** | **673.50 ms** commit / **81.61 ms** full reload |
| **20,000-Item Tree Materialization** | **341.70 ms/run** (**58,531 items/sec** avg over 10 release runs) |
| **20,000-Row SQLite WAL Bulk Commit / Reload** | **1,307.63 ms** commit / **162.39 ms** full reload |
| **50,000-Item Tree Materialization** | **885.09 ms/run** (**56,491 items/sec** avg over 5 release runs) |
| **50,000-Row SQLite WAL Bulk Commit / Reload** | **3,535.12 ms** commit / **402.96 ms** full reload |
| **50,000-Row Local `q=` Indexed Search** | **`in parents` 1.35 ms** (`1,353.3 us`, 99 hits) / **`appProperties has` 1.36 ms** (`1,358.3 us`, 100 hits) avg over 100 release runs (zero network round-trips) |
| **Full 126-Fixture Corpus (5 runs)** | **25,205.03 ms/iter** (includes Drive v3 `q=` local query engine, mass-delete circuit breaker, `share` ACLs, `trash` restore, `scrub` bit-rot verifier, POSIX VFS projection engine & live HTTP VFS round-trips, CAS dedup/COW/GC, Drive v3 comments/labels/`appProperties`, cross-drive shortcuts, 3-client real-disk chaos convergence, conflict resolver strategies, Drive v3 revisions list/restore/`keepForever`, `403 storageQuotaExceeded` / `teamDriveFileLimitExceeded`, `status --json`, `doctor`, Prometheus `/metrics`, Stream Files LRU, HTTP `Range` resume, OAuth2 `401` refresh, Workspace export matrix, live `WatchDaemon`, SQLite WAL, `308` recovery, `410`/`400` resyncs, and 5k/10k/20k/50k trees) |
| **Peak RSS (`VmHWM`)** | **281.49 MiB** (at 50,000-item scale) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`), **live two-client on-disk HTTP & watch daemon integration tests**, and **property-based stability tests** (`proptest`):

- **Oracle:** Deterministic Drive v3 sync state-machine oracle + real stateful in-process HTTP Google Drive API v3 mock server (`changes.list`, `fileId`-keyed duplicate siblings, Shared Drives capabilities/roles, Shortcuts, Workspace `/export`, `308 Resume Incomplete` chunked uploads, `permissions` ACLs, `revisions`, `comments`, `modifyLabels`, `403`/`410`/`429`/`5xx` fault & token-expiry injection) + SQLite WAL persistence + AST-vs-SQLite `q=` differential oracle + live `WatchDaemon` + `proptest` fuzzing.
- **Modes:**
  - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all 126 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs the parity verification harness in live-oracle mode.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, live HTTP tests, parity harness, release binary check).
  - `./scripts/bench.sh` — reproducible 5k/10k/20k/50k tree, SQLite WAL, indexed `q=` search, latency, and peak-RSS benchmark suite.

### Parity Matrix Targets

- [x] **Drive v3 `q=` Local Query Compiler & Indexed Search (`query.rs`, `search` CLI):** Zero-network recursive-descent parser + parameterized SQLite compiler (`=`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `in parents`, `in owners`, `appProperties has`, `properties has`, `fullText contains`, `starred`, `sharedWithMe`, `trashed`, `modifiedTime`, `and`/`or`/`not`/parentheses) backed by covering `item_parents`, `item_properties`, and partial SQLite indexes; strictly rejects SQL injection and malformed queries (`MAX_QUERY_LEN`/`MAX_QUERY_DEPTH`/`MAX_QUERY_TOKENS`), and is differentially verified 100% equivalent to the in-memory AST evaluator across 26 queries + 2,000 `proptest` cases (~1.35 ms over 50,000 rows)
- [x] **Mass-Delete Safety Circuit Breaker (`--max-delete-percent`, `--allow-mass-delete`):** Exact rational threshold guard halting destructive local or remote delete bursts before any remote trash or local removal executes, recording an `audit_log` entry and allowing explicit operator override (`--allow-mass-delete`) without silent data loss
- [x] **Drive v3 Trash Management & Sharing/Permissions ACL CLI (`trash`, `share`):** `trash list` & `trash restore` (`trashed=false`) with automatic duplicate-sibling disambiguation preserving existing active files; `share list` / `share grant` (`user`/`group`/`domain`/`anyone` across `reader`/`commenter`/`writer`/`fileOrganizer`/`organizer`) / `share revoke` with owner-deletion protection and read-only ACL enforcement
- [x] **Offline Bit-Rot Integrity Scrubber & Auto-Repair (`scrub.rs`, `scrub` CLI):** Streaming MD5/SHA-256 verification of hydrated local files and CAS blobs detecting silent bit-rot, truncation, and missing files; `--repair` quarantines corrupt CAS blobs and resets corrupt clean files to `CloudStub`, `--rehydrate` re-downloads verified content from Drive v3 while strictly preserving `PinnedOffline` state and never clobbering dirty local edits

- [x] **Pure-Rust POSIX VFS Projection Engine (`vfs.rs`):** Deterministic inode-mapped POSIX VFS layer (`lookup`, `getattr`, `readdir`, `open`, `read` with transparent on-demand Stream Files HTTP hydration + `Range` `206 Partial Content` partial reads, `create`, `write` dirty COW staging, `truncate`, `rename`, `unlink`, `mkdir`, `rmdir`, `flush`, `release`) directly over Google Drive's ID-addressed graph; preserves exact bijective sibling disambiguation (`Report.pdf` / `Report (f2).pdf`), enforces `EACCES` on read-only Shared Drives (`canEdit=false`) and Workspace stub immutability, and verifies end-to-end live VFS <-> Drive v3 HTTP round-trips + randomized `proptest` VFS model checking
- [x] **Content-Addressed Deduplicated Stream Cache (`cas.rs`):** Deduplicates cached stream blobs on disk by `(md5Checksum, sha256)` with copy-on-write edit isolation (mutating one file never affects siblings sharing the same blob), atomic `cas-index.json` persistence, full integrity verification (`verify_integrity`), and reference-counted `gc` strictly protecting `PinnedOffline` and dirty writeback entries
- [x] **Drive v3 Comments, Labels, `appProperties`/`properties` & Cross-Drive Shortcuts:** Paginated Drive v3 `comments.list` / `comments.create` + deterministic Markdown/JSON sidecar export alongside Workspace documents, custom `appProperties`/`properties` validation (124-byte UTF-8 / 30+30 caps) & `diff_properties` null-delete sync, `POST .../modifyLabels` with SQLite WAL persistence, and cross-drive shortcuts (My Drive -> Shared Drive file/folder with inherited target capabilities, transparent folder traversal, and `ELOOP`/`ENOENT` cycle & dangling-target safety)
- [x] **3-Client Real-Disk Chaos Convergence & Conflict Resolver CLI (`conflicts`, `resolve`):** Live 3-client concurrent disk sync across duplicate-name creations, Shared Drive edits/moves, trash/restore, `410` pageToken resets, and mid-upload crashes converging with two-phase collision-free path alignment and zero silent data loss; persistent SQLite WAL conflict tracking plus `resolve <id|path> --strategy keep-local|keep-remote|keep-both` cleanly updating SQLite WAL, local disk, and Drive v3
- [x] **Drive v3 Revision History, Point-in-Time Restore & `403 storageQuotaExceeded` Recovery:** Real Drive v3 `GET /drive/v3/files/{id}/revisions`, `GET /drive/v3/files/{id}/revisions/{revId}?alt=media`, and `PATCH .../revisions/{revId}` (`keepForever`) with safe point-in-time restore that automatically backs up dirty local edits to `.gdrive-local-copies/`; `403 storageQuotaExceeded` & `403 teamDriveFileLimitExceeded` per-drive upload pause keeping local edits intact and downloads/deletions working so freeing space automatically resumes uploads, surfaced via `GET /drive/v3/about?fields=storageQuota`
- [x] **Production Observability (`status --json`, `doctor`, & Prometheus `/metrics`):** Machine-readable `status --json` (per-drive/Shared Drive state, storage quota, Stream Files cache residency bytes, pending transfer queues, conflicts), `doctor [--repair]` (SQLite WAL `PRAGMA integrity_check`, orphan `.part` & stale download session recovery, shortcut cycle, parent cycle & duplicate-name audit), and Prometheus 0.0.4 text exposition + built-in HTTP `/metrics` & `/healthz` exporter
- [x] **Stream Files Mode (LRU Cache Budget, Hydration/Dehydration & Offline Pinning):** Per-file residency tracking (`CloudStub`, `Cached`, `PinnedOffline`) in SQLite WAL, on-demand `hydrate <file-id|path>` (streaming HTTP `Range` download with MD5 + SHA-256 verification and atomic temp swap), offline pinning (`--pin`), and `evict-cache --limit-bytes <N>` deterministic LRU dehydration guaranteeing locally dirty/unsynced and `PinnedOffline` files are NEVER evicted (zero data loss)
- [x] **Bidirectional Google Workspace Matrix & `.gdoc`/`.gsheet`/`.gslides` Stub Parity:** Full export matrix (`Docs -> docx/pdf/md`, `Sheets -> xlsx/csv/ods`, `Slides -> pptx/pdf`, `Drawings -> svg/png`), automatic stale-export re-sync on `modifiedTime` / `version` bump, exact `.gdoc`/`.gsheet`/`.gslides` JSON shortcut stub round-trip, and upload conversion hints (`convert: true` MIME mapping)
- [x] **Hardened Transfer Engine & OAuth2 Refresh Lifecycle:** Resumable `.part` downloads via HTTP `Range: bytes=<offset>-` (`206 Partial Content`) with remote `version`/`md5Checksum` consistency check (cleanly restarting from byte `0` on mid-download mutation), O(1)-RAM streaming MD5 + SHA-256 integrity verification, token-bucket bandwidth throttling (`--max-upload-bps`, `--max-download-bps`), bounded concurrent transfer pool, `403 userRateLimitExceeded` / `429` / `503` exponential backoff with deterministic jitter, OAuth2 `401` token refresh with `0600` atomic token storage, zero-secret-leak redaction in logs/errors/SQLite, and multi-account isolation
- [x] **Continuous Watch Daemon (`watch` subcommand & event coalescer):** OS native filesystem watcher (`notify`) + automatic deterministic `PollWatcher` fallback, burst debouncing (`debounce_ms` + anti-starvation `max_batch_wait_ms`), atomic editor-save coalescing (suppressing `.swp`/`~`/`.tmp`/`___jb_tmp___`/`~$*`/`.goutputstream-*`/`4913` until renamed into place), ephemeral create+delete cancellation, echo suppression, periodic remote polling, and graceful shutdown
- [x] **Shared Drives (`supportsAllDrives=true`) Capabilities & Role Enforcement:** Full Drive v3 `capabilities` (`canEdit`, `canDelete`, `canTrash`, `canRename`, `canAddChildren`, `canMoveItemWithinDrive`) across `reader`, `commenter`, `writer`, `fileOrganizer`, and `organizer` roles — proactive enforcement plus reactive dynamic-403 fallback with zero infinite 403 retry loops, local edit preservation in `.gdrive-local-copies/`, canonical read-only restoration, and persistent SQLite `audit_log`
- [x] **Expired `pageToken` (`410 Gone` / `400 invalidPageToken`) Full Resync Recovery:** Automatic detection across My Drive & Shared Drives, full `files.list` re-enumeration + delta drain reconciled against SQLite WAL baseline to protect local dirty edits from silent overwrite, then seamless resumption of incremental `changes.list`
- [x] **Adversarial Security & OS Edge-Case Hardening:** Strict path confinement (`confine_relative_path`) blocking traversal (`../../etc/passwd`), NUL/slash/Bidi injection, Windows reserved device names (`CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`), >200-byte filename truncation, multi-parent & circular folder graphs, and `lstat`-based safe local disk scanning (never following escaping/cyclic symlinks or hanging on POSIX FIFOs/devices)
- [x] **Persistent SQLite WAL sync database (`rusqlite` bundled):** `startPageToken` per My Drive & per Shared Drive (`driveId`), ID-indexed metadata + residency/LRU/capabilities/roles, atomic transactions, `audit_log` (with automatic secret redaction), and crash-surviving pending resumable upload & download sessions
- [x] **ID-addressed tree model & three-way conflict resolution:** Deterministic sibling duplicate disambiguation, Workspace placeholders/exports, shortcut cycle breaking, zero silent data loss, and 50,000-item tree + SQLite WAL scale proof
- [ ] Interactive OAuth2 PKCE browser login flow + kernel FUSE/FileProvider mount bridge over `DriveVfs`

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

# Inspect and resolve sync conflicts across SQLite WAL, disk, and Drive v3
google-drive-desktop-rs conflicts --local ./my_drive --json
google-drive-desktop-rs resolve "My Drive/Spec.md" --strategy keep-local --local ./my_drive --drive-url https://www.googleapis.com --json

# Inspect Drive v3 revision history, toggle keepForever, and perform safe point-in-time restore
google-drive-desktop-rs revisions list "My Drive/Ledger.csv" --local ./my_drive --drive-url https://www.googleapis.com --json
google-drive-desktop-rs revisions keep-forever "My Drive/Ledger.csv" --revision rev_1 --local ./my_drive --drive-url https://www.googleapis.com
google-drive-desktop-rs revisions restore "My Drive/Ledger.csv" --revision rev_1 --local ./my_drive --drive-url https://www.googleapis.com --json

# Production observability: Drive quota, status --json, doctor --repair, and Prometheus /metrics
google-drive-desktop-rs about --drive-url https://www.googleapis.com --json
google-drive-desktop-rs status --local ./my_drive --drive-url https://www.googleapis.com --json
google-drive-desktop-rs doctor --local ./my_drive --repair --json
google-drive-desktop-rs metrics --local ./my_drive --listen 127.0.0.1:9108

# Synchronize with mass-delete circuit breaker protection (override explicitly when intentional)
google-drive-desktop-rs sync --local ./my_drive --drive-url https://www.googleapis.com --max-delete-percent 20
google-drive-desktop-rs sync --local ./my_drive --drive-url https://www.googleapis.com --max-delete-percent 20 --allow-mass-delete

# Execute local Drive v3 `q=` search directly against SQLite WAL (zero network round-trips)
google-drive-desktop-rs search "'folder_eng' in parents and mimeType = 'application/pdf' and trashed = false" --local ./my_drive --json

# List and restore trashed items with duplicate-name disambiguation
google-drive-desktop-rs trash list --local ./my_drive --json
google-drive-desktop-rs trash restore f_old --local ./my_drive --drive-url https://www.googleapis.com --json

# Manage Drive v3 file sharing & ACL permissions
google-drive-desktop-rs share list "My Drive/Spec.pdf" --local ./my_drive --drive-url https://www.googleapis.com --json
google-drive-desktop-rs share grant "My Drive/Spec.pdf" --type user --role writer --email alice@example.com --local ./my_drive --drive-url https://www.googleapis.com --json
google-drive-desktop-rs share revoke "My Drive/Spec.pdf" --permission-id perm_0001 --local ./my_drive --drive-url https://www.googleapis.com --json

# Scrub hydrated local files & CAS blobs for silent bit-rot and auto-rehydrate clean copies
google-drive-desktop-rs scrub --local ./my_drive --json
google-drive-desktop-rs scrub --local ./my_drive --drive-url https://www.googleapis.com --rehydrate --json

# Sync a local directory against an offline mock remote directory (dry-run or apply)
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir --dry-run
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir
```

## Workspace Layout

```text
google-drive-desktop-rs/
├── crates/
│   ├── gdrive_desktop-core/     # Pure Rust Drive v3 engine, `q=` local query compiler (`query.rs`), bit-rot scrubber (`scrub.rs`), mass-delete circuit breaker, POSIX VFS projection (`vfs.rs`), CAS stream dedup (`cas.rs`), comments/labels/appProperties, cross-drive shortcuts, Stream Files LRU cache, SQLite WAL DB, HTTP Range/Permissions/Revisions/Quota/OAuth2 client, WatchDaemon, observability/doctor/metrics, security confinement + 73 unit & 28 proptest suites
│   ├── gdrive_desktop-cli/      # CLI binary (`google-drive-desktop-rs`: plan, tree, sync, hydrate, evict-cache, watch, conflicts, resolve, revisions, about, status, doctor, metrics, search, trash, share, scrub)
│   └── gdrive_desktop-parity/   # Stateful HTTP Drive v3 + Permissions + Comments + Labels + Revisions + Quota + OAuth2 mock server, 24 live HTTP/VFS/3-client-chaos/watch tests, 126-fixture parity runner & 50k scale bench
├── parity/
│   ├── manifest.json            # 126-case fixture registry
│   ├── parity-report.json       # Machine-readable parity report
│   └── fixtures/                # Drive v3 `q=` search, mass-delete circuit breaker, trash restore, share ACLs, bit-rot scrub, POSIX VFS, CAS dedup/COW/GC, comments/labels/appProperties, cross-drive shortcuts, 3-client chaos, conflict resolver, revisions/restore, quota pause/resume, status/doctor/Prometheus, Stream Files LRU, Workspace export matrix, HTTP Range resume, OAuth2 401 refresh, WatchDaemon, Shared Drives, 410/400 resync, security, SQLite WAL & 50k scale fixtures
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
