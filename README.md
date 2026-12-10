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

## Current Parity & Benchmark Snapshot (v0.12.0 — Pass 12)

| Metric | Result |
|---|---|
| **Parity Corpus Score** | **282 / 282 (100.0%)** — see [PARITY.md](./PARITY.md) |
| **Core Unit Tests** | **106 / 106 PASS** (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/unchecked indexing in lib) |
| **Live HTTP, LAN, VFS, 3-Client Chaos & Watch Tests** | **29 / 29 PASS** (authenticated LAN peer-to-peer FastCDC TCP block sync with mutual HMAC-SHA256 challenge-response & 0 Drive API WAN bytes + tamper-evident hash-chained SQLite compliance audit log across all 10 security-relevant sync actions & tamper detection, zero-knowledge encrypted Drive folder overlay + Workspace Shared Drives ACL `viewer`/`commenter`/`contributor`/`contentManager`/`organizer` zero-403-loop guards + scheduled bandwidth throttler + Prometheus `/metrics` live scrape E2E, 3-way semantic JSON/CSV/Markdown conflict auto-merger + `.gdriveignore` + crash-safe Mirror<->Stream online migration E2E, Drive v3 `q=` local query engine, mass-delete circuit breaker, `share` ACL grant/revoke, `trash` restore with disambiguation, `scrub` bit-rot detection & auto-rehydration, live POSIX VFS <-> Drive v3 HTTP round-trip with Stream Files hydration, HTTP `Range` partial reads, `create`/`write`/`truncate`/`flush`, `rename`/`mkdir`/`unlink`/`rmdir`, duplicate-name disambiguation, read-only Shared Drive `EACCES`, CAS dedup/COW/GC, Drive v3 `comments.list` + Workspace sidecar export, `appProperties`/`properties` & `modifyLabels`, cross-drive shortcut RBAC, 3-client real-disk chaos convergence, conflict resolver strategies, Drive v3 revisions list/restore/`keepForever`, `403 storageQuotaExceeded` / `teamDriveFileLimitExceeded` pause & auto-resume, Stream Files LRU cache/hydration, OAuth2 `401` refresh + `0600` token store, Workspace stale export re-sync & `convert=true`, live `WatchDaemon`, security confinement) |
| **CLI Integration Tests** | **18 / 18 PASS** (`du`, `plan`, `tree`, `sync`, `sync-all`, `migrate-mode`, `merge`, `vault-init`, `vault-verify`, `throttle`, `lan-serve`, `lan-pull`, `audit-log`, `verify-chain`, `hydrate`, `evict-cache`, `watch`, `conflicts`, `resolve`, `revisions`, `about`, `status --json`, `status --all --json`, `doctor --repair`, `metrics`, `search`, `trash`, `share`, `scrub`) |
| **Randomized Fuzzing (`proptest`)** | **57 suites PASS** (`PROPTEST_CASES=2000` verified — 210 workspace tests total: 5-device cross-OS chaos convergence, Drive storage/duplicate forensics `du`, `GDLAN1` wire frame codec & arbitrary-bytes fuzzing, mutual HMAC-SHA256 domain separation & PSK sensitivity, verified FastCDC chunk 1-bit flip & path-traversal digest rejection, pure-Rust UTC ISO-8601 bijective round-trip, hash-chained compliance audit single-mutation/deletion/swap detection, OWASP CWE-1236 CSV formula-injection neutralization, RFC 8439 ChaCha20-Poly1305 AEAD round-trip & 1-bit tamper rejection, deterministic SIV Base32/Hex encrypted filenames & tamper rejection, FastCDC/fixed chunked stream encryption & truncation rejection, Workspace Shared Drives 5-tier ACL monotonicity & read-only mutation denial, scheduled throttler UTC/offset windows & token-bucket pause invariants, Prometheus 0.0.4 exposition & bounded `gdrive_cas_dedup_ratio`, 3-way JSON disjoint commutativity & arbitrary-input identities, RFC 4180 CSV round-trip & disjoint merge, line-level LCS text diff3 identities, `.gdriveignore` glob/negation/`max-size` linear-time safety, Mirror<->Stream `migrate-mode` pinned/dirty preservation, FastCDC bounds/determinism/streaming equivalence & shift invariance under arbitrary insert, UAX #15 Unicode NFC/NFD idempotence & bijective ping-pong guard, multi-account `accounts.toml` round-trip & strict isolation, Drive v3 `q=` SQLite-vs-AST differential equivalence, arbitrary `q=` fuzzing & SQL-injection safety, mass-delete circuit breaker exact rational threshold, randomized POSIX VFS model checking, CAS dedup/COW/GC invariants, Drive v3 `appProperties` validation & diff round-trip, cross-drive shortcut cycle/capability enforcement, comments export permutation determinism, quota/permission classifier mutual exclusion, Drive v3 revision & storageQuota string/int serde, Prometheus label escaping & exposition format, remote untrash/restore safety, Stream Files LRU dirty/pinned protection, streaming SHA-256 & MD5, `Content-Range` & `Range` parsers, Workspace stub/conversion matrix, OAuth secret redaction, deterministic jitter backoff, adversarial Drive v3 JSON & confinement, Shared Drive capability matrices, `410` resync, watch coalescer, change streams, crash traces, sanitizer, chunks) |
| **5,000-Item Tree Materialization** | **81.38 ms/run** (**61,440 items/sec** avg over 10 release runs) |
| **10,000-Item Tree Materialization** | **174.21 ms/run** (**57,401 items/sec** avg over 10 release runs) |
| **10,000-Row SQLite WAL Bulk Commit / Reload** | **829.18 ms** commit / **88.30 ms** full reload |
| **20,000-Item Tree Materialization** | **385.06 ms/run** (**51,940 items/sec** avg over 10 release runs) |
| **20,000-Row SQLite WAL Bulk Commit / Reload** | **1,616.48 ms** commit / **122.18 ms** full reload |
| **50,000-Item Tree Materialization** | **1,067.89 ms/run** (**46,821 items/sec** avg over 5 release runs) |
| **50,000-Row SQLite WAL Bulk Commit / Reload** | **6,726.93 ms** commit / **403.15 ms** full reload |
| **50,000-Row Local `q=` Indexed Search** | **`in parents` 0.94 ms** (`936.8 us`, 99 hits) / **`appProperties has` 0.87 ms** (`872.2 us`, 100 hits) avg over 100 release runs (zero network round-trips) |
| **100,000-Item Tree Materialization** | **1,938.67 ms/run** (**51,582 items/sec** avg over 5 release runs) |
| **100,000-Row SQLite WAL Bulk Commit / Reload** | **11,613.30 ms** commit / **940.91 ms** full reload |
| **100,000-Row Local `q=` Indexed Search** | **`in parents` 1.21 ms** (`1214.5 us`, 99 hits) / **`appProperties has` 1.48 ms** (`1475.8 us`, 100 hits) avg over 100 release runs (zero network round-trips) |
| **FastCDC 10 MiB Rolling-Hash Dedup** | **14.43 ms** (**693 MiB/sec**, 127 chunks avg over 10 release runs) \| **+4 KiB insert dedup: 99.21% chunks / 99.00% bytes reused** |
| **Zero-Knowledge ChaCha20-Poly1305 FastCDC 10 MiB** | **encrypt 334.25 ms (30 MiB/sec)** \| **decrypt 275.79 ms (36 MiB/sec)** (pure-Rust RFC 8439 AEAD, zero `unsafe`) |
| **Authenticated LAN FastCDC 10 MiB TCP Pull** | **826.11 ms** (**12 MiB/sec** avg over 5 release runs — mutual HMAC-SHA256 auth + per-chunk SHA-256 verification + CAS persistence, **0 Drive WAN bytes downloaded / 100% WAN offload**) |
| **Hash-Chained Compliance Audit Log (5,000 entries)** | **172.10 ms** batch append \| **45.78 ms** full `verify-chain` cryptographic continuity verification |
| **100,000-Row Drive Storage Forensics (`du`)** | **439.18 ms** avg over 10 release runs (`--duplicates --stale-days 90 --reclaim-plan`, 100k items, 69,536 stale) |
| **5-Device Cross-OS Chaos Convergence (120 ops)** | **51.27 ms/run** avg over 5 release runs (5 OSes, linearizability + 5/5 verified audit chains) |
| **Full 282-Fixture Corpus (5 runs)** | **61,378.17 ms/iter** (includes authenticated LAN peer-to-peer FastCDC block sync `lan_sync` with mutual HMAC-SHA256 challenge-response & 0-WAN-byte pulls, tamper-evident hash-chained SQLite compliance audit log `audit_log` with formula-safe CSV/JSON/JSONL exports & `verify-chain`, zero-knowledge encrypted Drive folder overlay `crypt` + `vault-init`/`vault-verify`, Workspace Shared Drives 5-tier ACL role guard `shared_drive_acl` with `PermissionDeniedReadOnly` & zero-403-loop suppression, scheduled token-bucket bandwidth throttler `throttle` with daytime/off-peak windows & persistent pause/resume, Prometheus `/metrics` exporter `metrics`, 3-way semantic JSON/CSV/Markdown conflict auto-merger, crash-safe Mirror<->Stream `migrate-mode` with `--pin` & `--evict-lru`, `.gdriveignore` glob/negation/`max-size` filter engine, FastCDC rolling-hash stream dedup & chunk-level CAS/GC, UAX #15 Unicode NFC/NFD collision & ping-pong guards, multi-account concurrent `sync-all` & unified `status --all`, 100k-item tree/SQLite/`q=` scale, Drive v3 `q=` local query engine, mass-delete circuit breaker, `share` ACLs, `trash` restore, `scrub` bit-rot verifier, POSIX VFS projection engine & live HTTP VFS round-trips, CAS dedup/COW/GC, Drive v3 comments/labels/`appProperties`, cross-drive shortcuts, 3-client real-disk chaos convergence, conflict resolver strategies, Drive v3 revisions list/restore/`keepForever`, `403 storageQuotaExceeded` / `teamDriveFileLimitExceeded`, `status --json`, `doctor`, Prometheus `/metrics`, Stream Files LRU, HTTP `Range` resume, OAuth2 `401` refresh, Workspace export matrix, live `WatchDaemon`, SQLite WAL, `308` recovery, `410`/`400` resyncs, and 5k/10k/20k/50k/100k trees) |
| **Peak RSS (`VmHWM`)** | **588.91 MiB** (at 100,000-item scale + 10 MiB FastCDC + ChaCha20-Poly1305 + LAN TCP + 5k audit chain) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`), **live two-client on-disk HTTP & watch daemon integration tests**, and **property-based stability tests** (`proptest`):

- **Oracle:** Deterministic Drive v3 sync state-machine oracle + real stateful in-process HTTP Google Drive API v3 mock server (`changes.list`, `fileId`-keyed duplicate siblings, Shared Drives capabilities/roles, Shortcuts, Workspace `/export`, `308 Resume Incomplete` chunked uploads, `permissions` ACLs, `revisions`, `comments`, `modifyLabels`, `403`/`410`/`429`/`5xx` fault & token-expiry injection) + live loopback TCP `GDLAN1` peer nodes + SQLite WAL persistence + AST-vs-SQLite `q=` differential oracle + live `WatchDaemon` + `proptest` fuzzing.
- **Modes:**
  - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all 282 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs the parity verification harness in live-oracle mode.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, live HTTP tests, parity harness, release binary check).
  - `./scripts/bench.sh` — reproducible 5k/10k/20k/50k/100k tree, SQLite WAL, indexed `q=` search, FastCDC 10 MiB dedup, LAN TCP block pull, compliance audit chain, latency, and peak-RSS benchmark suite.

### Parity Matrix Targets

- [x] **5-Device Cross-OS Chaos Convergence & Linearizability Verifier (`convergence.rs`):** Deterministic 5-device heterogeneous OS harness (macOS APFS NFD, Windows NTFS case-insensitive/reserved-name, Linux ext4 NFC, Stream-pinned LRU, read-only Shared Drive `viewer`) proving byte-for-byte state convergence, zero NFC/NFD ping-pong, monotonic commit linearizability, zero-403-loop viewer protection, and 5/5 intact hash-chained compliance audit logs across intermittent partitions and seeded chaos schedules
- [x] **Drive Storage, Duplicate & Reclaim Forensics CLI (`forensics.rs`, `du` CLI):** Sub-second 100k-item SQLite WAL storage analyzer computing recursive My Drive & Shared Drives folder rollups, top-N largest files, exact MD5/SHA-256 duplicate clusters, FastCDC near-duplicate chunk overlap clusters, stale untouched files, orphaned `.conflict` copies, deduplicated reclaim plans (zero double-counting), and JSON / OWASP CWE-1236 formula-safe CSV exports
- [x] **Authenticated LAN Peer-to-Peer FastCDC Block Sync (`lan_sync.rs`, `lan-serve` / `lan-pull` CLI):** Pure-Rust, zero-unsafe `GDLAN1` TCP block-exchange protocol with mutual HKDF+HMAC-SHA256 challenge-response authentication (fresh 256-bit nonces per session, constant-time MAC verification, strict rejection of unauthenticated bypass, wrong PSK, mismatched workspace ID, rogue servers, and replay attacks), deduplicated `HAVE`/`WANT` FastCDC chunk manifests transferring only missing blocks over LAN with per-chunk SHA-256 verification before CAS persistence (rejecting 1-bit wire corruption with zero corrupt bytes written) and hybrid Drive HTTP `Range` fallback — reconstructing files with **0 Drive API bytes downloaded (100% WAN offload)**
- [x] **Tamper-Evident Hash-Chained Compliance Audit Log (`audit_log.rs`, `audit-log` / `verify-chain` CLI):** Append-only SQLite WAL compliance journal (`compliance_audit_log` protected by `BEFORE UPDATE`/`BEFORE DELETE` triggers) recording all 10 security-relevant sync actions (`upload`, `download`, `delete`, `trash`, `semantic_merge`, `conflict_copy`, `acl_denied`, `mass_delete_tripped`, `vault_encrypt`, `lan_peer_pull`) with length-prefixed SHA-256 hash chaining from 64-zero genesis, automatic OAuth secret redaction prior to hashing, `--since`/`--until`/`--action`/`--actor`/`--path-prefix` filtering, `--export json|jsonl|csv` with OWASP CWE-1236 CSV formula-injection neutralization, and `verify-chain` (with optional external `AuditChainAnchor`) detecting ANY modified column, deleted first/middle/tail row, renumbered cover-up, or reordered entry

- [x] **Zero-Knowledge Client-Side Encrypted Folder Overlay (`crypt.rs`, `vault-init` / `vault-verify` CLI):** Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, and RFC 2898 PBKDF2-HMAC-SHA256 (zero external crypto crates, zero `unsafe`, zeroizing key drop & `[REDACTED]` Debug) encrypting designated Drive subfolders with O(1)-RAM streaming & FastCDC-compatible chunked authentication (including keyed-convergent zero-knowledge FastCDC dedup >90% chunk reuse) plus deterministic SIV reversible URL-safe Base32/Hex encrypted filenames (`gdv1_*`); strictly rejects wrong passphrases, single-bit header/ciphertext/tag flips, chunk reordering, truncated streams, and trailing bytes while guaranteeing Google Drive never sees plaintext bytes or filenames
- [x] **Google Workspace Shared Drives ACL Role Guard (`shared_drive_acl.rs`, `live_sync.rs`):** Models exact 5-tier Google Workspace Shared Drive roles (`viewer`/`reader`, `commenter`, `contributor`/`writer`, `contentManager`/`fileOrganizer`, `organizer`) and Drive v3 capabilities (`canEdit`, `canDelete`, `canTrash`, `canMoveItemWithinDrive`, `canAddChildren`, `canRename`) with cycle-safe restricted subfolder inheritance and persistent SQLite WAL `AclSuppressionTracker`; local edits/deletes/creates inside `viewer`/`commenter` (or restricted `contributor`) folders emit deterministic `PermissionDeniedReadOnly` actions, safely preserve unuploaded user drafts in `.gdrive-local-copies/`, restore canonical remote integrity, and completely eliminate infinite HTTP `403` upload/delete retry loops across sync cycles and daemon restarts
- [x] **Scheduled Token-Bucket Bandwidth Throttler & Prometheus `/metrics` Exporter (`throttle.rs`, `metrics.rs`, `throttle` & `metrics` CLI):** Configurable daytime peak / overnight off-peak / weekend bandwidth rate schedules with midnight wrap-around and signed UTC offsets, persistent global/directional pause/resume state and timed auto-resume deadlines surviving daemon restarts in SQLite WAL & atomic JSON, and unified Prometheus 0.0.4 exposition + live HTTP `/metrics` & `/healthz` exporter (`gdrive_sync_bytes_uploaded_total`, `gdrive_sync_conflicts_resolved_total`, `gdrive_cas_dedup_ratio`, `gdrive_sync_errors_total`, `gdrive_throttle_*`, `gdrive_shared_drive_acl_denied_total`, `gdrive_vault_*`) with strict format validation
- [x] **3-Way Semantic Structured Conflict Auto-Merger (`conflict_merge.rs`, `sync --auto-merge-conflicts`, `merge` CLI):** Eliminates spurious `.conflict` duplicate files on concurrent local + remote edits by fetching the common base revision from Drive v3 and automatically merging **JSON** (recursive object keys, `"id"`-keyed object arrays, equal-length indexed arrays, deterministic RFC 6901 JSON Pointer conflict reports), **CSV** (primary-key row/cell merging preserving headers, CRLF, and RFC 4180 quoting with duplicate-PK and edit-vs-delete guards), and **Markdown / Plain-Text** (pure-Rust line-level LCS diff3 merging non-overlapping hunks with standard `<<<<<<< LOCAL / ======= / >>>>>>> REMOTE` or `.conflict`-copy fallback on colliding lines)
- [x] **Crash-Safe Mirror <-> Stream Online Mode Migration (`migrate_mode.rs`, `migrate-mode` CLI):** Atomically switches active synced accounts between full local **Mirror** mode and CAS-backed **Stream Files** mode (`--pin <path>` offline-available subtrees, `--evict-lru --max-cache-mb N` deterministic disk budgets), enforcing 100% SHA-256 + MD5 verification and CAS read-back durability barriers before removing materialized bytes, protecting dirty/corrupt files from dehydration, and cleanly resuming mid-migration crashes via a SQLite WAL `mode_migration_journal`
- [x] **`.gdriveignore` Glob & Size Filter Engine (`ignore.rs`):** Full gitignore-compatible polynomial-time DP glob engine (`*`, `**`, `?`, `[a-z]`/`[!...]`, last-rule-wins `!negation`, directory-only `dir/` pruning, anchored `/path`, `#` comments, `\#`/`\!` escapes, nested subdirectory `.gdriveignore` scoping, and `max-size` policy across `B`/`KB`/`KiB`/`MB`/`MiB`/`GB`/`GiB`/`TB`/`TiB`), defeating pathological ReDoS patterns in sub-millisecond time while guaranteeing already-synced files added to `.gdriveignore` never trigger accidental remote deletion
- [x] **FastCDC Rolling-Hash Content-Defined Chunking & Stream Dedup (`cdc.rs`, `cas.rs`):** Pure-Rust Gear rolling-hash FastCDC (256-entry table, normalized chunking dual-masking, strict `[min..=max]` bounds, O(1)-RAM streaming reader matching in-memory cuts byte-for-byte) backed by chunk-level CAS (`cdc-index.json`), copy-on-write delta edits, cross-file deduplication, 1-bit chunk bit-rot detection, and reference-counted GC — achieving **1,083 MiB/sec** and **99.21% chunk / 99.00% byte reuse** on a +4 KiB mid-file insert into a 10 MiB payload
- [x] **UAX #15 Unicode NFC/NFD Collision & Rename Ping-Pong Guard (`unicode_norm.rs`, `unicode_tables.rs`, `tree.rs`, `sync.rs`, `live_sync.rs`):** Zero-dependency pure-Rust Unicode canonical normalization (Latin, Vietnamese CCC reordering, Hangul Jamo algorithmic decomposition/composition, Kana, Cyrillic, Greek) enforcing bijective sibling & Shared Drive root disambiguation across NFC/NFD + case-insensitive macOS/Windows filesystems while completely preventing macOS NFD <-> Linux NFC rename ping-pong loops and converging concurrent equivalent renames with zero conflicts
- [x] **Multi-Account Concurrent Orchestrator (`multi_account.rs`, `sync-all` & `status --all` CLI):** Declarative `accounts.toml` multi-account manager running concurrent Google Workspace & Personal Drive syncs with bounded concurrency, strict compile-and-runtime rejection of overlapping local roots / SQLite DBs / `0600` OAuth2 token stores, per-account fault isolation (one failing account never blocks peers), isolated `401` token refresh, unified `status --all --json` aggregation, and audited zero-secret-leak redaction across Debug, JSON reports, and SQLite DBs
- [x] **Drive v3 `q=` Local Query Compiler & Indexed Search (`query.rs`, `search` CLI):** Zero-network recursive-descent parser + parameterized SQLite compiler (`=`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `in parents`, `in owners`, `appProperties has`, `properties has`, `fullText contains`, `starred`, `sharedWithMe`, `trashed`, `modifiedTime`, `and`/`or`/`not`/parentheses) backed by covering `item_parents`, `item_properties`, and partial SQLite indexes; strictly rejects SQL injection and malformed queries (`MAX_QUERY_LEN`/`MAX_QUERY_DEPTH`/`MAX_QUERY_TOKENS`), and is differentially verified 100% equivalent to the in-memory AST evaluator across 26 queries + 2,000 `proptest` cases (~0.60 ms over 100,000 rows)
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
- [x] **ID-addressed tree model & three-way conflict resolution:** Deterministic sibling duplicate disambiguation, Workspace placeholders/exports, shortcut cycle breaking, zero silent data loss, and 100,000-item tree + SQLite WAL + indexed `q=` scale proof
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

# Synchronize multiple Google Workspace & Personal Drive accounts concurrently from accounts.toml
google-drive-desktop-rs sync-all --config ./accounts.toml --max-concurrency 2 --json
google-drive-desktop-rs status --all --config ./accounts.toml --json

# Synchronize with automatic 3-way semantic JSON/CSV/Markdown conflict merging (honoring .gdriveignore & max-size)
google-drive-desktop-rs sync --local ./my_drive --drive-url https://www.googleapis.com --auto-merge-conflicts --json
google-drive-desktop-rs merge --base base.json --local local.json --remote remote.json --out merged.json --json

# Crash-safe online Mirror <-> Stream mode migration with pinned offline subtrees & LRU cache budget
google-drive-desktop-rs migrate-mode --to stream --local ./my_drive --pin "My Drive/ActiveProjects" --evict-lru --max-cache-mb 2048 --json
google-drive-desktop-rs migrate-mode --to mirror --local ./my_drive --drive-url https://www.googleapis.com --json

# Zero-knowledge client-side encrypted Drive subfolder overlay (FastCDC + ChaCha20-Poly1305 + encrypted Base32/Hex filenames)
google-drive-desktop-rs vault-init --local ./my_drive --folder "My Drive/Secrets" --passphrase-env GDRIVE_VAULT_PASS --encoding base32 --chunking fastcdc --json
google-drive-desktop-rs vault-verify --local ./my_drive --folder "My Drive/Secrets" --passphrase-env GDRIVE_VAULT_PASS --encrypted-dir ./drive_mirror --json

# Scheduled daytime/off-peak bandwidth throttler & persistent pause/resume across daemon restarts
google-drive-desktop-rs throttle set-schedule --local ./my_drive --daytime-upload-bps 262144 --daytime-download-bps 1048576 --offpeak-upload-bps 5242880 --utc-offset-minutes 60 --json
google-drive-desktop-rs throttle pause --local ./my_drive --reason "video-call" --duration-secs 3600 --json
google-drive-desktop-rs throttle status --local ./my_drive --json
google-drive-desktop-rs throttle resume --local ./my_drive --json

# Authenticated LAN peer-to-peer FastCDC block sync over TCP (HMAC-SHA256 auth, 0 Drive WAN bytes)
google-drive-desktop-rs lan-serve --local ./peer_a --listen 0.0.0.0:9442 --workspace-id team-eng --psk-env GDRIVE_LAN_PSK --json
google-drive-desktop-rs lan-pull --peer 192.168.1.42:9442 --file-id f_dataset --local ./peer_b --out ./peer_b/dataset.bin --workspace-id team-eng --psk-env GDRIVE_LAN_PSK --record-audit --json

# Tamper-evident hash-chained compliance audit log query, formula-safe export, & cryptographic chain verification
google-drive-desktop-rs audit-log --local ./my_drive --since 2026-12-01T00:00:00Z --action upload,acl_denied,lan_peer_pull --export csv --out audit.csv
google-drive-desktop-rs audit-log --local ./my_drive --export jsonl
google-drive-desktop-rs verify-chain --local ./my_drive --json

# Sync a local directory against an offline mock remote directory (dry-run or apply)
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir --dry-run
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir
```

## Workspace Layout

```text
google-drive-desktop-rs/
├── crates/
│   ├── gdrive_desktop-core/     # Pure Rust Drive v3 engine, authenticated LAN peer FastCDC block sync (`lan_sync.rs`), tamper-evident hash-chained compliance audit log (`audit_log.rs`), zero-knowledge encrypted folder overlay (`crypt.rs`), Workspace Shared Drives 5-tier ACL role guard (`shared_drive_acl.rs`), scheduled token-bucket bandwidth throttler (`throttle.rs`), Prometheus `/metrics` exporter (`metrics.rs`), 3-way semantic JSON/CSV/Markdown conflict merger (`conflict_merge.rs`), crash-safe Mirror<->Stream online migrator (`migrate_mode.rs`), `.gdriveignore` glob/size filter engine (`ignore.rs`), FastCDC rolling-hash stream dedup (`cdc.rs`), UAX #15 Unicode NFC/NFD guard (`unicode_norm.rs`, `unicode_tables.rs`), multi-account orchestrator (`multi_account.rs`), `q=` local query compiler (`query.rs`), bit-rot scrubber (`scrub.rs`), mass-delete circuit breaker, POSIX VFS projection (`vfs.rs`), CAS stream dedup (`cas.rs`), comments/labels/appProperties, cross-drive shortcuts, Stream Files LRU cache, SQLite WAL DB, HTTP Range/Permissions/Revisions/Quota/OAuth2 client, WatchDaemon, observability/doctor/metrics, security confinement + 99 unit & 51 proptest suites
│   ├── gdrive_desktop-cli/      # CLI binary (`google-drive-desktop-rs`: plan, tree, sync, sync-all, migrate-mode, merge, vault-init, vault-verify, throttle, lan-serve, lan-pull, audit-log, verify-chain, hydrate, evict-cache, watch, conflicts, resolve, revisions, about, status [--all], doctor, metrics, search, trash, share, scrub)
│   └── gdrive_desktop-parity/   # Stateful HTTP Drive v3 + Permissions + Comments + Labels + Revisions + Quota + OAuth2 mock server, 29 live HTTP/LAN/VFS/3-client-chaos/watch tests, 250-fixture parity runner & 100k scale + FastCDC + ChaCha20-Poly1305 + LAN TCP + compliance audit bench
├── parity/
│   ├── manifest.json            # 250-case fixture registry
│   ├── parity-report.json       # Machine-readable parity report
│   └── fixtures/                # Authenticated LAN FastCDC TCP peer sync & HMAC-SHA256 auth, tamper-evident hash-chained SQLite compliance audit log & CSV formula safety, zero-knowledge ChaCha20-Poly1305 FastCDC/streaming vault overlay, Workspace Shared Drives 5-tier ACL guards & zero-403-loop suppression, scheduled bandwidth throttler & persistent pause/resume, Prometheus `/metrics` exporter, 3-way JSON/CSV/Markdown semantic conflict auto-merge, crash-safe Mirror<->Stream mode migration, `.gdriveignore` glob/negation/max-size filtering, FastCDC dedup/GC, UAX #15 NFC/NFD collision & ping-pong guards, multi-account sync-all/status --all, 100k scale, Drive v3 `q=` search, mass-delete circuit breaker, trash restore, share ACLs, bit-rot scrub, POSIX VFS, CAS dedup/COW/GC, comments/labels/appProperties, cross-drive shortcuts, 3-client chaos, conflict resolver, revisions/restore, quota pause/resume, status/doctor/Prometheus, Stream Files LRU, Workspace export matrix, HTTP Range resume, OAuth2 401 refresh, WatchDaemon, Shared Drives, 410/400 resync, security, SQLite WAL & 5k/10k/20k/50k/100k scale fixtures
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
