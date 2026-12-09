# google-drive-desktop-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Google Drive for Desktop.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust Google Drive desktop sync engine built around Drive API v3 `changes.list`, an ID-addressed virtual filesystem graph, and a verified three-way state machine.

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

## Current Parity & Benchmark Snapshot (v0.2.0)

| Metric | Result |
|---|---|
| **Parity Corpus Score** | **17 / 17 (100.0%)** — see [PARITY.md](./PARITY.md) |
| **Core Unit Tests** | **38 / 38 PASS** (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/unchecked indexing in lib) |
| **CLI Integration Tests** | **3 / 3 PASS** (`plan`, `tree`, `sync --dry-run` & apply with conflict copy preservation) |
| **Randomized Fuzzing (`proptest`)** | **1,512 randomized cases PASS** (500 Drive v3 change streams + 500 multi-client crash traces + 512 sanitizer/chunk fuzz cases) |
| **5,000-Item Tree Materialization** | **44.90 ms/run** (**111,362 items/sec** avg over 10 release runs) |
| **Full 17-Fixture Corpus (20 runs)** | **122.22 ms/iter** |
| **Peak RSS (`VmHWM`)** | **23.27 MiB** |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Deterministic Drive v3 sync state-machine oracle + mock Google Drive API v3 (`changes.list`, `fileId`-keyed graph with duplicate sibling names, Shared Drives, Workspace stubs/export, shortcut cycle breaking) + multi-client crash-safe `proptest` fuzzing.
- **Modes:**
  - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all 17 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs the parity verification harness in live-oracle mode.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness, release binary check).
  - `./scripts/bench.sh` — reproducible latency and peak-RSS benchmark suite.

### Parity Matrix Targets

- [x] Google Drive API v3 `changes.list` multi-page token advancement (`startPageToken` / `nextPageToken` / `newStartPageToken`, `removed`, `trashed`), 256 KiB-aligned resumable upload chunk planner, pure-Rust RFC 1321 MD5 verification
- [x] ID-addressed tree model: deterministic sibling duplicate disambiguation (`Report.pdf`, `Report (f2).pdf`, adversarial collision safety), OS-illegal & Windows reserved filename escaping preserving remote `name` by `fileId`
- [x] Shared Drives isolation (`driveId`, `parents: [driveId]`, cross-drive orphan isolation), shortcut graph resolution & self/circular/lasso cycle breaking, trash vs permanent delete + trashed-ancestor hiding
- [x] Google Workspace virtual placeholders (`.gdoc`, `.gsheet`, `.gslides`, `.gdraw`, `.gform` JSON stubs with `doc_id` & `url`) + configurable export MIME policy (`.docx`, `.xlsx`, `.pptx`, `.svg`, `.pdf`)
- [x] Three-way conflict resolution (remote trash vs local edit protection, edit-edit conflict copies, rename/move tracking by `fileId`) + multi-client crash-safe sync simulator
- [x] Fuzz/property gate: 1,500+ randomized Drive v3 change streams & mid-sync crash traces verified for bijective local paths, cycle termination, eventual convergence, and zero silent data loss
- [ ] Live OAuth2/HTTP transport + native OS VFS/FUSE/FileProvider mount daemon

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Compute a deterministic three-way Drive v3 sync plan from a state JSON file
google-drive-desktop-rs plan --state state.json --json

# Materialize and inspect a disambiguated virtual filesystem tree from changes.list JSON
google-drive-desktop-rs tree --changes changes.json
google-drive-desktop-rs tree --changes changes.json --export-office

# Sync a local directory against a mock Drive v3 remote directory (dry-run or apply)
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir --dry-run
google-drive-desktop-rs sync --local ./local_dir --mock-remote ./remote_dir
```

## Workspace Layout

```text
google-drive-desktop-rs/
├── crates/
│   ├── gdrive_desktop-core/     # Pure Rust Drive v3 engine + 38 unit tests + 1,512 proptest fuzz cases
│   ├── gdrive_desktop-cli/      # CLI binary (`google-drive-desktop-rs`: plan, tree, sync)
│   └── gdrive_desktop-parity/   # Differential parity runner, 5k-item benchmark, PARITY.md generator
├── parity/
│   ├── manifest.json            # 17-case fixture registry
│   ├── parity-report.json       # Machine-readable parity report
│   └── fixtures/                # Realistic Drive v3 fixtures & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh         # Complete verification gate (used by CI & agents)
│   └── bench.sh                 # Latency & peak-RSS benchmark runner
├── AGENTS.md                    # Rules & workflow for AI coding agents
├── PARITY.md                    # Auto-generated parity scoreboard
└── .github/workflows/ci.yml     # Automated CI gate
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
