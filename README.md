    # google-drive-desktop-rs

    > **Independent clean-room Rust reimplementation targeting compatibility with Google Drive for Desktop.**
    > Not affiliated with or endorsed by the upstream project or trademark holders.

    Low-RAM native Rust Google Drive desktop sync engine built around Drive API v3 changes and a verified state machine.
    **Why:** Google Drive for Desktop consumes gigabytes of RAM, burns CPU re-scanning large mounts, and struggles with duplicate filenames and Shared Drives.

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

    ## Parity & Stability Verification Harness

    Every feature in this repository is gated by a **differential parity harness** (`crates/gdrive_desktop-parity`) and **property-based stability tests** (`proptest`):

    - **Oracle:** Deterministic Drive v3 sync state-machine oracle + mock Google Drive API v3 (`changes.list`, `fileId`-keyed graph with duplicate sibling names, Shared Drives, Docs export) + proptest crash/conflict fuzzing
    - **Modes:**
      - `cargo run -p gdrive_desktop-parity -- verify` — runs the Rust engine against all recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
      - `cargo run -p gdrive_desktop-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
      - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness).
      - `./scripts/bench.sh` — reproducible latency and peak-RSS comparison against upstream.

    ### Parity Matrix Targets

    - [ ] Google Drive API v3 `changes.getStartPageToken` / `changes.list`, resumable media uploads, MD5/SHA256 verification
- [ ] ID-addressed tree model: handles Drive's non-unique sibling filenames deterministically without overwriting files
- [ ] Shared Drives (`supportsAllDrives`), shortcuts (`application/vnd.google-apps.shortcut`), trash vs permanent delete
- [ ] Google Workspace Docs/Sheets/Slides virtual link/export placeholders (`.gdoc`/`.gsheet`/`.gslides` or configurable export)
- [ ] Three-way conflict resolution + crash-safe SQLite journal + VFS/FUSE/FileProvider abstraction
- [ ] Fuzz/property gate: 1,000+ randomized Drive v3 change streams verified for convergence and zero silent data loss

    See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

    ## Workspace Layout

    ```text
    google-drive-desktop-rs/
    ├── crates/
    │   ├── gdrive_desktop-core/     # Pure Rust engine + unit tests + proptest fuzzing
    │   ├── gdrive_desktop-cli/      # Drop-in CLI binary (`google-drive-desktop-rs`)
    │   └── gdrive_desktop-parity/   # Differential oracle runner, normalizers, PARITY.md generator
    ├── parity/
    │   ├── manifest.json          # Fixture registry, categories, tolerances
    │   └── fixtures/              # Real inputs & golden oracle outputs
    ├── scripts/
    │   ├── verify-parity.sh       # Complete verification gate (used by CI & agents)
    │   └── bench.sh               # Upstream vs Rust performance & RSS benchmark
    ├── AGENTS.md                  # Rules & workflow for AI coding agents
    ├── PARITY.md                  # Auto-generated parity scoreboard
    └── .github/workflows/ci.yml   # Automated CI gate
    ```

    ## Quickstart

    ```bash
    cargo test --workspace
    ./scripts/verify-parity.sh
    ```

    ## License

    [MIT](./LICENSE)
