#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "google-drive-desktop-rs",
    version,
    about = "Low-RAM native Rust Google Drive desktop sync engine built around Drive API v3 changes and a verified state machine."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!("google-drive-desktop-rs targeting compatibility with Google Drive for Desktop");
    } else {
        println!("google-drive-desktop-rs v0.1.0 — run `cargo run -p gdrive_desktop-parity -- verify` for the differential parity harness.");
    }
}
