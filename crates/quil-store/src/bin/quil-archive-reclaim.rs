//! Offline mainnet archive maintenance. See scripts/archive-reclaim.md.
#[path = "../archive_reclaim.rs"]
mod archive_reclaim;

fn main() {
    if let Err(error) = archive_reclaim::run(std::env::args_os().skip(1).collect()) {
        eprintln!("archive reclaim stopped: {error:#}");
        std::process::exit(1);
    }
}
