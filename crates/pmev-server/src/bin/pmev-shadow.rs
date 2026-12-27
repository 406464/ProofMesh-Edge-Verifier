#![forbid(unsafe_code)]
//! Relay for the shadow run, see `pmev_server::shadow`.

use pmev_server::shadow::{self, Gate, Report, ShadowConfig};
use std::path::Path;
use std::process::ExitCode;
use tokio::sync::watch;

const USAGE: &str = "usage: pmev-shadow serve | report <state directory> [minimum compared jobs]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pmev-shadow: {error}");
                ExitCode::FAILURE
            }
        },
        ["report", dir] => report(Path::new(dir), 1_000),
        ["report", dir, minimum] => match minimum.parse() {
            Ok(minimum) => report(Path::new(dir), minimum),
            Err(_) => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn serve() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = ShadowConfig::from_env()?;
    let worker_threads = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 8);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (stop, shutdown) = watch::channel(false);
        let signal = pmev_server::shutdown_signal()?;
        let server = shadow::start(config, shutdown).await?;
        tokio::spawn(async move {
            signal.await;
            let _ = stop.send(true);
        });
        server.wait().await;
        Ok(())
    })
}

/// Exit code 0: agreed. 1: real divergences. 3: too few comparisons. 2: no answer.
fn report(dir: &Path, minimum: u64) -> ExitCode {
    let report = match Report::read(dir) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("pmev-shadow: cannot read the journal: {error}");
            return ExitCode::from(2);
        }
    };
    for tally in &report.tallies {
        println!(
            "{:<11} {:<13} {:<26} {}",
            tally.scope, tally.class, tally.kind, tally.count
        );
    }
    for found in &report.divergences {
        println!(
            "divergence {} {} {}: previous={} new={}",
            found.lane, found.request_id, found.kind, found.primary, found.candidate
        );
    }
    println!(
        "compared {} jobs; {} without comparison, {} of them never recorded",
        report.compared(),
        report.not_compared(),
        report.lost
    );
    match report.gate(minimum) {
        Gate::Passed => {
            println!("gate: passed");
            ExitCode::SUCCESS
        }
        Gate::Diverged => {
            println!("gate: failed");
            ExitCode::FAILURE
        }
        Gate::Insufficient => {
            println!("gate: fewer than {minimum} jobs compared");
            ExitCode::from(3)
        }
    }
}
