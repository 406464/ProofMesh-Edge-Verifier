#![forbid(unsafe_code)]

use pmev_server::app;
use pmev_server::config::ServerConfig;
use pmev_server::shutdown_signal;
use std::process::ExitCode;
use tokio::sync::watch;

fn main() -> ExitCode {
    // stderr goes to the service journal. Only our own messages are shown: HTTP
    // libraries may log headers when their level is raised.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "pmev-server stopped");
            ExitCode::FAILURE
        }
    }
}

const DEFAULT_MIN_TOKIO_WORKERS: usize = 4;
const DEFAULT_MAX_TOKIO_WORKERS: usize = 16;
const MAX_OVERRIDE_TOKIO_WORKERS: usize = 64;

fn resolve_tokio_worker_threads(raw: Option<&str>, hw_cores: usize) -> usize {
    if let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(parsed) = val.parse::<usize>() {
            if (1..=MAX_OVERRIDE_TOKIO_WORKERS).contains(&parsed) {
                return parsed;
            }
        }
        tracing::warn!(
            value = val,
            "ignoring invalid PMEV_TOKIO_WORKER_THREADS; using bounded default"
        );
    }
    hw_cores.clamp(DEFAULT_MIN_TOKIO_WORKERS, DEFAULT_MAX_TOKIO_WORKERS)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::from_env()?;
    let hw_cores =
        std::thread::available_parallelism().map_or(DEFAULT_MIN_TOKIO_WORKERS, |n| n.get());
    let worker_threads = resolve_tokio_worker_threads(
        std::env::var("PMEV_TOKIO_WORKER_THREADS").ok().as_deref(),
        hw_cores,
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (stop, shutdown) = watch::channel(false);
        // Installed first, so a signal during startup is not lost.
        let signal = shutdown_signal()?;
        // Starting can take a while when verdicts have to be recovered first.
        tokio::spawn(async move {
            signal.await;
            tracing::info!("shutting down");
            let _ = stop.send(true);
        });
        let server = app::start(config, shutdown).await?;
        server.wait().await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::resolve_tokio_worker_threads;

    #[test]
    fn tokio_worker_threads_bounded_on_manycore_hosts() {
        assert_eq!(resolve_tokio_worker_threads(None, 2), 4);
        assert_eq!(resolve_tokio_worker_threads(None, 8), 8);
        assert_eq!(resolve_tokio_worker_threads(None, 44), 16);
        assert_eq!(resolve_tokio_worker_threads(None, 64), 16);
        assert_eq!(resolve_tokio_worker_threads(Some("6"), 64), 6);
        assert_eq!(resolve_tokio_worker_threads(Some("0"), 64), 16);
        assert_eq!(resolve_tokio_worker_threads(Some("999"), 64), 16);
        assert_eq!(resolve_tokio_worker_threads(Some("bad"), 64), 16);
    }
}
