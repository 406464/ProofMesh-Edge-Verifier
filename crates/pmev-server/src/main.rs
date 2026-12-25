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

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::from_env()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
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
