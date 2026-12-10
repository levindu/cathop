use cathop::{
    cli::{self, Cli, CliError, TopCommand},
    config::{StartupConfig, StartupConfigError},
    service::{Service, ServiceError},
};
use cathop_ipc::IpcListenerCreationError;
use clap::Parser;
use env_logger::Env;
use std::{future::Future, io, process};
use thiserror::Error;
use tokio::task::LocalSet;

#[derive(Debug, Error)]
enum CathopError {
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    Config(#[from] StartupConfigError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Cli(#[from] CliError),
}

fn main() {
    let env = Env::default().filter_or("CATHOP_LOG_LEVEL", "info");
    env_logger::init_from_env(env);

    let role = if std::env::args().skip(1).any(|a| a == "daemon") {
        "daemon"
    } else {
        "cli"
    };
    cathop::panic_log::install(role);

    if let Err(e) = run() {
        log::error!("{e}");
        process::exit(1);
    }
}

fn run() -> Result<(), CathopError> {
    let parsed = Cli::parse();
    let config_override = parsed.config.clone();
    match parsed.command.unwrap_or(TopCommand::Daemon) {
        TopCommand::Daemon => {
            let config = StartupConfig::new(config_override)?;
            match run_async(run_service(config)) {
                Err(CathopError::Service(ServiceError::IpcListen(
                    IpcListenerCreationError::AlreadyRunning,
                ))) => log::info!("service already running!"),
                r => r?,
            }
        }
        TopCommand::Firewall(args) => {
            let config = StartupConfig::new(config_override)?;
            let code = cathop::firewall::run(config.port(), args.remove, args.dry_run);
            process::exit(code);
        }
        other => run_async(cli::run(other, config_override))?,
    }
    Ok(())
}

fn run_async<F, E>(f: F) -> Result<(), CathopError>
where
    F: Future<Output = Result<(), E>>,
    CathopError: From<E>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let result = runtime.block_on(LocalSet::new().run_until(f));
    // Dropping a runtime waits for its blocking tasks by default, so one
    // stuck clipboard read would make SIGTERM hang instead of exiting.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    Ok(result?)
}

async fn run_service(config: StartupConfig) -> Result<(), ServiceError> {
    let config_path = config.config_path().to_owned();
    let mut service = Service::new(config).await?;
    log::info!("using config: {config_path:?}");
    service.run().await?;
    log::info!("service exited!");
    Ok(())
}
