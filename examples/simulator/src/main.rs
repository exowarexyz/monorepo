//! Store simulator CLI (RocksDB).

use clap::{Arg, ArgAction, ArgMatches, Command};
use commonware_allocator::mimalloc::{Config, MiMalloc, Purge, Reserve};
use exoware_server::{
    ingest::transport::{ServeConfig, DEFAULT_SHUTDOWN_TIMEOUT},
    SubscriptionLifetime,
};
use exoware_simulator::{rocks::WRITER_THREAD_PREFIX, server};
use std::{num::NonZeroU32, path::PathBuf, time::Duration};
use tracing::error;

// Pin a 2 GiB arena that mimalloc never purges, and purge other freed memory
// after a ten-second delay.
#[global_allocator]
static ALLOC: MiMalloc = MiMalloc::new(Config {
    purge: Purge::After(Duration::from_secs(10)),
    reserve: Some(Reserve::pinned(2 << 30)),
    ..Config::DEFAULT
});

pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

const DIRECTORY_FLAG: &str = "directory";
const PORT_FLAG: &str = "port";
const MAX_OPEN_FILES_FLAG: &str = "max-open-files";
const SUBSCRIPTION_MAX_DURATION_FLAG: &str = "subscription-max-duration-ms";
const SUBSCRIPTION_JITTER_FLAG: &str = "subscription-lifetime-jitter";
const SHUTDOWN_TIMEOUT_FLAG: &str = "shutdown-timeout-secs";
const VERBOSE_FLAG: &str = "verbose";

fn command(default_directory: &'static str) -> Command {
    Command::new("simulator")
        .version(crate_version())
        .about("Store API simulator (RocksDB).")
        .arg_required_else_help(true)
        .arg(
            Arg::new(VERBOSE_FLAG)
                .short('v')
                .long(VERBOSE_FLAG)
                .help("Enable verbose logging.")
                .action(ArgAction::SetTrue),
        )
        .subcommand(
            Command::new(server::CMD)
                .about("Simulator server commands.")
                .arg_required_else_help(true)
                .subcommand(
                    Command::new(server::RUN_CMD)
                        .about("Run the simulator.")
                        .arg(
                            Arg::new(DIRECTORY_FLAG)
                                .long(DIRECTORY_FLAG)
                                .help("RocksDB directory.")
                                .default_value(default_directory)
                                .value_parser(clap::value_parser!(PathBuf))
                                .action(ArgAction::Set),
                        )
                        .arg(
                            Arg::new(PORT_FLAG)
                                .long(PORT_FLAG)
                                .help("Listen port.")
                                .default_value("8080")
                                .value_parser(clap::value_parser!(u16))
                                .action(ArgAction::Set),
                        )
                        .arg(
                            Arg::new(MAX_OPEN_FILES_FLAG)
                                .long(MAX_OPEN_FILES_FLAG)
                                .help("Table files RocksDB keeps open. The process open-file limit must exceed it.")
                                .default_value(server::DEFAULT_MAX_OPEN_FILES.to_string().leak() as &str)
                                .value_parser(clap::value_parser!(u32).range(1..=i64::from(i32::MAX)))
                                .action(ArgAction::Set),
                        )
                        .arg(
                            Arg::new(SUBSCRIPTION_MAX_DURATION_FLAG)
                                .long(SUBSCRIPTION_MAX_DURATION_FLAG)
                                .help("Maximum lifetime of a log subscription in milliseconds. Unbounded when unset.")
                                .value_parser(clap::value_parser!(u64).range(1..))
                                .action(ArgAction::Set),
                        )
                        .arg(
                            Arg::new(SUBSCRIPTION_JITTER_FLAG)
                                .long(SUBSCRIPTION_JITTER_FLAG)
                                .help("Fraction of the maximum subscription lifetime that jitter may remove, from 0 to 1.")
                                .default_value(SubscriptionLifetime::unbounded().jitter().to_string().leak() as &str)
                                .value_parser(clap::value_parser!(f64))
                                .action(ArgAction::Set),
                        )
                        .arg(
                            Arg::new(SHUTDOWN_TIMEOUT_FLAG)
                                .long(SHUTDOWN_TIMEOUT_FLAG)
                                .help("Seconds that shutdown lets open requests finish before closing their connections.")
                                .default_value(DEFAULT_SHUTDOWN_TIMEOUT.as_secs().to_string().leak() as &str)
                                .value_parser(clap::value_parser!(u64))
                                .action(ArgAction::Set),
                        ),
                ),
        )
}

fn serve_config(matches: &ArgMatches) -> ServeConfig {
    ServeConfig {
        shutdown_timeout: Duration::from_secs(
            *matches.get_one::<u64>(SHUTDOWN_TIMEOUT_FLAG).unwrap(),
        ),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let home_directory = std::env::var("HOME").expect("$HOME is not configured");
    let default_directory = PathBuf::from(format!("{home_directory}/.exoware_store_simulator"));
    let default_directory: &'static str = default_directory.to_str().unwrap().to_string().leak();

    let matches = command(default_directory).get_matches();

    let level = if matches.get_flag(VERBOSE_FLAG) {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };
    tracing_subscriber::fmt().with_max_level(level).init();

    // Store write errors are fatal by design: a panicked writer thread can never accept writes
    // again, so kill the process instead of serving reads from a store that silently fails
    // every put. A restart rolls the store forward from its log. `abort` rather than `exit`:
    // exit-time teardown runs while tokio workers and RocksDB background threads are still
    // live and can hang. The kill must stay scoped to the writer threads (not fire on every
    // panic): a panic on a request-serving thread is contained by tokio and fails only that
    // request, so an unconditional abort would let a single bad request kill the process.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        if std::thread::current()
            .name()
            .is_some_and(|name| name.starts_with(WRITER_THREAD_PREFIX))
        {
            std::process::abort();
        }
    }));

    if let Some(server_matches) = matches.subcommand_matches(server::CMD) {
        match server_matches.subcommand() {
            Some((server::RUN_CMD, m)) => {
                let directory = m.get_one::<PathBuf>(DIRECTORY_FLAG).unwrap();
                let port = m.get_one::<u16>(PORT_FLAG).unwrap();
                let max_open_files = m.get_one::<u32>(MAX_OPEN_FILES_FLAG).unwrap();
                let max_open_files =
                    NonZeroU32::new(*max_open_files).expect("the flag must be at least 1");
                let lifetime = match m.get_one::<u64>(SUBSCRIPTION_MAX_DURATION_FLAG) {
                    Some(max) => SubscriptionLifetime::new(Duration::from_millis(*max))
                        .with_jitter(*m.get_one::<f64>(SUBSCRIPTION_JITTER_FLAG).unwrap()),
                    None => SubscriptionLifetime::unbounded(),
                };
                match server::run(directory, *port, max_open_files, lifetime, serve_config(m))
                    .await
                {
                    Ok(()) => return std::process::ExitCode::SUCCESS,
                    Err(e) => {
                        error!(error = ?e, "server failed");
                    }
                }
            }
            _ => error!("invalid subcommand"),
        }
    }

    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_config(args: &[&str]) -> ServeConfig {
        let matches = command("/tmp/simulator")
            .try_get_matches_from(
                ["simulator", server::CMD, server::RUN_CMD]
                    .iter()
                    .chain(args),
            )
            .unwrap();
        let (_, server) = matches.subcommand().unwrap();
        let (_, run) = server.subcommand().unwrap();
        serve_config(run)
    }

    #[test]
    fn shutdown_timeout_defaults_to_thirty_seconds_and_can_be_overridden() {
        assert_eq!(run_config(&[]).shutdown_timeout, Duration::from_secs(30));
        assert_eq!(
            run_config(&["--shutdown-timeout-secs", "5"]).shutdown_timeout,
            Duration::from_secs(5)
        );
    }
}
