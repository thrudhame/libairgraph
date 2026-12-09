//! Separate developer fixture, never an alternate product networking path.
use airgraph_core::contract::WallTime;
use airgraph_m1_fixture::{
    FixturePaths, extend_soak_fixtures, write_chat_pair_fixtures, write_post_genesis_fixture,
};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(name = "airgraph-m1-fixture")]
struct Arguments {
    #[command(subcommand)]
    command: FixtureCommand,
}

#[derive(Subcommand)]
enum FixtureCommand {
    /// Provision new, private developer-only states for established 1:1s.
    Pair {
        /// Participant's KIT/state path; create KIT first.
        #[arg(long)]
        participant: PathBuf,
        /// Peer KIT/state path; create each distinct KIT first.
        #[arg(long, required = true)]
        peer: Vec<PathBuf>,
    },
    /// Add soak/probe pairs to private offline copies of morning bot kits.
    Soak {
        #[arg(long)]
        ark: PathBuf,
        #[arg(long)]
        mac: PathBuf,
        #[arg(long)]
        windows: PathBuf,
        #[arg(long)]
        probe: PathBuf,
    },
    Writer {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long = "author-fingerprint")]
        author_fingerprint: PathBuf,
    },
}

fn provision(arguments: Arguments) -> Result<(), Box<dyn std::error::Error>> {
    match arguments.command {
        FixtureCommand::Soak {
            ark,
            mac,
            windows,
            probe,
        } => {
            let now = WallTime(SystemTime::now().duration_since(UNIX_EPOCH)?);
            extend_soak_fixtures([&ark, &mac, &windows], &probe, now)
        }
        FixtureCommand::Pair { participant, peer } => {
            let now = WallTime(SystemTime::now().duration_since(UNIX_EPOCH)?);
            write_chat_pair_fixtures(&participant, &peer, now)
        }
        FixtureCommand::Writer {
            state,
            bundle,
            author_fingerprint,
        } => {
            let now = WallTime(SystemTime::now().duration_since(UNIX_EPOCH)?);
            write_post_genesis_fixture(
                &FixturePaths {
                    state,
                    bundle,
                    fingerprint: author_fingerprint,
                },
                now,
            )
        }
    }
}

fn main() -> ExitCode {
    match provision(Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("airgraph-m1-fixture: {error}");
            ExitCode::FAILURE
        }
    }
}
