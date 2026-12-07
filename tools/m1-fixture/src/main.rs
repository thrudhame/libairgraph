//! Separate developer fixture, never an alternate product networking path.
use airgraph_core::contract::WallTime;
use airgraph_m1_fixture::{FixturePaths, write_post_genesis_fixture};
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
