//! Provisional version-only CLI; no node or consumer API is implemented yet.

use commands::{Command, parse_command};

pub mod commands;
pub mod inbox;
pub mod profiles;

fn main() {
    match parse_command(std::env::args_os()) {
        Ok(Command::Version) => println!("{}", render_version()),
        Err(error) => error.exit(),
    }
}

/// Render local package metadata without implying a protocol or product release.
pub fn render_version() -> String {
    format!(
        "airgraph {} (provisional scaffold)",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::render_version;

    #[test]
    fn version_identifies_the_provisional_tool() {
        assert_eq!(render_version(), "airgraph 0.0.0 (provisional scaffold)");
    }
}
