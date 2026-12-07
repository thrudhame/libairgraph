//! Only version reporting is available at the scaffold checkpoint.

use std::ffi::OsString;

use clap::{Arg, ArgAction};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Version,
}

/// Parse argv, including argv[0], without exiting or performing an operation.
pub fn parse_command<I, T>(arguments: I) -> Result<Command, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    clap::Command::new("airgraph")
        .about("Provisional libairgraph scaffold; node operations are not implemented")
        .disable_version_flag(true)
        .arg(
            Arg::new("version")
                .long("version")
                .short('V')
                .help("Print the provisional tool version")
                .action(ArgAction::SetTrue)
                .required(true),
        )
        .try_get_matches_from(arguments)?;
    Ok(Command::Version)
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::{Command, parse_command};

    #[test]
    fn parses_long_and_short_version_flags() {
        for flag in ["--version", "-V"] {
            assert_eq!(parse_command(["airgraph", flag]).unwrap(), Command::Version);
        }
    }

    #[test]
    fn missing_operation_is_not_success() {
        let error = parse_command(["airgraph"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn rejects_unknown_operations_and_extra_arguments() {
        for arguments in [
            vec!["airgraph", "node"],
            vec!["airgraph", "--unknown"],
            vec!["airgraph", "--version", "extra"],
            vec!["airgraph", "--version=false"],
        ] {
            assert!(parse_command(arguments).is_err());
        }
    }

    #[test]
    fn rejects_repeated_version_flags() {
        let error = parse_command(["airgraph", "--version", "--version"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn help_is_a_display_result_not_an_operation() {
        for flag in ["--help", "-h"] {
            let error = parse_command(["airgraph", flag]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::DisplayHelp);
            assert_eq!(error.exit_code(), 0);
            assert!(error.to_string().contains("--version"));
        }
    }
}
