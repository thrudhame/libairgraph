//! App argv and interactive commands.

use std::ffi::OsString;

use airgraph::{AG_EMIT_BATCH, AG_EMIT_NOW, AG_EMIT_QUIET};
use clap::{Arg, ArgAction, value_parser};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Version,
    Node(NodeArgs),
    Import {
        state: PathBuf,
        bundle: PathBuf,
        author: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeArgs {
    pub state: PathBuf,
    pub bind: SocketAddr,
    pub seeds: PathBuf,
    pub profile: String,
    pub trace: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Line<'a> {
    Status,
    Airplane(bool),
    List,
    Forget([u8; 32]),
    Policy([u8; 32], u32, u64, u64),
    Flush([u8; 32]),
    Publish([u8; 32], &'a str),
    PublishOnce([u8; 32], u64, String),
    Show,
    Quit,
}

pub fn parse_line(line: &str) -> Result<Option<Line<'_>>, &'static str> {
    let line = line.trim_end_matches(['\r', '\n']);
    let trimmed = line.trim();
    Ok(Some(match trimmed {
        "" => return Ok(None),
        "status" => Line::Status,
        "airplane on" => Line::Airplane(true),
        "airplane off" => Line::Airplane(false),
        "show" => Line::Show,
        "list" => Line::List,
        "quit" => Line::Quit,
        _ if trimmed.starts_with("forget ") => {
            Line::Forget(conversation_id(&trimmed["forget ".len()..])?)
        }
        _ if trimmed.starts_with("flush ") => {
            Line::Flush(conversation_id(&trimmed["flush ".len()..])?)
        }
        _ if trimmed.starts_with("policy ") => parse_emission_policy(&trimmed["policy ".len()..])?,
        _ if trimmed.starts_with("publish-once ") => {
            let (conv_id, rest) = addressed(&trimmed["publish-once ".len()..])?;
            let (id, text) = rest
                .split_once(' ')
                .ok_or("expected publish-once CONV_ID ID JSON_TEXT")?;
            let id = id
                .parse::<u64>()
                .ok()
                .filter(|id| *id > 0)
                .ok_or("expected positive publication ID")?;
            let text =
                serde_json::from_str::<String>(text).map_err(|_| "expected a JSON string")?;
            if text.is_empty() {
                return Err("empty publication text");
            }
            Line::PublishOnce(conv_id, id, text)
        }
        _ => match line.trim_start().strip_prefix("publish ") {
            Some(text) => {
                let (conv_id, text) = addressed(text)?;
                Line::Publish(conv_id, text)
            }
            _ => {
                return Err(
                    "expected status, airplane on|off, list, publish, forget, policy, flush, show, or quit",
                );
            }
        },
    }))
}

fn parse_emission_policy(text: &str) -> Result<Line<'_>, &'static str> {
    let mut words = text.split_ascii_whitespace();
    let usage = "expected policy CONV_ID now|quiet SECONDS|batch COUNT SECONDS";
    let id = conversation_id(words.next().ok_or(usage)?)?;
    let positive = |word: Option<&str>| {
        word.and_then(|n| n.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .ok_or(usage)
    };
    let (mode, count, seconds) = match words.next() {
        Some("now") => (AG_EMIT_NOW, 0, 0),
        Some("quiet") => (AG_EMIT_QUIET, 0, positive(words.next())?),
        Some("batch") => (
            AG_EMIT_BATCH,
            positive(words.next())?,
            positive(words.next())?,
        ),
        _ => return Err(usage),
    };
    if words.next().is_some() {
        return Err(usage);
    }
    Ok(Line::Policy(id, mode, count, seconds))
}

fn addressed(text: &str) -> Result<([u8; 32], &str), &'static str> {
    let (selector, payload) = text.split_once(' ').ok_or("expected CONV_ID and text")?;
    let id = conversation_id(selector)?;
    if payload.is_empty() {
        return Err("empty publication text");
    }
    Ok((id, payload))
}

fn conversation_id(selector: &str) -> Result<[u8; 32], &'static str> {
    if selector.len() != 64 || !selector.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a 64-hex-character conversation ID");
    }
    let mut id = [0; 32];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&selector[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid conversation ID")?;
    }
    Ok(id)
}

fn path_arg(name: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_parser(value_parser!(PathBuf))
        .required(true)
}

/// Parse argv, including argv[0], without exiting or performing an operation.
pub fn parse_command<I, T>(arguments: I) -> Result<Command, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = clap::Command::new("airgraph")
        .about("Provisional libairgraph node and read-only bundle consumer")
        .disable_version_flag(true)
        .subcommand_negates_reqs(true)
        .args_conflicts_with_subcommands(true)
        .arg(
            Arg::new("version")
                .long("version")
                .short('V')
                .help("Print the provisional tool version")
                .action(ArgAction::SetTrue)
                .required(true),
        )
        .subcommand(
            clap::Command::new("node")
                .about("Run a headless node")
                .after_help("The running node is the only writer to its .cli-inbox directory. External edits are not supported while it runs and are read at the next start.")
                .arg(path_arg("state"))
                .arg(
                    Arg::new("bind")
                        .long("bind")
                        .value_parser(value_parser!(SocketAddr))
                        .required(true),
                )
                .arg(path_arg("seeds"))
                .arg(
                    Arg::new("profile")
                        .long("profile")
                        .value_parser(crate::profiles::PROFILE_NAMES)
                        .required(true),
                )
                .arg(Arg::new("trace").long("trace").action(ArgAction::SetTrue)),
        )
        .subcommand(
            clap::Command::new("import")
                .about("Verify and store signed read capability")
                .arg(path_arg("state"))
                .arg(path_arg("bundle"))
                .arg(path_arg("author-fingerprint-file")),
        )
        .try_get_matches_from(arguments)?;
    fn path(matches: &clap::ArgMatches, name: &str) -> PathBuf {
        matches
            .get_one::<PathBuf>(name)
            .expect("required by argv")
            .clone()
    }
    Ok(match matches.subcommand() {
        Some(("node", m)) => Command::Node(NodeArgs {
            state: path(m, "state"),
            bind: *m.get_one("bind").expect("required by argv"),
            seeds: path(m, "seeds"),
            profile: m
                .get_one::<String>("profile")
                .expect("required by argv")
                .clone(),
            trace: m.get_flag("trace"),
        }),
        Some(("import", m)) => Command::Import {
            state: path(m, "state"),
            bundle: path(m, "bundle"),
            author: path(m, "author-fingerprint-file"),
        },
        _ => Command::Version,
    })
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::{Command, parse_command};

    #[test]
    fn ea4_parses_explicit_emission_policies_and_flush() {
        use super::{Line, parse_line};
        let id = "ba".repeat(32);
        assert_eq!(
            parse_line(&format!("policy {id} now")),
            Ok(Some(Line::Policy([0xba; 32], 0, 0, 0)))
        );
        assert_eq!(
            parse_line(&format!("policy {id} quiet 4")),
            Ok(Some(Line::Policy([0xba; 32], 1, 0, 4)))
        );
        assert_eq!(
            parse_line(&format!("policy {id} batch 3 60")),
            Ok(Some(Line::Policy([0xba; 32], 2, 3, 60)))
        );
        assert_eq!(
            parse_line(&format!("flush {id}")),
            Ok(Some(Line::Flush([0xba; 32])))
        );
        assert!(parse_line(&format!("policy {id} quiet 0")).is_err());
        assert!(parse_line(&format!("policy {id} batch 0 60")).is_err());
        assert!(parse_line(&format!("flush {id} extra")).is_err());
    }

    #[test]
    fn c22_forget_requires_one_conversation_id() {
        use super::{Line, parse_line};
        let id = "ab".repeat(32);
        assert_eq!(
            parse_line(&format!("forget {id}")),
            Ok(Some(Line::Forget([0xab; 32])))
        );
        assert!(parse_line(&format!("forget {id} extra")).is_err());
        assert!(parse_line("forget ab").is_err());
    }

    #[test]
    fn line_commands_do_not_rewrite_payload() {
        use super::{Line, parse_line};
        assert_eq!(
            parse_line(&format!("publish {}  a b \r\n", "ab".repeat(32))),
            Ok(Some(Line::Publish([0xab; 32], " a b ")))
        );
        assert_eq!(parse_line("list"), Ok(Some(Line::List)));
        assert!(parse_line("publish no implicit routing").is_err());
        assert_eq!(parse_line("airplane on\n"), Ok(Some(Line::Airplane(true))));
        assert!(parse_line("airplane maybe").is_err());
    }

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
