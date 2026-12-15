use airgraph_chat_contacts::{Contacts, FILE_NAME, Id, hex};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
use airgraph_transport::driver::Output;
use airgraph_transport::{ConversationInfo, NodeEvent};
use clap::Parser;
use mode::Mode;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

mod local_time;
mod mode;
mod probe;
#[path = "../../cli/src/profiles.rs"]
mod profiles;
mod render;

const POLL: Duration = Duration::from_millis(25);
const HELP: &str = "/list | /open <target> | /send <target> <text> | /name <ID prefix> <nickname> | /probe [n] | /help | /quit";
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about = "Chat in established Airgraph conversations")]
struct Args {
    /// Kit containing state/, seeds.txt and optional contacts.toml (default: beside the binary).
    #[arg(long)]
    data: Option<PathBuf>,
    /// Override the local address selected from the route to the seed.
    #[arg(long)]
    ip: Option<IpAddr>,
    /// Local UDP port.
    #[arg(long, default_value_t = 1701)]
    port: u16,
    /// Reader profile; established conversations use their authenticated clocks.
    #[arg(long, default_value = "relaxed", value_parser = profiles::PROFILE_NAMES)]
    profile: String,
    /// Emit timestamped diagnostic observations to stderr (no message text).
    #[arg(long)]
    trace: bool,
    /// Use line-oriented input and output, even on a terminal.
    #[arg(long, conflicts_with = "interactive")]
    plain: bool,
    /// Show the terminal prompt, even when input or output is redirected.
    #[arg(long)]
    interactive: bool,
}

#[derive(PartialEq, Debug)]
enum Input<'a> {
    List,
    Open(&'a str),
    Send(Cow<'a, str>, &'a str),
    Name(&'a str, &'a str),
    Probe(u32),
    Help,
    Quit,
    Ignore,
    Publish(&'a str),
}

fn input(line: &str) -> std::result::Result<Input<'_>, &'static str> {
    let command = line.trim();
    let (word, args) = command
        .split_once(char::is_whitespace)
        .unwrap_or((command, ""));
    let args = args.trim_start();
    match (word, args) {
        ("", _) => Ok(Input::Ignore),
        ("/list", "") => Ok(Input::List),
        ("/help", "") => Ok(Input::Help),
        ("/quit", "") => Ok(Input::Quit),
        ("/open", "") => Err("Usage: /open <nickname or ID prefix>"),
        ("/open", args) => Ok(Input::Open(args)),
        ("/send", args) => send_input(args),
        ("/name", args) => match args.split_once(char::is_whitespace) {
            Some((id, name)) if !name.trim_start().is_empty() => {
                Ok(Input::Name(id, name.trim_start()))
            }
            _ => Err("Usage: /name <ID prefix> <nickname>"),
        },
        ("/probe", "") => Ok(Input::Probe(probe::DEFAULT_COUNT)),
        ("/probe", args) => args
            .parse::<std::num::NonZeroU32>()
            .map(|count| Input::Probe(count.get()))
            .map_err(|_| "Usage: /probe [positive count]"),
        (word, _) if word.starts_with('/') => Err("Unknown command or arguments; use /help."),
        _ => Ok(Input::Publish(line)),
    }
}

fn send_input(args: &str) -> std::result::Result<Input<'_>, &'static str> {
    let usage = r#"Usage: /send <nickname or ID prefix> <text> (quote names like "Friend A")"#;
    let (target, rest) = render::parse_target_token(args).ok_or(usage)?;
    let text = rest.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    if target.is_empty() || text.is_empty() || text.len() == rest.len() {
        return Err(usage);
    }
    Ok(Input::Send(target, text))
}

fn seed_addrs(text: &str) -> Result<Vec<SocketAddr>> {
    let seeds: Vec<SocketAddr> = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    if seeds.is_empty()
        || seeds
            .iter()
            .any(|s| s.port() == 0 || s.ip().is_unspecified())
    {
        return Err("seeds.txt must name at least one seed address and UDP port".into());
    }
    Ok(seeds)
}

fn node_address(ip: Option<IpAddr>, port: u16, seeds: &[SocketAddr]) -> Result<SocketAddr> {
    if port == 0 {
        return Err("local UDP port must be nonzero".into());
    }
    let seed = seeds[0]; // seed_addrs requires one or more addresses.
    let ip = match ip {
        Some(ip) => ip,
        None => {
            // UDP connect selects the route without transmitting a packet.
            let socket = UdpSocket::bind(if seed.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })?;
            socket.connect(seed)?;
            socket.local_addr()?.ip()
        }
    };
    Ok(SocketAddr::new(ip, port))
}

fn chat_node_options(
    data: &Path,
    bind: SocketAddr,
    seeds: Vec<SocketAddr>,
    recipe: &profiles::Recipe,
) -> BlockingOptions {
    BlockingOptions {
        path: data.join("state"),
        create: false,
        ring: Some(BlockingRing { bind, seeds }),
        levers: ReaderLevers {
            ask_while_discovering: recipe.ask_while_discovering,
            withhold: recipe.withhold,
        },
        read_depth: recipe.initial_read_depth,
        minimum_depth: recipe.k_min,
    }
}

fn printable(payload: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(payload).ok()?;
    (!text.trim().is_empty()).then_some(text)
}

#[derive(Debug)]
struct Conversation {
    id: Id,
    hex: String,
    local_author: Option<Id>,
    last_message: Option<Instant>,
    probe: Option<probe::Batch>,
}

impl Conversation {
    fn new(info: ConversationInfo) -> Self {
        Self {
            id: info.conv_id,
            hex: hex(&info.conv_id),
            local_author: info.local_author,
            last_message: None,
            probe: None,
        }
    }

    fn short_id(&self) -> &str {
        &self.hex[..8]
    }

    fn label<'a>(&'a self, contacts: &'a Contacts) -> &'a str {
        contacts
            .nickname(&self.id)
            .unwrap_or_else(|| self.short_id())
    }

    fn start_probe(&mut self, count: u32) -> Result<()> {
        if self.local_author.is_none() {
            return Err("This conversation has no local writer.".into());
        }
        if self.probe.is_some() {
            return Err("A probe is already running in this conversation.".into());
        }
        self.probe = Some(probe::Batch::new(count));
        Ok(())
    }

    fn advance_probe(
        &mut self,
        label: &str,
        out: &mut impl Write,
        publish: impl FnOnce(Id, Vec<u8>) -> Result<()>,
    ) -> io::Result<()> {
        let Some(batch) = &mut self.probe else {
            return Ok(());
        };
        if let Some(timed_out) = batch.timeout(Instant::now()) {
            writeln!(
                out,
                "[{label}] Probe {} timed out after 10 minutes.",
                timed_out.seq
            )?;
        }
        if batch.completed() {
            write_probe_summary(out, label, batch)?;
            self.probe = None;
        } else if let Some(probe) = batch.start_next(Instant::now(), probe::unix_ms()) {
            if let Err(error) = publish(self.id, probe.text().into_bytes()) {
                writeln!(out, "[{label}] Probe {} publish failed: {error}", probe.seq)?;
                self.probe = None;
            } else {
                writeln!(
                    out,
                    "[{label}] Probe {} sent (send_ms={}).",
                    probe.seq, probe.sent_ms
                )?;
            }
        }
        Ok(())
    }
}

fn write_probe_summary(out: &mut impl Write, label: &str, batch: &probe::Batch) -> io::Result<()> {
    let samples = batch.samples();
    writeln!(
        out,
        "[{label}] Probe summary: {}/{} replies.",
        samples.len(),
        batch.count()
    )?;
    for (metric, read) in [
        (
            "there (uncorrected)",
            (|s: &probe::Sample| s.there_ms) as fn(&probe::Sample) -> i128,
        ),
        ("back (uncorrected)", |s: &probe::Sample| s.back_ms),
        ("round trip", |s: &probe::Sample| s.rtt_ms),
    ] {
        if let Some(stats) = probe::stats(samples.iter().map(read)) {
            writeln!(
                out,
                "[{label}] {metric} ms: min={} median={} p90={} max={}",
                stats.min, stats.median, stats.p90, stats.max
            )?;
        }
    }
    Ok(())
}

fn write_probe_sample(
    out: &mut impl Write,
    label: &str,
    entry_id: &Id,
    sample: &probe::Sample,
) -> io::Result<()> {
    writeln!(
        out,
        "[{label}] Probe {}: there={}ms back={}ms rtt={}ms (one-way uncorrected; send_ms={} bot_recv_ms={} bot_send_ms={} recv_ms={} reply_entry={})",
        sample.probe.seq,
        sample.there_ms,
        sample.back_ms,
        sample.rtt_ms,
        sample.probe.sent_ms,
        sample.bot_recv_ms,
        sample.bot_send_ms,
        sample.recv_ms,
        hex(entry_id)
    )
}

struct Chat {
    conversations: BTreeMap<Id, Conversation>,
    contact_file: PathBuf,
    contacts: Contacts,
    active: Option<Id>,
    ready: bool,
}

impl Chat {
    fn new(rows: Vec<ConversationInfo>, contact_file: PathBuf) -> Result<Self> {
        let contacts = Contacts::load(&contact_file)
            .map_err(|e| format!("{}: {e}", contact_file.display()))?;
        let active = (rows.len() == 1).then(|| rows[0].conv_id);
        let conversations = rows
            .into_iter()
            .map(|row| (row.conv_id, Conversation::new(row)))
            .collect();
        Ok(Self {
            conversations,
            contact_file,
            contacts,
            active,
            ready: false,
        })
    }

    fn resolve(&self, selector: &str, by_name: bool) -> Result<Id> {
        let prefix = (!selector.is_empty() && selector.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| selector.to_ascii_lowercase());
        let mut matches = self.conversations.values().filter(|row| {
            (by_name && self.contacts.nickname(&row.id) == Some(selector))
                || prefix.as_ref().is_some_and(|p| row.hex.starts_with(p))
        });
        let id = matches
            .next()
            .ok_or("No matching conversation; use /list.")?
            .id;
        if matches.next().is_some() {
            return Err("Ambiguous conversation; use a longer ID prefix.".into());
        }
        Ok(id)
    }

    fn select(&mut self, selector: &str) -> Result<&str> {
        let id = self.resolve(selector, true)?;
        self.active = Some(id);
        Ok(self.conversations[&id].label(&self.contacts))
    }

    fn active_label(&self) -> Option<&str> {
        self.active
            .map(|id| self.conversations[&id].label(&self.contacts))
    }

    fn send(
        &self,
        selector: Option<&str>,
        text: &str,
        publish: impl FnOnce(Id, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let id = match selector {
            Some(selector) => self.resolve(selector, true)?,
            None => self.active.ok_or("Open a conversation first; use /list.")?,
        };
        publish(id, text.as_bytes().to_vec())
    }

    fn rename(&mut self, selector: &str, nickname: &str) -> Result<()> {
        let id = self.resolve(selector, false)?;
        let mut updated = Contacts::load(&self.contact_file)?;
        updated.set(&id, nickname)?;
        updated.save(&self.contact_file, true)?;
        self.contacts = updated;
        Ok(())
    }

    fn list(&self, now: Instant, mode: Mode, out: &mut impl Write) -> io::Result<()> {
        if mode == Mode::Interactive {
            if self.conversations.is_empty() {
                return writeln!(out, "No established conversations.");
            }
            writeln!(out, "  Nickname | ID | Last message (this session)")?;
        }
        for row in self.conversations.values() {
            let active = if self.active == Some(row.id) {
                '*'
            } else {
                ' '
            };
            let last = row.last_message.map_or_else(
                || "-".into(),
                |time| format!("{}s ago", now.saturating_duration_since(time).as_secs()),
            );
            let label = row.label(&self.contacts);
            let id = row.short_id();
            match mode {
                Mode::Plain => writeln!(out, "{label}\t{id}\t0\t{last}")?,
                Mode::Interactive => writeln!(out, "{active} {label} | {id} | {last}")?,
            }
        }
        Ok(())
    }

    fn event(
        &mut self,
        event: NodeEvent,
        now: Instant,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<Option<Id>> {
        match event {
            NodeEvent::LocalReady { .. } if !self.ready => {
                self.ready = true;
                match mode {
                    Mode::Plain => writeln!(out, "ready")?,
                    Mode::Interactive => writeln!(out, "Ready.")?,
                }
            }
            NodeEvent::PublishFull { .. } => {
                render::error(out, mode, "Message not sent: store full.")?;
            }
            NodeEvent::PublishRejected { rejection, .. } => {
                render::error(out, mode, format!("Could not publish: {rejection}"))?;
            }
            NodeEvent::ContentFlagged { conv_id, .. } => {
                writeln!(out, "[flag] content flagged in {}", &hex(&conv_id)[..8])?;
            }
            NodeEvent::PayloadConflict { blob_ref, index } => {
                writeln!(
                    out,
                    "[flag] payload conflict: {} piece {index}",
                    &hex(&blob_ref)[..8]
                )?;
            }
            NodeEvent::ContentPlaced { conv_id, .. } => {
                if let Some(row) = self.conversations.get_mut(&conv_id) {
                    row.last_message = Some(now);
                }
            }
            NodeEvent::Message {
                conv_id,
                author_cert,
                entry_id,
                payload,
                ..
            } => {
                let recv_ms = probe::unix_ms();
                if let Some(row) = self.conversations.get_mut(&conv_id)
                    && row.local_author != Some(author_cert)
                {
                    row.last_message = Some(now);
                    let label = self.contacts.nickname(&row.id).unwrap_or(&row.hex[..8]);
                    if let Some(reply) = probe::parse_reply(&payload)
                        && let Some(batch) = &mut row.probe
                        && let Some(sample) = batch.accept(reply, now, recv_ms)
                    {
                        write_probe_sample(out, label, &entry_id, sample)?;
                    } else if let Some(text) = printable(&payload) {
                        render::message(
                            out,
                            mode,
                            &local_time::now(),
                            label,
                            self.active != Some(conv_id),
                            text,
                        )?;
                    }
                }
                return Ok(Some(entry_id));
            }
            _ => {}
        }
        Ok(None)
    }

    fn start_probe(&mut self, count: u32) -> Result<()> {
        let id = self.active.ok_or("Open a conversation first; use /list.")?;
        self.conversations
            .get_mut(&id)
            .expect("selected conversation")
            .start_probe(count)
    }

    fn advance_probes(&mut self, node: &mut BlockingNode, out: &mut impl Write) -> io::Result<()> {
        for row in self
            .conversations
            .values_mut()
            .filter(|row| row.probe.is_some())
        {
            let label = row.label(&self.contacts).to_owned();
            row.advance_probe(&label, out, |id, bytes| {
                Ok(node.publish(id, bytes).map(|_| ())?)
            })?;
        }
        Ok(())
    }
}

fn chat_output(
    row: Output,
    trace: bool,
    out: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<Option<NodeEvent>> {
    match row {
        Output::Event(row) => {
            if trace {
                trace_chat_event(&row.event, diagnostics)?;
            }
            Ok(Some(row.event))
        }
        Output::Observation(row) if trace => {
            writeln!(diagnostics, "{} {row:?}", probe::unix_ms())?;
            Ok(None)
        }
        Output::PollWarning(warning) => {
            writeln!(out, "[warning] {warning}")?;
            Ok(None)
        }
        Output::Observation(_) | Output::TransferAdmission(_) => Ok(None),
    }
}

fn trace_chat_event(event: &NodeEvent, out: &mut impl Write) -> io::Result<()> {
    match event {
        NodeEvent::RemoteJoined { .. } => writeln!(out, "{} Remote peer joined.", probe::unix_ms()),
        NodeEvent::ContentPlaced {
            conv_id,
            entry_id,
            blob_id,
            ..
        } => writeln!(
            out,
            "{} ContentPlaced conv={} entry={} blob={}",
            probe::unix_ms(),
            hex(conv_id),
            hex(entry_id),
            hex(blob_id),
        ),
        NodeEvent::PieceArrived {
            blob_ref,
            index,
            count,
            kind,
        } => writeln!(
            out,
            "{} PieceArrived blob={} index={index} count={count} kind={kind}",
            probe::unix_ms(),
            hex(blob_ref),
        ),
        NodeEvent::PayloadComplete { blob_ref } => writeln!(
            out,
            "{} PayloadComplete blob={}",
            probe::unix_ms(),
            hex(blob_ref),
        ),
        _ => Ok(()),
    }
}

fn console() -> io::Result<Receiver<io::Result<String>>> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("chat-input".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        })?;
    Ok(rx)
}

fn run_chat(
    node: &mut BlockingNode,
    chat: &mut Chat,
    keys: Receiver<io::Result<String>>,
    stop: &AtomicBool,
    mode: Mode,
    trace: bool,
    out: impl Write,
) -> Result<()> {
    let mut terminal = render::Terminal::new(out, mode);
    let mut lines = Vec::new();
    if mode == Mode::Interactive {
        terminal.show(b"Connecting...\n", chat.active_label())?;
    }
    while !stop.load(Ordering::Relaxed) {
        match keys.try_recv() {
            Ok(line) => {
                terminal.input_received();
                match input(&line?) {
                    Ok(Input::Quit) => return Ok(()),
                    Ok(command) => run_command(command, chat, node, mode, &mut lines)?,
                    Err(detail) => render::error(&mut lines, mode, detail)?,
                }
            }
            Err(TryRecvError::Disconnected) => return Ok(()),
            Err(TryRecvError::Empty) => {}
        }
        chat.advance_probes(node, &mut lines)?;
        terminal.show(&lines, chat.active_label())?;
        lines.clear();
        if let Some(row) = node.poll_output(POLL)? {
            let entry = match chat_output(row, trace, &mut lines, &mut io::stderr().lock())? {
                Some(event) => chat.event(event, Instant::now(), mode, &mut lines)?,
                None => None,
            };
            terminal.show(&lines, chat.active_label())?;
            lines.clear();
            if let Some(entry) = entry {
                node.acknowledge(entry)?;
            }
        }
    }
    Ok(())
}

fn run_command(
    command: Input<'_>,
    chat: &mut Chat,
    node: &mut BlockingNode,
    mode: Mode,
    out: &mut impl Write,
) -> io::Result<()> {
    let mut send = |target, text| {
        if let Err(error) = chat.send(target, text, |id, bytes| {
            Ok(node.publish(id, bytes).map(|_| ())?)
        }) {
            render::error(out, mode, format!("Could not publish: {error}"))?;
        }
        Ok(())
    };
    match command {
        Input::List => chat.list(Instant::now(), mode, out),
        Input::Open(selector) => match chat.select(selector) {
            Ok(label) => writeln!(out, "Opened {label}."),
            Err(error) => render::error(out, mode, error),
        },
        Input::Name(id, nickname) => match chat.rename(id, nickname) {
            Ok(()) => writeln!(out, "Named {nickname}."),
            Err(error) => render::error(out, mode, format!("Could not name conversation: {error}")),
        },
        Input::Probe(count) => match chat.start_probe(count) {
            Ok(()) => Ok(()),
            Err(error) => render::error(out, mode, error),
        },
        Input::Send(target, text) => send(Some(&target), text),
        Input::Publish(text) => send(None, text),
        Input::Help => writeln!(out, "{HELP}"),
        Input::Ignore | Input::Quit => Ok(()),
    }
}

fn run(args: Args) -> Result<()> {
    let mode = Mode::detect(args.plain, args.interactive);
    let data = match args.data {
        Some(data) => data,
        None => std::env::current_exe()?
            .parent()
            .ok_or("binary has no parent folder")?
            .to_path_buf(),
    };
    let seeds = seed_addrs(&fs::read_to_string(data.join("seeds.txt"))?)?;
    let bind = node_address(args.ip, args.port, &seeds)?;
    let recipe = profiles::load_recipe(&args.profile)?;
    let mut node = BlockingNode::open(chat_node_options(&data, bind, seeds, &recipe))?;
    if args.trace {
        node.enable_observations()?;
    }
    let mut chat = Chat::new(node.list_conversations()?, data.join(FILE_NAME))?;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
    node.start()?;
    let result = (|| {
        run_chat(
            &mut node,
            &mut chat,
            console()?,
            &stop,
            mode,
            args.trace,
            io::stdout().lock(),
        )
    })();
    // The input channel reports EOF only after every buffered command was read.
    // Stop waits for foreground durability, including resumed deferred sends.
    let stopped = node.stop().map(|_| ()).map_err(Into::into);
    result.and(stopped)
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("airgraph-chat: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prototype_output_mode_flags_are_mutually_exclusive() {
        for mode in ["--plain", "--interactive"] {
            assert!(Args::try_parse_from(["airgraph-chat", mode]).is_ok());
        }
        assert!(Args::try_parse_from(["airgraph-chat", "--plain", "--interactive"]).is_err());
    }

    #[test]
    fn prototype_accepts_help_and_addressed_sends() {
        assert_eq!(input("/help"), Ok(Input::Help));
        for (command, target, text) in [
            ("/send Friend A hello", "Friend", "A hello"),
            (r#"/send "Friend A" hello"#, "Friend A", "hello"),
            (r#"/send "Friend: A" hello"#, "Friend: A", "hello"),
            (
                r#"/send "Friend \"A\" \\" hello"#,
                "Friend \"A\" \\",
                "hello",
            ),
            ("/send 1234abcd hello", "1234abcd", "hello"),
        ] {
            assert_eq!(input(command), Ok(Input::Send(Cow::Borrowed(target), text)));
        }
        for invalid in [
            "/send",
            "/send Friend",
            r#"/send "Friend"hello"#,
            r#"/send "Friend\q" hello"#,
        ] {
            assert!(input(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn prototype_addressed_send_keeps_the_active_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let conversations = [[0x11; 32], [0x22; 32]].map(|conv_id| ConversationInfo {
            conv_id,
            local_author: None,
        });
        let mut chat = Chat::new(conversations.to_vec(), dir.path().join(FILE_NAME)).unwrap();
        chat.rename("1111", "Friend").unwrap();
        chat.rename("2222", "Friend A").unwrap();
        chat.select("Friend").unwrap();
        for selector in ["Friend A", "2222"] {
            chat.send(Some(selector), "hello", |id, bytes| {
                assert_eq!(id, [0x22; 32]);
                assert_eq!(bytes, b"hello");
                Ok(())
            })
            .unwrap();
            assert_eq!(chat.active, Some([0x11; 32]));
        }
    }

    #[test]
    fn prototype_auto_opens_a_single_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let chat = Chat::new(
            vec![ConversationInfo {
                conv_id,
                local_author: None,
            }],
            dir.path().join(FILE_NAME),
        )
        .unwrap();
        assert_eq!(chat.active, Some(conv_id));
    }

    #[test]
    fn ea3_chat_accepts_both_offered_profiles() {
        for (profile, discover) in [("relaxed", true), ("paranoid", false)] {
            let args = Args::try_parse_from(["airgraph-chat", "--profile", profile])
                .unwrap_or_else(|_| panic!("chat rejected an offered profile: {profile}"));
            let recipe = profiles::load_recipe(&args.profile).unwrap();
            let addr = "127.0.0.1:1701".parse().unwrap();
            let options = chat_node_options(Path::new("kit"), addr, vec![addr], &recipe);
            assert_eq!(options.levers.ask_while_discovering, discover);
            assert_eq!(options.levers.withhold, recipe.withhold);
            assert_eq!(options.read_depth, recipe.initial_read_depth);
            assert_eq!(options.minimum_depth, recipe.k_min);
        }
        let args = Args::try_parse_from(["airgraph-chat"]).unwrap();
        assert_eq!(args.profile, "relaxed");
        assert!(Args::try_parse_from(["airgraph-chat", "--profile", "other"]).is_err());
    }

    #[test]
    fn ea1_chat_displays_flags_but_keeps_piece_progress_quiet() {
        let root = tempfile::tempdir().unwrap();
        let mut chat = Chat::new(vec![], root.path().join(FILE_NAME)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let blob_ref = [0xab; 32];
        for event in [
            NodeEvent::PieceArrived {
                blob_ref,
                index: 0,
                count: 1,
                kind: 0,
            },
            NodeEvent::PayloadComplete { blob_ref },
        ] {
            assert_eq!(chat.event(event, now, Mode::Plain, &mut out).unwrap(), None);
        }
        assert!(out.is_empty());
        for event in [
            NodeEvent::ContentFlagged {
                conv_id: [0x12; 32],
                author_cert: [0x34; 32],
            },
            NodeEvent::PayloadConflict { blob_ref, index: 0 },
        ] {
            assert_eq!(chat.event(event, now, Mode::Plain, &mut out).unwrap(), None);
        }
        let output = String::from_utf8(out).unwrap();
        assert!(
            output.contains("content flagged in 12121212"),
            "chat hid authenticated content flags"
        );
        assert!(
            output.contains("payload conflict"),
            "chat hid payload conflicts"
        );
    }

    #[test]
    fn ea1_poll_output_shows_warnings_and_traces_piece_progress_only_on_request() {
        use airgraph_transport::OwnedEvent;
        use airgraph_transport::udp::{SocketError, SocketOperation};

        for trace in [false, true] {
            let mut out = Vec::new();
            let mut diagnostics = Vec::new();
            let warning = Output::PollWarning(SocketError {
                operation: SocketOperation::Receive,
                error: io::Error::other("recoverable test warning"),
            });
            assert!(
                chat_output(warning, trace, &mut out, &mut diagnostics)
                    .unwrap()
                    .is_none()
            );
            let output = String::from_utf8(out.clone()).unwrap();
            assert_eq!(output.lines().count(), 1);
            assert!(output.contains("[warning] UDP recv_from"));
            assert!(output.contains("recoverable test warning"));
            let blob_ref = [0x12; 32];
            for event in [
                NodeEvent::PieceArrived {
                    blob_ref,
                    index: 0,
                    count: 1,
                    kind: 0,
                },
                NodeEvent::PayloadComplete { blob_ref },
            ] {
                let row = Output::Event(OwnedEvent {
                    command: None,
                    event: event.clone(),
                });
                assert_eq!(
                    chat_output(row, trace, &mut out, &mut diagnostics).unwrap(),
                    Some(event)
                );
            }
            assert_eq!(out, output.as_bytes());
            let diagnostics = String::from_utf8(diagnostics).unwrap();
            assert_eq!(diagnostics.contains("PieceArrived"), trace);
            assert_eq!(diagnostics.contains("PayloadComplete"), trace);
        }
    }

    #[test]
    fn prototype_ready_once_and_remote_join_only_in_trace() {
        use airgraph_core::contract::{AddressFamily, ConnectionId, Peer, RingKey};
        use airgraph_transport::OwnedEvent;

        let dir = tempfile::tempdir().unwrap();
        let mut chat = Chat::new(vec![], dir.path().join(FILE_NAME)).unwrap();
        let ring = RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        };
        let mut out = Vec::new();
        let mut diagnostics = Vec::new();
        let remote = NodeEvent::RemoteJoined {
            ring,
            peer: Peer {
                id: [0; 32],
                pointer: "127.0.0.1:1701".parse().unwrap(),
            },
        };
        for trace in [false, true] {
            for event in [
                NodeEvent::LocalReady {
                    ring,
                    id: [1; 32],
                    epoch: 1,
                },
                remote.clone(),
            ] {
                let row = Output::Event(OwnedEvent {
                    command: None,
                    event,
                });
                let event = chat_output(row, trace, &mut out, &mut diagnostics)
                    .unwrap()
                    .unwrap();
                chat.event(event, Instant::now(), Mode::Plain, &mut out)
                    .unwrap();
            }
            assert_eq!(!diagnostics.is_empty(), trace);
        }
        assert_eq!(out, b"ready\n");
        assert!(
            String::from_utf8(diagnostics)
                .unwrap()
                .contains("Remote peer joined.")
        );
    }

    #[test]
    fn commands_do_not_reinterpret_plain_text() {
        assert_eq!(input("  a b  "), Ok(Input::Publish("  a b  ")));
        assert_eq!(input("@friend hello"), Ok(Input::Publish("@friend hello")));
        assert_eq!(input(" /list "), Ok(Input::List));
        assert_eq!(input("/open Friend A"), Ok(Input::Open("Friend A")));
        assert_eq!(
            input("/name abc Friend A"),
            Ok(Input::Name("abc", "Friend A"))
        );
        assert_eq!(input("/quit"), Ok(Input::Quit));
        assert_eq!(input("/probe"), Ok(Input::Probe(10)));
        assert_eq!(input("/probe 42"), Ok(Input::Probe(42)));
        assert!(input("/probe 0").is_err());
        assert!(input("/probe 4 2").is_err());
        assert!(input("/name abc").is_err());
        assert!(input("/who").is_err());
    }

    #[test]
    fn single_port_and_route() {
        let seeds = seed_addrs("127.0.0.1:1700\n\n").unwrap();
        assert_eq!(
            node_address(None, 65535, &seeds).unwrap(),
            "127.0.0.1:65535".parse().unwrap()
        );
        assert!(node_address(None, 0, &seeds).is_err());
        assert!(seed_addrs("127.0.0.1:0").is_err());
        assert!(seed_addrs("garbage").is_err());
        assert_eq!(
            render::one_line(printable(b"hey\n\x1b[2J").unwrap()),
            "hey\\n [2J"
        );
        assert_eq!(printable(&[0xff]), None);
    }

    #[test]
    fn select_and_rename_only_verified_ids_and_refuse_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let a = [0xab; 32];
        let mut b = a;
        b[4] = 0xcd;
        let mut contacts = Contacts::default();
        contacts.set(&[0; 32], "Unknown").unwrap();
        contacts.save(&path, false).unwrap();
        let rows = || {
            [a, b]
                .map(|conv_id| ConversationInfo {
                    conv_id,
                    local_author: None,
                })
                .to_vec()
        };
        let mut chat = Chat::new(rows(), path.clone()).unwrap();
        assert!(chat.select("Unknown").is_err());
        assert!(chat.select("abababab").is_err());
        assert!(chat.active.is_none());
        assert_eq!(chat.select("ABABABABCD").unwrap(), "abababab");
        assert_eq!(chat.active, Some(b));
        assert!(chat.rename("abababab", "Buddy").is_err());
        chat.rename("ababababcd", "Buddy").unwrap();
        assert!(chat.rename("ababababab", "Buddy").is_err());
        assert_eq!(chat.select("Buddy").unwrap(), "Buddy");
        assert_eq!(
            Chat::new(rows(), path).unwrap().select("Buddy").unwrap(),
            "Buddy"
        );
    }

    #[test]
    fn verified_message_updates_its_own_row_not_the_selected_row() {
        let dir = tempfile::tempdir().unwrap();
        let a = [0x12; 32];
        let b = [0x34; 32];
        let own = [0x56; 32];
        let rows = [a, b]
            .map(|conv_id| ConversationInfo {
                conv_id,
                local_author: Some(own),
            })
            .to_vec();
        let mut chat = Chat::new(rows, dir.path().join(FILE_NAME)).unwrap();
        chat.select("12121212").unwrap();
        chat.rename("34343434", "Buddy").unwrap();
        let event = |author_cert| NodeEvent::Message {
            conv_id: b,
            author_cert,
            entry_id: [7; 32],
            position: airgraph_core::stream::Position {
                epoch: 1,
                counter: 0,
            },
            payload: b"hello".to_vec(),
        };
        let now = Instant::now();
        let mut out = Vec::new();
        assert_eq!(
            chat.event(event(own), now, Mode::Plain, &mut out).unwrap(),
            Some([7; 32])
        );
        assert!(out.is_empty());
        assert_eq!(
            chat.event(event([0; 32]), now, Mode::Plain, &mut out)
                .unwrap(),
            Some([7; 32])
        );
        chat.list(now + Duration::from_secs(7), Mode::Interactive, &mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("] Buddy: hello\n"));
        assert!(text.contains("* 12121212 | 12121212 | -\n"));
        assert!(text.contains("  Buddy | 34343434 | 7s ago\n"));
    }
}
