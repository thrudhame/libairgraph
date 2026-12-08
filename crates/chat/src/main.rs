use airgraph_chat_contacts::{Contacts, FILE_NAME, Id, hex};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
use airgraph_transport::{ConversationInfo, NodeEvent};
use clap::Parser;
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

const POLL: Duration = Duration::from_millis(25);
const HELP: &str = "/list | /open <nickname or ID prefix> | /name <ID prefix> <nickname> | /quit";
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
}

#[derive(PartialEq, Debug)]
enum Input<'a> {
    List,
    Open(&'a str),
    Name(&'a str, &'a str),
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
        ("/quit", "") => Ok(Input::Quit),
        ("/open", "") => Err("Usage: /open <nickname or ID prefix>"),
        ("/open", args) => Ok(Input::Open(args)),
        ("/name", args) => match args.split_once(char::is_whitespace) {
            Some((id, name)) if !name.trim_start().is_empty() => {
                Ok(Input::Name(id, name.trim_start()))
            }
            _ => Err("Usage: /name <ID prefix> <nickname>"),
        },
        (word, _) if word.starts_with('/') => Err(HELP),
        _ => Ok(Input::Publish(line)),
    }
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

fn open_node(data: &Path, bind: SocketAddr, seeds: Vec<SocketAddr>) -> Result<BlockingNode> {
    Ok(BlockingNode::open(BlockingOptions {
        path: data.join("state"),
        create: false,
        ring: Some(BlockingRing { bind, seeds }),
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
    })?)
}

fn printable(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    (!text.trim().is_empty()).then(|| {
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    })
}

#[derive(Debug)]
struct Conversation {
    id: Id,
    hex: String,
    local_author: Option<Id>,
    last_message: Option<Instant>,
}

impl Conversation {
    fn new(info: ConversationInfo) -> Self {
        Self {
            id: info.conv_id,
            hex: hex(&info.conv_id),
            local_author: info.local_author,
            last_message: None,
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
}

struct Chat {
    conversations: BTreeMap<Id, Conversation>,
    contact_file: PathBuf,
    contacts: Contacts,
    active: Option<Id>,
}

impl Chat {
    fn new(rows: Vec<ConversationInfo>, contact_file: PathBuf) -> Result<Self> {
        let contacts = Contacts::load(&contact_file)
            .map_err(|e| format!("{}: {e}", contact_file.display()))?;
        let conversations = rows
            .into_iter()
            .map(|row| (row.conv_id, Conversation::new(row)))
            .collect();
        Ok(Self {
            conversations,
            contact_file,
            contacts,
            active: None,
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

    fn rename(&mut self, selector: &str, nickname: &str) -> Result<()> {
        let id = self.resolve(selector, false)?;
        let mut updated = Contacts::load(&self.contact_file)?;
        updated.set(&id, nickname)?;
        updated.save(&self.contact_file, true)?;
        self.contacts = updated;
        Ok(())
    }

    fn list(&self, now: Instant, out: &mut impl Write) -> io::Result<()> {
        if self.conversations.is_empty() {
            return writeln!(out, "No established conversations.");
        }
        writeln!(out, "  Nickname | ID | Last message (this session)")?;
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
            writeln!(
                out,
                "{active} {} | {} | {last}",
                row.label(&self.contacts),
                row.short_id()
            )?;
        }
        Ok(())
    }

    fn event(
        &mut self,
        event: NodeEvent,
        now: Instant,
        out: &mut impl Write,
    ) -> io::Result<Option<Id>> {
        match event {
            NodeEvent::LocalReady { .. } => writeln!(out, "Network ready.")?,
            NodeEvent::RemoteJoined { .. } => writeln!(out, "Remote peer joined.")?,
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
                if let Some(row) = self.conversations.get_mut(&conv_id)
                    && row.local_author != Some(author_cert)
                {
                    row.last_message = Some(now);
                    if let Some(text) = printable(&payload) {
                        writeln!(out, "[{}] {text}", row.label(&self.contacts))?;
                        out.flush()?;
                    }
                }
                return Ok(Some(entry_id));
            }
            _ => {}
        }
        Ok(None)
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
    mut out: impl Write,
) -> Result<()> {
    writeln!(
        out,
        "Airgraph chat. Open a conversation before sending text."
    )?;
    writeln!(out, "{HELP}")?;
    out.flush()?;
    while !stop.load(Ordering::Relaxed) {
        match keys.try_recv() {
            Ok(line) => match input(&line?) {
                Ok(Input::Quit) => return Ok(()),
                Ok(Input::List) => chat.list(Instant::now(), &mut out)?,
                Ok(Input::Open(selector)) => match chat.select(selector) {
                    Ok(label) => writeln!(out, "Opened {label}.")?,
                    Err(error) => writeln!(out, "{error}")?,
                },
                Ok(Input::Name(id, nickname)) => match chat.rename(id, nickname) {
                    Ok(()) => writeln!(out, "Named {nickname}.")?,
                    Err(error) => writeln!(out, "Could not name conversation: {error}")?,
                },
                Ok(Input::Publish(text)) => match chat.active {
                    Some(id) => {
                        if let Err(error) = node.publish(id, text.as_bytes().to_vec()) {
                            writeln!(out, "Could not publish: {error}")?;
                        }
                    }
                    None => writeln!(out, "Open a conversation first; use /list.")?,
                },
                Ok(Input::Ignore) => {}
                Err(detail) => writeln!(out, "{detail}")?,
            },
            Err(TryRecvError::Disconnected) => return Ok(()),
            Err(TryRecvError::Empty) => {}
        }
        out.flush()?;
        if let Some(row) = node.poll_event(POLL)? {
            if let Some(entry) = chat.event(row.event, Instant::now(), &mut out)? {
                node.acknowledge(entry)?;
            }
            out.flush()?;
        }
    }
    Ok(())
}

fn run(args: Args) -> Result<()> {
    let data = match args.data {
        Some(data) => data,
        None => std::env::current_exe()?
            .parent()
            .ok_or("binary has no parent folder")?
            .to_path_buf(),
    };
    let seeds = seed_addrs(&fs::read_to_string(data.join("seeds.txt"))?)?;
    let bind = node_address(args.ip, args.port, &seeds)?;
    let mut node = open_node(&data, bind, seeds)?;
    let mut chat = Chat::new(node.list_conversations()?, data.join(FILE_NAME))?;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
    node.start()?;
    let result = (|| run_chat(&mut node, &mut chat, console()?, &stop, io::stdout().lock()))();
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
        assert_eq!(printable(b"hey\n\x1b[2J"), Some("hey  [2J".into()));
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
            chat.event(event(own), now, &mut out).unwrap(),
            Some([7; 32])
        );
        assert!(out.is_empty());
        assert_eq!(
            chat.event(event([0; 32]), now, &mut out).unwrap(),
            Some([7; 32])
        );
        chat.list(now + Duration::from_secs(7), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("[Buddy] hello\n"));
        assert!(text.contains("* 12121212 | 12121212 | -\n"));
        assert!(text.contains("  Buddy | 34343434 | 7s ago\n"));
    }
}
