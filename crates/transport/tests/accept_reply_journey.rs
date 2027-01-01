use airgraph_core::contract::{ByteLimit, WallTime};
use airgraph_core::events::PrimaryKind;
use airgraph_core::first_contact::card_shelf;
use airgraph_core::identity::{author_fingerprint, cert_digest, decode_shareable_card};
use airgraph_core::receiver::{VerifiedEntry, verify_open_entry};
use airgraph_core::recovery::{Conversation, Snapshot};
use airgraph_core::tenant::{Shelf, VerifiedBox};
use airgraph_store::{BoxRole, FileStore, OpenMode};
use airgraph_transport::activity::{Kind, Ownership};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
use airgraph_transport::driver::{Output, recover_reference_snapshot};
use airgraph_transport::provision::provision_fresh_kit;
use airgraph_transport::trace::{AskKind, PolicyObservation, Trace};
use airgraph_transport::{KnockTerms, NodeEvent, OwnedEvent};
use airgraph_wire::schema::{BoxFrame, EntryBody, encode_placement};
use airgraph_wire::v0::{NETWORK_EPOCH_HOURS, PULL_SECS, REQUEST_LIFETIME_SECS};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write as _};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant, SystemTime};

#[path = "accept_reply_journey/crossed.rs"]
mod crossed;

const CHILD: &str = "AIRGRAPH_ACCEPT_JOURNEY_CHILD";
const WALL_ORIGIN: &str = "AIRGRAPH_ACCEPT_JOURNEY_WALL_ORIGIN";
const DEPTH: u16 = 4;
// The fixed contact-card profile is independent of the nodes' read depth.
const CARD_DEPTH: u16 = 12;
const JOURNEY_EPOCH: u64 = 7000;
const JOURNEY_WALL: u64 = (JOURNEY_EPOCH * NETWORK_EPOCH_HOURS + 33) * 3600;
const DELIVERY_WAIT: Duration = Duration::from_secs(2 * PULL_SECS + REQUEST_LIFETIME_SECS);
const POLL: Duration = Duration::from_millis(20);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn thread_id(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn shelf_name(shelf: Shelf) -> String {
    format!("{}:{}", shelf.depth(), hex(&shelf.key()))
}

fn options(path: &Path, bind: SocketAddr, seed: Option<SocketAddr>) -> BlockingOptions {
    BlockingOptions {
        path: path.into(),
        create: seed.is_none(),
        ring: Some(BlockingRing {
            bind,
            seeds: seed.into_iter().collect(),
        }),
        levers: ReaderLevers {
            ask_while_discovering: true,
            withhold: false,
        },
        read_depth: DEPTH,
        minimum_depth: DEPTH,
        prekey_policy: Some(airgraph_core::opening::PrekeyPolicy {
            window_epochs: 4,
            settle_epochs: 2,
        }),
    }
}

fn loopback() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

// Each restarted process uses the same test origin. After opening, the
// injected wall advances with monotonic elapsed time, including pull wakes.
struct JourneyClock {
    wall: Arc<AtomicU64>,
    initial: u64,
    opened: Instant,
}

impl JourneyClock {
    fn new(started: u64) -> Self {
        Self::with_origin(started, JOURNEY_WALL)
    }

    fn with_origin(started: u64, origin: u64) -> Self {
        let elapsed = SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_secs()
            .saturating_sub(started);
        let initial = origin + elapsed;
        Self {
            wall: Arc::new(AtomicU64::new(initial)),
            initial,
            opened: Instant::now(),
        }
    }

    fn open(&self, options: BlockingOptions) -> BlockingNode {
        BlockingNode::open_with_wall_clock(options, 64 * 1024 * 1024, Arc::clone(&self.wall))
            .unwrap()
    }

    fn tick(&self) {
        self.wall.store(
            self.initial + self.opened.elapsed().as_secs(),
            Ordering::Relaxed,
        );
    }

    fn turn(&mut self, wall: u64) {
        self.initial = wall;
        self.opened = Instant::now();
        self.tick();
    }

    fn advance(&mut self, seconds: u64) {
        self.initial += seconds;
        self.tick();
    }
}

struct Seed {
    node: BlockingNode,
    clock: JourneyClock,
    started: u64,
}

impl Seed {
    fn open(options: BlockingOptions) -> Self {
        let started = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let clock = JourneyClock::new(started);
        let node = clock.open(options);
        Self {
            node,
            clock,
            started,
        }
    }

    fn poll(&mut self) -> Option<OwnedEvent> {
        self.clock.tick();
        self.node.poll_event(POLL).unwrap()
    }

    fn turned_to(&mut self, wall: u64) {
        self.started = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs();
        self.clock.turn(wall);
    }
}

fn invitation_line(observation: &PolicyObservation) -> Option<String> {
    let (proof, epoch, shelf, peer, id) = match observation {
        PolicyObservation::PrimaryAccepted {
            id,
            peer,
            shelf,
            epoch,
            kind: PrimaryKind::Invitation,
        } => ("invitation-accepted", epoch, shelf, peer, id),
        PolicyObservation::PrimaryHeld {
            id,
            peer,
            shelf,
            epoch,
            kind: PrimaryKind::Invitation,
        } => ("invitation-held", epoch, shelf, peer, id),
        _ => return None,
    };
    Some(format!(
        "{proof} {epoch} {} {} {}",
        shelf_name(*shelf),
        hex(peer),
        hex(id)
    ))
}

fn invitation_at<'a>(line: &'a str, target: &str, peers: &[&str]) -> Option<(&'a str, &'a str)> {
    let (proof, tail) = line.split_once(' ')?;
    if !matches!(proof, "invitation-accepted" | "invitation-held") {
        return None;
    }
    let (peer, id) = tail.strip_prefix(target)?.split_once(' ')?;
    peers.contains(&peer).then_some((peer, id))
}

#[test]
fn invitation_custody_requires_an_invitation_at_the_expected_holder_shelf_and_epoch() {
    let id = [1; 32];
    let peer = [2; 32];
    let shelf = Shelf::cut(CARD_DEPTH, [3; 32]).unwrap();
    let epoch = JOURNEY_EPOCH;
    let target = format!("{epoch} {} ", shelf_name(shelf));
    let holder = hex(&peer);
    let accepted = |kind| PolicyObservation::PrimaryAccepted {
        id,
        peer,
        shelf,
        epoch,
        kind,
    };
    let held = |kind| PolicyObservation::PrimaryHeld {
        id,
        peer,
        shelf,
        epoch,
        kind,
    };
    assert!(invitation_line(&accepted(PrimaryKind::Key)).is_none());
    assert!(invitation_line(&held(PrimaryKind::Key)).is_none());
    let accepted = invitation_line(&accepted(PrimaryKind::Invitation)).unwrap();
    let held = invitation_line(&held(PrimaryKind::Invitation)).unwrap();
    assert!(accepted.starts_with("invitation-accepted "));
    assert!(held.starts_with("invitation-held "));
    let next = format!("{} {} ", epoch + 1, shelf_name(shelf));
    let other = Shelf::cut(CARD_DEPTH, [4; 32]).unwrap();
    let wrong = format!("{epoch} {} ", shelf_name(other));
    let unrelated = format!("data {target}{holder} {}", hex(&id));
    assert!(invitation_at(&unrelated, &target, &[&holder]).is_none());
    for line in [accepted, held] {
        let (name, found) = invitation_at(&line, &target, &[&holder]).unwrap();
        assert_eq!(name, holder);
        assert_eq!(thread_id(found), id);
        assert!(invitation_at(&line, &target, &["other"]).is_none());
        assert!(invitation_at(&line, &next, &[&holder]).is_none());
        assert!(invitation_at(&line, &wrong, &[&holder]).is_none());
    }
}

fn report_output(output: Output) {
    use PolicyObservation::{
        AskIssued, DataVerified, IndexAccepted, PullFinished, RegisterAccepted,
    };
    match output {
        Output::Event(row) => match row.event {
            NodeEvent::LocalReady { id, epoch, .. } => {
                println!("ready {}", hex(&id));
                println!("edition_ready {epoch} {}", hex(&id));
            }
            NodeEvent::KnockReceived {
                thread_id,
                persona_fingerprint,
                intro,
            } => {
                assert_eq!(intro.as_deref(), Some(b"reply journey".as_slice()));
                println!("knock {} {}", hex(&thread_id), hex(&persona_fingerprint));
            }
            NodeEvent::AcceptanceCandidate {
                thread_id,
                e_b,
                conv_id,
                found_epoch,
            } => println!(
                "candidate {} {} {} {found_epoch}",
                hex(&thread_id),
                hex(&e_b),
                hex(&conv_id)
            ),
            NodeEvent::ConversationChanged(state) => println!(
                "conversation {} {:?} {} {}",
                hex(&state.conv_id),
                state.capability,
                state.peer_proven,
                state.peer_genesis,
            ),
            NodeEvent::PublishCommitted { key, entry_id, .. } => {
                println!(
                    "published {} {key} {}",
                    row.command.unwrap().0,
                    hex(&entry_id)
                );
            }
            NodeEvent::PublishFull { .. } | NodeEvent::PublishRejected { .. } => {
                panic!("publication failed: {:?}", row.event)
            }
            NodeEvent::ContentPlaced {
                conv_id, entry_id, ..
            } => {
                println!("placed {} {}", hex(&conv_id), hex(&entry_id));
            }
            NodeEvent::Message {
                conv_id,
                author_cert,
                entry_id,
                payload,
                ..
            } => {
                println!(
                    "message {} {} {} {}",
                    hex(&conv_id),
                    hex(&author_cert),
                    hex(&entry_id),
                    hex(&payload)
                );
            }
            _ => {}
        },
        Output::Observation(Trace::Policy(observation)) => match observation {
            RegisterAccepted { peer, shelf, .. } => {
                println!("register {} {}", hex(&peer.id), shelf_name(shelf));
            }
            IndexAccepted {
                peer,
                shelf,
                holders,
                ..
            } => {
                for holder in holders {
                    println!(
                        "index {} {} {}",
                        hex(&peer.id),
                        shelf_name(shelf),
                        hex(&holder)
                    );
                }
            }
            AskIssued { ask, token, .. } if matches!(ask.kind, AskKind::Get { .. }) => {
                println!(
                    "get {} {} {}",
                    hex(&ask.remote),
                    shelf_name(ask.shelf),
                    hex(&token.id.0)
                );
            }
            DataVerified {
                token,
                peer,
                shelf,
                boxes,
            } => {
                for id in boxes {
                    println!(
                        "data {} {} {} {}",
                        hex(&peer.id),
                        shelf_name(shelf),
                        hex(&token.id.0),
                        hex(&id)
                    );
                }
            }
            PullFinished { shelf, .. } => println!("finished {}", shelf_name(shelf)),
            other => {
                if let Some(line) = invitation_line(&other) {
                    println!("{line}");
                }
            }
        },
        _ => {}
    }
}

#[test]
fn reply_journey_child() {
    let Some(path) = std::env::var_os(CHILD) else {
        return;
    };
    let bind = std::env::var("AIRGRAPH_ACCEPT_JOURNEY_BIND")
        .unwrap()
        .parse()
        .unwrap();
    let seed = std::env::var("AIRGRAPH_ACCEPT_JOURNEY_SEED")
        .unwrap()
        .parse()
        .unwrap();
    let started = std::env::var("AIRGRAPH_ACCEPT_JOURNEY_STARTED")
        .unwrap()
        .parse()
        .unwrap();
    let origin = std::env::var(WALL_ORIGIN)
        .ok()
        .map_or(JOURNEY_WALL, |origin| origin.parse().unwrap());
    let mut clock = JourneyClock::with_origin(started, origin);
    let mut node = clock.open(options(Path::new(&path), bind, Some(seed)));
    node.enable_observations().unwrap();
    node.enable_activity().unwrap();
    let (send, commands) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if send.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    loop {
        clock.tick();
        match commands.try_recv() {
            Ok(line) => {
                let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
                match command {
                    "activity" => {
                        let snapshot = node.activity().unwrap().unwrap();
                        for row in snapshot.rows {
                            println!(
                                "activity {:?} {} {} {:?}",
                                row.kind, row.shelf, row.number, row.ownership
                            );
                        }
                        println!("activity-end");
                    }
                    "card" => println!("card {}", node.export_card().unwrap().unwrap()),
                    "list" => {
                        let states = node.list_conversation_states().unwrap();
                        for state in &states {
                            println!(
                                "state {} {:?} {} {}",
                                hex(&state.conv_id),
                                state.capability,
                                state.peer_proven,
                                state.peer_genesis
                            );
                        }
                        println!("listed {}", states.len());
                    }
                    "start" => {
                        node.start().unwrap();
                        println!("started");
                    }
                    "turn" => clock.turn(argument.parse().unwrap()),
                    "advance" => clock.advance(argument.parse().unwrap()),
                    "knock" => {
                        node.send_knock(
                            argument.into(),
                            KnockTerms {
                                epoch_hours: 8,
                                window_hours: 96,
                                intro: Some(b"reply journey".to_vec()),
                            },
                        )
                        .unwrap();
                        println!("queued");
                    }
                    "stop" => {
                        node.stop().unwrap();
                        println!("stopped");
                    }
                    "accept" => {
                        node.accept_knock(thread_id(argument)).unwrap();
                        println!("accepted");
                    }
                    "publish" => {
                        let (conversation, rest) = argument.split_once(' ').unwrap();
                        let (key, text) = rest.split_once(' ').unwrap();
                        let id = node
                            .submit_keyed_publish(
                                thread_id(conversation),
                                key.parse().unwrap(),
                                text.as_bytes().to_vec(),
                            )
                            .unwrap();
                        println!("submitted {key} {}", id.0);
                    }
                    "exit" => break,
                    _ => panic!("unknown test command: {command}"),
                }
            }
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {}
        }
        if let Some(output) = node.poll_output(POLL).unwrap() {
            let receipt = match &output {
                Output::Event(row) => match &row.event {
                    NodeEvent::Message { entry_id, .. } => Some(*entry_id),
                    _ => None,
                },
                _ => None,
            };
            report_output(output);
            if let Some(entry_id) = receipt {
                node.acknowledge(entry_id).unwrap();
            }
        }
        std::io::stdout().flush().unwrap();
    }
}

struct Participant {
    child: Child,
    lines: Receiver<String>,
    transcript: Vec<String>,
}

impl Participant {
    fn open(path: &Path, bind: SocketAddr, seed: SocketAddr, started: u64) -> Self {
        Self::open_at(path, bind, seed, started, JOURNEY_WALL)
    }

    fn open_at(path: &Path, bind: SocketAddr, seed: SocketAddr, started: u64, origin: u64) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "reply_journey_child", "--nocapture", "--quiet"])
            .env(CHILD, path)
            .env("AIRGRAPH_ACCEPT_JOURNEY_BIND", bind.to_string())
            .env("AIRGRAPH_ACCEPT_JOURNEY_SEED", seed.to_string())
            .env("AIRGRAPH_ACCEPT_JOURNEY_STARTED", started.to_string())
            .env(WALL_ORIGIN, origin.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            transcript: Vec::new(),
        }
    }

    fn command(&mut self, command: &str) {
        let input = self.child.stdin.as_mut().unwrap();
        writeln!(input, "{command}").unwrap();
        input.flush().unwrap();
    }

    #[track_caller]
    fn wait_for(&mut self, seed: &mut Seed, matches: impl Fn(&str) -> bool) -> String {
        self.wait_since(seed, 0, matches)
    }

    fn mark(&mut self) -> usize {
        self.transcript.extend(self.lines.try_iter());
        self.transcript.len()
    }

    #[track_caller]
    fn wait_since(
        &mut self,
        seed: &mut Seed,
        mark: usize,
        matches: impl Fn(&str) -> bool,
    ) -> String {
        let deadline = Instant::now() + DELIVERY_WAIT;
        loop {
            self.transcript.extend(self.lines.try_iter());
            if let Some(found) = self.transcript[mark..].iter().find(|line| matches(line)) {
                return found.clone();
            }
            assert!(
                Instant::now() < deadline && self.child.try_wait().unwrap().is_none(),
                "no matching participant output: {:?}",
                self.transcript
            );
            seed.poll();
        }
    }

    fn wait_invitation_custody(
        &mut self,
        seed: &mut Seed,
        shelf: Shelf,
        epoch: u64,
        holders: &[&str],
    ) -> (String, [u8; 32]) {
        let target = format!("{epoch} {} ", shelf_name(shelf));
        let line = self.wait_for(seed, |line| invitation_at(line, &target, holders).is_some());
        let (peer, id) = invitation_at(&line, &target, holders).unwrap();
        (peer.to_owned(), thread_id(id))
    }

    fn verify_invitation(
        &mut self,
        seed: &mut Seed,
        shelf: Shelf,
        (peer, id): &(String, [u8; 32]),
    ) {
        let route = format!("{peer} {}", shelf_name(shelf));
        let prefix = format!("data {route} ");
        let suffix = format!(" {}", hex(id));
        let data = self.wait_for(seed, |line| {
            line.starts_with(&prefix) && line.ends_with(&suffix)
        });
        let token = data
            .strip_prefix(&prefix)
            .unwrap()
            .strip_suffix(&suffix)
            .unwrap();
        let get = format!("get {route} {token}");
        assert!(
            self.transcript
                .iter()
                .take_while(|line| **line != data)
                .any(|line| *line == get)
        );
    }

    fn assert_activity_arrival(&mut self, seed: &mut Seed) {
        let mark = self.mark();
        self.command("activity");
        self.wait_since(seed, mark, |line| line == "activity-end");
        assert!(
            self.transcript[mark..].iter().any(|line| {
                line.starts_with("activity Received ") && line.ends_with(" Incoming")
            })
        );
    }

    fn close(&mut self) {
        self.command("exit");
        assert!(self.child.wait().unwrap().success());
        self.transcript.extend(self.lines.iter());
    }

    fn assert_fresh(&mut self, seed: &mut Seed) {
        self.command("list");
        assert_eq!(
            self.wait_for(seed, |line| line.starts_with("listed ")),
            "listed 0"
        );
    }

    fn assert_reopened(&mut self, seed: &mut Seed, conv: [u8; 32]) {
        let mark = self.mark();
        self.command("list");
        assert_eq!(
            self.wait_since(seed, mark, |line| line.starts_with("listed ")),
            "listed 1"
        );
        assert!(
            self.transcript[mark..].contains(&format!("state {} Writable true true", hex(&conv)))
        );
    }

    fn publish(&mut self, seed: &mut Seed, conv: [u8; 32], key: u64, text: &str) -> [u8; 32] {
        self.command(&format!("publish {} {key} {text}", hex(&conv)));
        let submitted = format!("submitted {key} ");
        let receipt = self.wait_for(seed, |line| line.starts_with(&submitted));
        let command = receipt.strip_prefix(&submitted).unwrap();
        let prefix = format!("published {command} {key} ");
        let published = self.wait_for(seed, |line| line.starts_with(&prefix));
        thread_id(published.strip_prefix(&prefix).unwrap())
    }
}

impl Drop for Participant {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn provision(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::create_dir(&path).unwrap();
    let now = WallTime(Duration::from_secs(JOURNEY_WALL));
    provision_fresh_kit(&path, now).unwrap();
    path.join("state")
}

fn recovered(store: &FileStore) -> Snapshot {
    recover_reference_snapshot(store, ByteLimit(usize::MAX)).unwrap()
}

fn assert_holder_route(
    transcript: &[String],
    registrations: &[String],
    holder: &str,
    shelf: Shelf,
    ids: &[[u8; 32]],
    notice: &str,
) {
    let shelf = shelf_name(shelf);
    let listing = format!(" {shelf} {holder}");
    let get = format!("get {holder} {shelf} ");
    let ids: Vec<_> = ids.iter().map(|id| hex(id)).collect();
    let before_notice = transcript.split(|line| line == notice).next().unwrap();
    for (index, line) in before_notice.iter().enumerate() {
        let Some(indexer) = line
            .strip_prefix("index ")
            .and_then(|line| line.strip_suffix(&listing))
        else {
            continue;
        };
        let register = format!("register {indexer} {shelf}");
        if !registrations.contains(&register) {
            continue;
        }
        let after_index = &before_notice[index + 1..];
        if let Some((get, data)) = after_index.iter().enumerate().find_map(|(i, line)| {
            let token = line.strip_prefix(&get)?;
            ids.iter().find_map(|id| {
                let data = format!("data {holder} {shelf} {token} {id}");
                after_index[i + 1..].contains(&data).then_some((line, data))
            })
        }) {
            println!("{register}\n{line}\n{get}\n{data}\n{notice}");
            return;
        }
    }
    panic!("no matching registration, INDEX, GET and DATA: {registrations:?} {before_notice:?}");
}

fn exchange(
    sender: &mut Participant,
    receiver: &mut Participant,
    seed: &mut Seed,
    conv: [u8; 32],
    cert: [u8; 32],
    key: u64,
    text: &str,
) -> [u8; 32] {
    let id = sender.publish(seed, conv, key, text);
    let (conv, entry) = (hex(&conv), hex(&id));
    let placed = format!("placed {conv} {entry}");
    sender.wait_for(seed, |line| line == placed);
    let message = format!(
        "message {conv} {} {entry} {}",
        hex(&cert),
        hex(text.as_bytes())
    );
    receiver.wait_for(seed, |line| line == message);
    id
}

fn exact_local_stream(store: &FileStore, conv: &Conversation) -> Vec<VerifiedEntry> {
    exact_local_stream_except(store, conv, None)
}

fn exact_local_stream_except(
    store: &FileStore,
    conv: &Conversation,
    earlier_genesis: Option<[u8; 32]>,
) -> Vec<VerifiedEntry> {
    let author = conv.author.as_ref().unwrap();
    let cert = cert_digest(&author.identity.local.cert).unwrap();
    let tip = author.high_water().unwrap();
    let mut entries = BTreeMap::new();
    for file in store.box_files().unwrap().filter(|file| {
        file.header.role == BoxRole::Own
            && file.header.conversation == Some(conv.knowledge.conv_id)
            && Some(file.header.protocol_id) != earlier_genesis
    }) {
        let bytes = store.read_box_body(file.body).unwrap();
        let frame = BoxFrame::decode(&bytes).unwrap();
        let paid = Shelf::from_placement(frame.placement);
        let boxed = VerifiedBox::verify(bytes, paid).unwrap();
        let opened =
            verify_open_entry(&conv.knowledge, &boxed, &[tip.epoch], 0..tip.counter + 1, 8)
                .unwrap_or_else(|error| {
                    panic!("cannot reopen own box {}: {error:?}", hex(&boxed.id()))
                });
        for entry in opened.entries {
            assert_eq!(entry.author_cert, cert);
            assert!(entries.insert(entry.position, entry).is_none());
        }
    }
    entries.into_values().collect()
}

fn verify_streams(
    alice_path: &Path,
    bob_path: &Path,
    conv_id: [u8; 32],
    alice_text: [[u8; 32]; 2],
    bob_text: [[u8; 32]; 2],
) {
    verify_streams_with_early_genesis(alice_path, bob_path, conv_id, alice_text, bob_text, None);
}

fn verify_streams_with_early_genesis(
    alice_path: &Path,
    bob_path: &Path,
    conv_id: [u8; 32],
    alice_text: [[u8; 32]; 2],
    bob_text: [[u8; 32]; 2],
    earlier_genesis: Option<([u8; 32], &VerifiedEntry)>,
) {
    let alice_store = FileStore::open(alice_path, OpenMode::Existing).unwrap();
    let alice = recovered(&alice_store);
    let alice_conv = &alice.conversations[&conv_id];
    let bob_store = FileStore::open(bob_path, OpenMode::Existing).unwrap();
    let bob = recovered(&bob_store);
    let bob_conv = &bob.conversations[&conv_id];
    let a = exact_local_stream(&alice_store, alice_conv);
    let b = exact_local_stream_except(&bob_store, bob_conv, earlier_genesis.map(|(id, _)| id));
    let [fate, a_genesis, alice_first, alice_next] = a.as_slice() else {
        panic!("expected four entries in A's stream, found {}", a.len())
    };
    let [b_genesis, bob_first, bob_next] = match (earlier_genesis, b.as_slice()) {
        (Some((_, genesis)), [first, next]) => [genesis, first, next],
        (None, [genesis, first, next]) => [genesis, first, next],
        _ => panic!("expected B PREKEY and two messages"),
    };
    let journal = &bob.accepted_knocks[0];
    let EntryBody::Fate(designate) = &fate.body else {
        panic!("A stream starts with DESIGNATE")
    };
    assert!(designate.winner.is_none());
    assert_eq!(designate.transcript_hash, journal.accepted.transcript_hash);
    assert_eq!(
        designate.accepter_ephemeral,
        journal.accepted.binding.ephemeral_public
    );
    assert_eq!(
        &designate.reply_entropy,
        journal.accepted.binding.reply_entropy.as_bytes()
    );
    for entry in [a_genesis, b_genesis] {
        let EntryBody::Prekey(prekey) = &entry.body else {
            panic!("expected genesis PREKEY")
        };
        assert_eq!(prekey.conv_id, conv_id);
        assert_eq!(prekey.cert_digest, entry.author_cert);
        assert_eq!(prekey.start_epoch, entry.position.epoch);
        assert!(prekey.supersedes.is_none());
        assert!(!prekey.burn);
    }
    let a_stream = [fate, a_genesis, alice_first, alice_next];
    let b_stream = [b_genesis, bob_first, bob_next];
    for (stream, receiver) in [(&a_stream[..], bob_conv), (&b_stream[..], alice_conv)] {
        assert!(stream[0].parents.is_empty());
        for pair in stream.windows(2) {
            assert_eq!(pair[1].parents, [pair[0].entry_id]);
        }
        for entry in stream {
            assert!(
                receiver
                    .reader
                    .audit_entry_ids()
                    .any(|row| row == (entry.entry_id, true))
            );
        }
    }
    for (entries, ids) in [
        ([alice_first, alice_next], alice_text),
        ([bob_first, bob_next], bob_text),
    ] {
        for (entry, id) in entries.into_iter().zip(ids) {
            assert!(matches!(entry.body, EntryBody::Content(_)));
            assert_eq!(entry.entry_id, id);
        }
    }
}

#[test]
fn reply_uses_tenant_custody_and_survives_both_process_restarts() {
    let temp = tempfile::tempdir().unwrap();
    let sockets = [loopback(), loopback(), loopback()];
    let [seed_addr, alice_addr, bob_addr] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    drop(sockets);
    let seed_path = temp.path().join("seed");
    let mut seed = Seed::open(options(&seed_path, seed_addr, None));
    seed.node.enable_activity().unwrap();
    seed.node.start().unwrap();
    let deadline = Instant::now() + DELIVERY_WAIT;
    let (seed_id, epoch) = loop {
        assert!(Instant::now() < deadline, "seed did not become ready");
        if let Some(output) = seed.poll()
            && let NodeEvent::LocalReady { id, epoch, .. } = output.event
        {
            break (hex(&id), epoch);
        }
    };
    assert_eq!(
        epoch, JOURNEY_EPOCH,
        "seed uses the controlled journey epoch"
    );

    let alice_path = provision(temp.path(), "alice");
    let bob_path = provision(temp.path(), "bob");
    let mut bob = Participant::open(&bob_path, bob_addr, seed_addr, seed.started);
    bob.assert_fresh(&mut seed);
    bob.command("card");
    let bob_card = bob.wait_for(&mut seed, |line| line.starts_with("card "));
    let (bob_contact, _) = decode_shareable_card(&bob_card[5..]).unwrap();
    let mut alice = Participant::open(&alice_path, alice_addr, seed_addr, seed.started);
    alice.assert_fresh(&mut seed);
    alice.command("card");
    let alice_card = alice.wait_for(&mut seed, |line| line.starts_with("card "));
    let (alice_contact, _) = decode_shareable_card(&alice_card[5..]).unwrap();
    assert_ne!(alice_contact.persona_pub, bob_contact.persona_pub);
    alice.command("start");
    alice.wait_for(&mut seed, |line| line.starts_with("ready "));
    alice.command(&format!("knock {}", &bob_card[5..]));
    alice.wait_for(&mut seed, |line| line == "queued");
    let card = card_shelf(&bob_contact, epoch, CARD_DEPTH).unwrap();
    let invitation = alice.wait_invitation_custody(&mut seed, card, epoch, &[&seed_id]);
    let before = seed.node.activity().unwrap().unwrap();

    bob.command("start");
    let notice = bob.wait_for(&mut seed, |line| line.starts_with("knock "));
    bob.verify_invitation(&mut seed, card, &invitation);
    bob.assert_activity_arrival(&mut seed);
    let deadline = Instant::now() + DELIVERY_WAIT;
    loop {
        seed.poll();
        let after = seed.node.activity().unwrap().unwrap();
        if before.rows.iter().any(|held| {
            held.kind == Kind::Held
                && held.ownership == Ownership::Unknown
                && after.rows.contains(held)
                && after.rows.iter().any(|row| {
                    row.kind == Kind::Sent
                        && row.shelf == held.shelf
                        && row.number == held.number
                        && row.ownership == held.ownership
                        && !before.rows.contains(row)
                })
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no retained, acknowledged DATA copy"
        );
    }
    let (thread, sender) = notice
        .strip_prefix("knock ")
        .unwrap()
        .split_once(' ')
        .unwrap();
    assert_eq!(
        sender,
        hex(&author_fingerprint(&alice_contact.persona_pub).unwrap())
    );
    bob.command("stop");
    bob.wait_for(&mut seed, |line| line == "stopped");
    bob.command(&format!("accept {thread}"));
    bob.wait_for(&mut seed, |line| line == "accepted");
    bob.close();

    let store = FileStore::open(&bob_path, OpenMode::Existing).unwrap();
    let saved = recovered(&store);
    assert_eq!(saved.accepted_knocks.len(), 1);
    let journal = &saved.accepted_knocks[0];
    assert_eq!(journal.thread_id, thread_id(thread));
    assert_eq!(journal.accept_epoch, epoch);
    let drop = &journal.drops()[&epoch];
    assert!(drop.placement_pending);
    let paid = drop.boxed.placement();
    let shelf = Shelf::cut(DEPTH, paid.key()).unwrap();
    let id = drop.boxed.id();
    let e_b = journal.accepted.binding.ephemeral_public;
    let conv = journal.accepted.keys.conv_id;
    let bob_cert = cert_digest(&journal.accepted.cert).unwrap();
    let pins: Vec<_> = store
        .box_files()
        .unwrap()
        .filter(|file| file.header.protocol_id == id)
        .collect();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].header.role, BoxRole::Acceptance);
    std::mem::drop(store);

    let mut bob = Participant::open(&bob_path, bob_addr, seed_addr, seed.started);
    bob.command("start");
    let ready = bob.wait_for(&mut seed, |line| line.starts_with("ready "));
    let holder = ready.strip_prefix("ready ").unwrap();
    let registered_shelf = format!(" {}", shelf_name(shelf));
    bob.wait_for(&mut seed, |line| {
        line.starts_with("register ") && line.ends_with(&registered_shelf)
    });
    let bob_ready = format!("conversation {} Writable false false", hex(&conv));
    bob.wait_for(&mut seed, |line| line == bob_ready);
    let expected = format!("candidate {thread} {} {} {epoch}", hex(&e_b), hex(&conv));
    alice.wait_for(&mut seed, |line| line == expected);
    let installed = format!("conversation {} Undesignated true true", hex(&conv));
    alice.wait_for(&mut seed, |line| line == installed);
    alice.close();
    let first_alice = alice.transcript.clone();
    assert!(
        !first_alice
            .iter()
            .any(|line| line.starts_with("message ") || line.starts_with("placed "))
    );
    assert_eq!(
        alice
            .transcript
            .iter()
            .filter(|line| line.starts_with("candidate "))
            .count(),
        1
    );

    let store = FileStore::open(&alice_path, OpenMode::Existing).unwrap();
    let saved = recovered(&store);
    assert_eq!(saved.acceptance_candidates.len(), 1);
    let candidate = &saved.acceptance_candidates[0];
    assert_eq!(candidate.thread_id, thread_id(thread));
    assert_eq!(candidate.found_epoch, epoch);
    assert_eq!(candidate.accepted.binding.ephemeral_public, e_b);
    assert_eq!(candidate.accepted.keys.conv_id, conv);
    assert_eq!(
        saved.conversations.keys().copied().collect::<Vec<_>>(),
        [conv]
    );
    assert!(
        saved.conversations[&conv]
            .author
            .as_ref()
            .unwrap()
            .high_water()
            .is_none()
    );
    let alice_cert = cert_digest(
        &saved.conversations[&conv]
            .author
            .as_ref()
            .unwrap()
            .identity
            .local
            .cert,
    )
    .unwrap();
    std::mem::drop(store);

    let mut alice = Participant::open(&alice_path, alice_addr, seed_addr, seed.started);
    alice.command("start");
    let finished = format!("finished {}", shelf_name(shelf));
    alice.wait_for(&mut seed, |line| line == finished);
    let first = exchange(
        &mut alice,
        &mut bob,
        &mut seed,
        conv,
        alice_cert,
        1,
        "hello Bob",
    );
    let proven = format!("conversation {} Writable true false", hex(&conv));
    let genesis = format!("conversation {} Writable true true", hex(&conv));
    let proof = bob
        .transcript
        .iter()
        .position(|line| line == &proven)
        .unwrap();
    let prekey = bob
        .transcript
        .iter()
        .position(|line| line == &genesis)
        .unwrap();
    let delivered = bob
        .transcript
        .iter()
        .position(|line| line.starts_with("message ") && line.contains(&hex(&first)))
        .unwrap();
    assert!(proof < prekey && prekey < delivered);
    let reply = exchange(
        &mut bob,
        &mut alice,
        &mut seed,
        conv,
        bob_cert,
        1,
        "hello Alice",
    );
    alice.close();
    assert!(
        !alice
            .transcript
            .iter()
            .any(|line| line.starts_with("candidate "))
    );
    let store = FileStore::open(&alice_path, OpenMode::Existing).unwrap();
    assert_eq!(recovered(&store).acceptance_candidates.len(), 1);
    std::mem::drop(store);

    bob.close();
    assert_holder_route(
        &first_alice,
        &bob.transcript,
        holder,
        shelf,
        &[id],
        &expected,
    );
    let store = FileStore::open(&bob_path, OpenMode::Existing).unwrap();
    let saved = recovered(&store);
    assert_eq!(saved.accepted_knocks.len(), 1);
    assert!(!saved.accepted_knocks[0].drops()[&epoch].placement_pending);
    assert_eq!(
        saved.conversations.keys().copied().collect::<Vec<_>>(),
        [conv]
    );
    let holdings: Vec<_> = store
        .box_files()
        .unwrap()
        .filter(|file| file.header.protocol_id == id)
        .collect();
    assert_eq!(holdings.len(), 2);
    assert!(
        holdings
            .iter()
            .any(|file| file.header.role == BoxRole::Tenant)
    );
    assert!(holdings.iter().all(|file| file.body == pins[0].body));
    std::mem::drop(store);

    let mut alice_after = Participant::open(&alice_path, alice_addr, seed_addr, seed.started);
    let mut bob_after = Participant::open(&bob_path, bob_addr, seed_addr, seed.started);
    alice_after.assert_reopened(&mut seed, conv);
    bob_after.assert_reopened(&mut seed, conv);
    alice_after.command("start");
    bob_after.command("start");
    alice_after.wait_for(&mut seed, |line| line.starts_with("ready "));
    bob_after.wait_for(&mut seed, |line| line.starts_with("ready "));
    assert_eq!(
        alice_after.publish(&mut seed, conv, 1, "must not resend"),
        first
    );
    assert_eq!(
        bob_after.publish(&mut seed, conv, 1, "must not resend"),
        reply
    );
    let next_a = exchange(
        &mut alice_after,
        &mut bob_after,
        &mut seed,
        conv,
        alice_cert,
        2,
        "back again",
    );
    let next_b = exchange(
        &mut bob_after,
        &mut alice_after,
        &mut seed,
        conv,
        bob_cert,
        2,
        "still here",
    );
    alice_after.close();
    bob_after.close();
    verify_streams(
        &alice_path,
        &bob_path,
        conv,
        [first, next_a],
        [reply, next_b],
    );
    for (participant, id) in [
        (&alice, first),
        (&bob, reply),
        (&alice_after, next_a),
        (&bob_after, next_b),
    ] {
        let placed: Vec<_> = participant
            .transcript
            .iter()
            .filter(|line| line.starts_with("placed "))
            .collect();
        assert_eq!(placed, [&format!("placed {} {}", hex(&conv), hex(&id))]);
    }

    seed.node.stop().unwrap();
    std::mem::drop(seed);
    let store = FileStore::open(&seed_path, OpenMode::Existing).unwrap();
    let card_placement = encode_placement(&card.placement());
    let indexers: Vec<_> = store
        .box_reference_history()
        .unwrap()
        .into_iter()
        .filter(|reference| reference.header.role == BoxRole::Indexer)
        .collect();
    assert!(indexers.iter().any(|reference| {
        reference.header.placement == card_placement && reference.header.protocol_id == invitation.1
    }));
    assert!(
        indexers
            .iter()
            .all(|reference| reference.header.protocol_id != id)
    );
}
