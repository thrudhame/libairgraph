use airgraph_core::contract::{ByteLimit, WallTime};
use airgraph_core::first_contact::card_shelf;
use airgraph_core::identity::{author_fingerprint, decode_shareable_card};
use airgraph_core::recovery::Snapshot;
use airgraph_core::tenant::Shelf;
use airgraph_store::{BoxRole, FileStore, OpenMode};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
use airgraph_transport::driver::{Output, recover_reference_snapshot};
use airgraph_transport::provision::provision_fresh_kit;
use airgraph_transport::trace::{AskKind, PolicyObservation, Trace};
use airgraph_transport::{KnockTerms, NodeEvent};
use airgraph_wire::schema::encode_placement;
use airgraph_wire::v0::{PULL_SECS, REQUEST_LIFETIME_SECS};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write as _};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant, SystemTime};

const CHILD: &str = "AIRGRAPH_ACCEPT_JOURNEY_CHILD";
const DEPTH: u16 = 4;
// The fixed contact-card profile is independent of the nodes' read depth.
const CARD_DEPTH: u16 = 12;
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

fn report_output(output: Output) {
    use PolicyObservation::{
        AskIssued, DataVerified, IndexAccepted, PullFinished, RegisterAccepted,
    };
    match output {
        Output::Event(row) => match row.event {
            NodeEvent::LocalReady { id, .. } => println!("ready {}", hex(&id)),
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
            _ => {}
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
    let mut node = BlockingNode::open(options(Path::new(&path), bind, Some(seed))).unwrap();
    node.enable_observations().unwrap();
    let (send, commands) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if send.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    loop {
        match commands.try_recv() {
            Ok(line) => {
                let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
                match command {
                    "card" => println!("card {}", node.export_card().unwrap().unwrap()),
                    "start" => {
                        node.start().unwrap();
                        println!("started");
                    }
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
                    "exit" => break,
                    _ => panic!("unknown test command: {command}"),
                }
            }
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {}
        }
        if let Some(output) = node.poll_output(POLL).unwrap() {
            report_output(output);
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
    fn open(path: &Path, bind: SocketAddr, seed: SocketAddr) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "reply_journey_child", "--nocapture", "--quiet"])
            .env(CHILD, path)
            .env("AIRGRAPH_ACCEPT_JOURNEY_BIND", bind.to_string())
            .env("AIRGRAPH_ACCEPT_JOURNEY_SEED", seed.to_string())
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

    fn wait_for(&mut self, seed: &mut BlockingNode, matches: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + DELIVERY_WAIT;
        loop {
            self.transcript.extend(self.lines.try_iter());
            if let Some(found) = self.transcript.iter().find(|line| matches(line)) {
                return found.clone();
            }
            assert!(
                Instant::now() < deadline && self.child.try_wait().unwrap().is_none(),
                "no matching participant output: {:?}",
                self.transcript
            );
            seed.poll_event(POLL).unwrap();
        }
    }

    fn close(&mut self) {
        self.command("exit");
        assert!(self.child.wait().unwrap().success());
        self.transcript.extend(self.lines.iter());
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
    let now = WallTime(SystemTime::UNIX_EPOCH.elapsed().unwrap());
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
    id: [u8; 32],
    notice: &str,
) {
    let shelf = shelf_name(shelf);
    let listing = format!(" {shelf} {holder}");
    let get = format!("get {holder} {shelf} ");
    let id = hex(&id);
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
            let data = format!("data {holder} {shelf} {token} {id}");
            after_index[i + 1..].contains(&data).then_some((line, data))
        }) {
            println!("{register}\n{line}\n{get}\n{data}\n{notice}");
            return;
        }
    }
    panic!("no matching registration, INDEX, GET and DATA: {registrations:?} {before_notice:?}");
}

#[test]
fn reply_uses_tenant_custody_and_survives_both_process_restarts() {
    let temp = tempfile::tempdir().unwrap();
    let sockets = [loopback(), loopback(), loopback()];
    let [seed_addr, alice_addr, bob_addr] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    drop(sockets);
    let seed_path = temp.path().join("seed");
    let mut seed = BlockingNode::open(options(&seed_path, seed_addr, None)).unwrap();
    seed.start().unwrap();
    let deadline = Instant::now() + DELIVERY_WAIT;
    let (seed_id, epoch) = loop {
        assert!(Instant::now() < deadline, "seed did not become ready");
        if let Some(output) = seed.poll_event(POLL).unwrap()
            && let NodeEvent::LocalReady { id, epoch, .. } = output.event
        {
            break (hex(&id), epoch);
        }
    };

    let alice_path = provision(temp.path(), "alice");
    let bob_path = provision(temp.path(), "bob");
    let mut bob = Participant::open(&bob_path, bob_addr, seed_addr);
    bob.command("card");
    let bob_card = bob.wait_for(&mut seed, |line| line.starts_with("card "));
    let (bob_contact, _) = decode_shareable_card(&bob_card[5..]).unwrap();
    let mut alice = Participant::open(&alice_path, alice_addr, seed_addr);
    alice.command("card");
    let alice_card = alice.wait_for(&mut seed, |line| line.starts_with("card "));
    let (alice_contact, _) = decode_shareable_card(&alice_card[5..]).unwrap();
    assert_ne!(alice_contact.persona_pub, bob_contact.persona_pub);
    alice.command("start");
    alice.wait_for(&mut seed, |line| line.starts_with("ready "));
    alice.command(&format!("knock {}", &bob_card[5..]));
    alice.wait_for(&mut seed, |line| line == "queued");
    let deadline = Instant::now() + DELIVERY_WAIT;
    while seed.store_status().unwrap().held_for_others == 0 {
        assert!(
            Instant::now() < deadline,
            "seed never took custody of the invitation"
        );
        seed.poll_event(POLL).unwrap();
    }

    bob.command("start");
    let notice = bob.wait_for(&mut seed, |line| line.starts_with("knock "));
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
    let card = card_shelf(&bob_contact, epoch, CARD_DEPTH).unwrap();
    let seed_data = format!("data {seed_id} {} ", shelf_name(card));
    let invitations: Vec<_> = bob
        .transcript
        .iter()
        .filter_map(|line| {
            let (_, id) = line.strip_prefix(&seed_data)?.split_once(' ')?;
            Some(thread_id(id))
        })
        .collect();
    assert!(
        !invitations.is_empty(),
        "B never verified invitation DATA from the seed"
    );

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
    let pins: Vec<_> = store
        .box_files()
        .unwrap()
        .filter(|file| file.header.protocol_id == id)
        .collect();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].header.role, BoxRole::Acceptance);
    std::mem::drop(store);

    let mut bob = Participant::open(&bob_path, bob_addr, seed_addr);
    bob.command("start");
    let ready = bob.wait_for(&mut seed, |line| line.starts_with("ready "));
    let holder = ready.strip_prefix("ready ").unwrap();
    let registered_shelf = format!(" {}", shelf_name(shelf));
    bob.wait_for(&mut seed, |line| {
        line.starts_with("register ") && line.ends_with(&registered_shelf)
    });
    let expected = format!("candidate {thread} {} {} {epoch}", hex(&e_b), hex(&conv));
    alice.wait_for(&mut seed, |line| line == expected);
    let installed = format!("conversation {} Undesignated ", hex(&conv));
    alice.wait_for(&mut seed, |line| line.starts_with(&installed));
    alice.close();
    let first_alice = alice.transcript.clone();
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
    std::mem::drop(store);

    let mut alice = Participant::open(&alice_path, alice_addr, seed_addr);
    alice.command("start");
    let finished = format!("finished {}", shelf_name(shelf));
    alice.wait_for(&mut seed, |line| line == finished);
    alice.close();
    assert!(
        !alice
            .transcript
            .iter()
            .any(|line| line.starts_with("candidate "))
    );
    let store = FileStore::open(&alice_path, OpenMode::Existing).unwrap();
    assert_eq!(recovered(&store).acceptance_candidates.len(), 1);

    bob.close();
    assert_holder_route(&first_alice, &bob.transcript, holder, shelf, id, &expected);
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

    seed.stop().unwrap();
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
        reference.header.placement == card_placement
            && invitations.contains(&reference.header.protocol_id)
    }));
    assert!(
        indexers
            .iter()
            .all(|reference| reference.header.protocol_id != id)
    );
}
