//! Optional desktop startup. DNS owns values only, never a node or store.

use crate::{
    Args, BlockingError, BlockingNode, BlockingRing, Chat, ChatNetwork, Mode, NonZeroU16,
    RecoveredNetwork, Result, StartPointers, chat_node_options, discovery, load_remembered_port,
    node_address, profiles, render, save_port, save_supplied_seeds, sticker_domains,
};
use airgraph_transport::MoverError;
use airgraph_transport::driver::DriverError;
use airgraph_transport::udp::{SocketError, SocketOperation};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};

struct SelectedNetwork {
    ring: BlockingRing,
    network: ChatNetwork,
    remembered: Option<NonZeroU16>,
}

type Selection = io::Result<SelectedNetwork>;

struct SelectionWorker {
    cancelled: Option<Arc<AtomicBool>>,
    result: Receiver<Selection>,
}

impl SelectionWorker {
    fn spawn(
        select: impl FnOnce(Arc<AtomicBool>) -> Selection + Send + 'static,
    ) -> io::Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let stopped = cancelled.clone();
        let (send, result) = mpsc::channel();
        std::thread::Builder::new()
            .name("chat-initial-network".into())
            .spawn(move || {
                let selection = select(stopped.clone());
                if !crate::initial_selection_cancelled(Some(stopped.as_ref())) {
                    let _ = send.send(selection);
                }
            })?;
        Ok(Self {
            cancelled: Some(cancelled),
            result,
        })
    }

    fn poll(&self) -> Option<Selection> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err(io::Error::other("initial network worker stopped")))
            }
        }
    }
}

impl Drop for SelectionWorker {
    fn drop(&mut self) {
        // Do not join a platform hostname resolver. Its late owned result is
        // discarded and its scan sees the same cancellation flag.
        if let Some(cancelled) = &self.cancelled {
            cancelled.store(true, Ordering::Relaxed);
        }
    }
}

pub(super) struct LocalStartup {
    recovered: RecoveredNetwork,
    pointers: StartPointers,
    data: PathBuf,
    explicit_port: Option<NonZeroU16>,
    fresh: bool,
    worker: Option<SelectionWorker>,
    finished: bool,
}

pub(super) fn open_local(
    args: &Args,
    data: &Path,
    recipe: &profiles::Recipe,
    fresh: bool,
) -> Result<(BlockingNode, LocalStartup)> {
    let (send, recovered) = mpsc::sync_channel(1);
    let mut node = BlockingNode::open_with_ring_provider(
        chat_node_options(data, recipe),
        args.shelf_limit.unwrap_or_default(),
        args.distribution_centre,
        move |state| {
            send.send(state).map_err(io::Error::other)?;
            Ok(None)
        },
    )?;
    if args.trace {
        node.enable_observations()?;
    }
    if args.activity {
        node.enable_activity()?;
    }
    let startup = LocalStartup {
        recovered: recovered.recv().map_err(|_| BlockingError::WorkerStopped)?,
        pointers: StartPointers {
            file: data.join("seeds.txt"),
            explicit: args.seed.clone(),
            ip: args.ip.map(|ip| ip.to_canonical()),
            dns: args.dns,
            domains: sticker_domains(args),
        },
        data: data.to_owned(),
        explicit_port: args.port,
        fresh,
        worker: None,
        finished: false,
    };
    Ok((node, startup))
}

fn network_error(
    out: &mut impl Write,
    mode: Mode,
    error: impl std::fmt::Display,
) -> io::Result<()> {
    render::asynchronous_diagnostic(out, mode, format_args!("network-configuration {error}"))?;
    render::network_status(out, mode, render::NetworkStatus::Offline)
}

fn port_collision(error: &BlockingError) -> bool {
    matches!(
        error,
        BlockingError::Node(DriverError::Mover(MoverError::Socket(SocketError {
            operation: SocketOperation::Bind, error,
        }))) if error.kind() == io::ErrorKind::AddrInUse
    )
}

fn install_selected(
    node: &mut BlockingNode,
    ring: BlockingRing,
    network: &mut ChatNetwork,
    explicit_port: bool,
) -> std::result::Result<(), BlockingError> {
    install_selected_with_port(node, ring, network, explicit_port, |ip| {
        node_address(ip, None)
    })
}

fn install_selected_with_port(
    node: &mut BlockingNode,
    mut ring: BlockingRing,
    network: &mut ChatNetwork,
    explicit_port: bool,
    select_port: impl FnOnce(std::net::IpAddr) -> io::Result<std::net::SocketAddr>,
) -> std::result::Result<(), BlockingError> {
    let socket = BlockingRing {
        bind: ring.bind,
        seeds: ring.seeds.clone(),
    };
    match node.configure_initial_ring(socket, network.pointer) {
        Err(error) if !explicit_port && port_collision(&error) => {
            ring.bind = select_port(ring.bind.ip()).map_err(BlockingError::WorkerIo)?;
            network.bind = ring.bind;
            network.pointer.set_port(ring.bind.port());
            node.configure_initial_ring(ring, network.pointer)
        }
        result => result,
    }
}

impl LocalStartup {
    pub(super) fn begin(
        &mut self,
        node: &mut BlockingNode,
        chat: &mut Chat,
        mode: Mode,
        out: &mut impl Write,
    ) -> Result<()> {
        if self.recovered.airplane {
            // A saved offline kit needs no ring, port probe, DNS or socket.
            node.start()?;
            chat.resume_pending(node, mode, out)?;
            render::network_status(out, mode, render::NetworkStatus::Offline)?;
            self.finished = true;
            return Ok(());
        }
        let data = self.data.clone();
        let pointers = self.pointers.clone();
        let recovered = self.recovered;
        let port = self.explicit_port;
        match SelectionWorker::spawn(move |cancelled| {
            let remembered = if port.is_none() {
                load_remembered_port(&data).map_err(|error| io::Error::other(error.to_string()))?
            } else {
                None
            };
            if crate::initial_selection_cancelled(Some(cancelled.as_ref())) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let (ring, network) =
                pointers.ring_cancellable(recovered, port.or(remembered), Some(cancelled))?;
            Ok(SelectedNetwork {
                ring,
                network,
                remembered,
            })
        }) {
            Ok(worker) => self.worker = Some(worker),
            Err(error) => {
                network_error(out, mode, error)?;
                self.finished = true;
            }
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        node: &mut BlockingNode,
        chat: &mut Chat,
        mode: Mode,
        out: &mut impl Write,
    ) -> Result<Option<discovery::StartupDiscovery>> {
        if self.finished {
            return Ok(None);
        }
        let Some(result) = self.worker.as_ref().and_then(SelectionWorker::poll) else {
            return Ok(None);
        };
        // A selected scan continues on StartupDiscovery; do not cancel its flag
        // when transferring the result. The selection thread has no work left.
        if let Some(worker) = self.worker.take() {
            worker.complete();
        }
        self.finished = true;
        let SelectedNetwork {
            ring,
            mut network,
            remembered,
        } = match result {
            Ok(selected) => selected,
            Err(error) => {
                network_error(out, mode, error)?;
                return Ok(None);
            }
        };
        if let Err(error) = install_selected(node, ring, &mut network, self.explicit_port.is_some())
        {
            match error {
                BlockingError::InvalidInput
                | BlockingError::InvalidOptions(_)
                | BlockingError::WorkerIo(_)
                | BlockingError::Node(DriverError::Mover(_)) => {
                    network_error(out, mode, error)?;
                    return Ok(None);
                }
                // Store/owner failures are not optional-network diagnostics.
                error => return Err(error.into()),
            }
        }
        if let Some(remembered) = remembered.filter(|port| port.get() != network.bind.port()) {
            eprintln!(
                "airgraph-chat: remembered UDP port {remembered} is in use; using {}",
                network.bind.port()
            );
        }
        node.start()?;
        if remembered.is_none_or(|port| port.get() != network.bind.port()) {
            save_port(&self.data, network.bind.port())?;
        }
        if self.fresh {
            save_supplied_seeds(&self.data, &self.pointers.explicit)?;
        }
        chat.resume_pending(node, mode, out)?;
        let mut discovery = discovery::StartupDiscovery::new(
            self.pointers.dns,
            self.pointers.domains.clone(),
            network.bind.ip(),
        );
        discovery.start(network.has_pointers, network.initial, mode, out)?;
        Ok(Some(discovery))
    }
}

impl SelectionWorker {
    fn complete(mut self) {
        // Ownership of the cancellation flag follows a successful DialScan.
        let _ = self.cancelled.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::time::{Duration, Instant};

    #[test]
    fn selection_result_is_nonblocking_and_drop_does_not_join_a_held_resolver() {
        let (entered, in_flight) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let (exited, ended) = mpsc::channel();
        let worker = SelectionWorker::spawn(move |cancelled| {
            entered.send(()).unwrap();
            held.recv().unwrap();
            assert!(cancelled.load(Ordering::Relaxed));
            exited.send(()).unwrap();
            Err(io::ErrorKind::Interrupted.into())
        })
        .unwrap();
        in_flight.recv().unwrap();
        assert!(worker.poll().is_none());
        drop(worker);
        release.send(()).unwrap();
        ended.recv().unwrap();
    }

    #[test]
    fn completing_selection_preserves_the_continuation_cancellation_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        let (_send, result) = mpsc::channel();
        SelectionWorker {
            cancelled: Some(flag.clone()),
            result,
        }
        .complete();
        assert!(!flag.load(Ordering::Relaxed));
    }

    #[test]
    fn warning_turn_attaches_the_same_node_and_resumes_the_original_pending_key_once() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("Alice");
        let peer = root.path().join("Bob");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&peer).unwrap();
        airgraph_m1_fixture::write_chat_pair_fixtures(
            &data.join("state"),
            &[peer.join("state")],
            airgraph_transport::driver::SystemClock::default()
                .sample()
                .unwrap()
                .wall,
        )
        .unwrap();
        let dns = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_address = dns.local_addr().unwrap().to_string();
        let args = Args::parse_from([
            "chat",
            "--plain",
            "--local-first",
            "--ip",
            "127.0.0.1",
            "--dns",
            &dns_address,
            "--domain",
            "example.org",
        ]);
        let recipe = profiles::load_recipe("relaxed").unwrap();
        let (mut node, mut initial) = open_local(&args, &data, &recipe, false).unwrap();
        let rows = node.list_conversation_states().unwrap();
        let id = rows[0].conv_id;
        let file = data.join(crate::FILE_NAME);
        let mut chat = Chat::new(rows.clone(), file.clone()).unwrap();
        let key = chat
            .pending
            .stage_action(
                &chat.history_directory,
                id,
                "retained send".into(),
                Some("a".repeat(32)),
            )
            .unwrap();
        drop(chat);
        let mut chat = Chat::new(rows, file.clone()).unwrap();
        chat.local_first = true;
        let (ring, selected) = initial.pointers.ring(initial.recovered, None).unwrap();
        let (send, result) = mpsc::channel();
        send.send(Ok(SelectedNetwork {
            ring,
            network: selected,
            remembered: None,
        }))
        .unwrap();
        initial.worker = Some(SelectionWorker {
            cancelled: Some(Arc::new(AtomicBool::new(false))),
            result,
        });
        let mut network = crate::SessionNetwork {
            initial: Some(initial),
            discovery: None,
            previous_warning: None,
        };
        let mut output = Vec::new();
        network
            .service_output(
                Some(crate::Output::PollWarning(SocketError {
                    operation: SocketOperation::Receive,
                    error: io::ErrorKind::ConnectionReset.into(),
                })),
                &mut chat,
                &mut node,
                Mode::Plain,
                false,
                &mut output,
            )
            .unwrap();
        assert!(
            network.initial.is_none(),
            "warning output must not starve selection"
        );
        // This test owns no live DNS task after the transition under test.
        network.discovery = None;
        let command = chat.pending.items[&key]
            .command
            .expect("same key resumed after Start");
        assert!(!chat.ready);
        assert!(
            !crate::send_text(
                &mut chat,
                &mut node,
                Mode::Plain,
                &mut output,
                crate::SendTarget::Id(id),
                "early text",
            )
            .unwrap()
        );
        assert_eq!(chat.pending.items.len(), 1);
        assert_eq!(chat.pending.items[&key].command, Some(command));
        assert_eq!(chat.pending.items[&key].text, "retained send");
        network
            .service_output(None, &mut chat, &mut node, Mode::Plain, false, &mut output)
            .unwrap();
        assert_eq!(chat.pending.items[&key].command, Some(command));
        let deadline = Instant::now() + Duration::from_secs(180);
        while chat.pending.items.contains_key(&key) {
            let row = node.poll_output(Duration::from_millis(25)).unwrap();
            network
                .service_output(row, &mut chat, &mut node, Mode::Plain, false, &mut output)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "pending publication must reach its durable result"
            );
        }
        node.stop().unwrap();
        crate::drain_stopped_chat(&mut node, &mut chat, Mode::Plain, false, &mut output).unwrap();
        assert_eq!(
            chat.conversations[&id]
                .log
                .tail(20)
                .iter()
                .filter(|row| row.text == "retained send")
                .count(),
            1
        );
        drop(chat);
        drop(node);
        let (mut node, _) = open_local(&args, &data, &recipe, false).unwrap();
        let recovered = Chat::new(node.list_conversation_states().unwrap(), file).unwrap();
        assert!(recovered.pending.items.is_empty());
        let committed = recovered.conversations[&id]
            .log
            .action(&"a".repeat(32))
            .unwrap();
        assert_eq!(committed.publication.as_ref().unwrap().key, key);
        assert_eq!(
            recovered.conversations[&id]
                .log
                .tail(20)
                .iter()
                .filter(|row| row.text == "retained send")
                .count(),
            1
        );
        node.stop().unwrap();
    }

    #[test]
    fn resumed_pending_rejections_are_async_diagnostics_not_command_errors() {
        let root = tempfile::tempdir().unwrap();
        crate::ensure_state(root.path()).unwrap();
        let args = Args::parse_from(["chat", "--plain", "--local-first"]);
        let recipe = profiles::load_recipe("relaxed").unwrap();
        let (mut node, _) = open_local(&args, root.path(), &recipe, false).unwrap();
        let mut chat = Chat::new(vec![], root.path().join(crate::FILE_NAME)).unwrap();
        chat.local_first = true;
        let key = chat
            .pending
            .stage(&chat.history_directory, [7; 32], "retained".into())
            .unwrap();
        node.start().unwrap();
        let mut output = Vec::new();
        chat.resume_pending(&mut node, Mode::Plain, &mut output)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(180);
        while !String::from_utf8_lossy(&output).contains("diagnostic\tpublish-rejected") {
            if let Some(row) = node.poll_output(Duration::from_millis(25)).unwrap() {
                crate::apply_output(row, &mut chat, &mut node, Mode::Plain, false, &mut output)
                    .unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "pending rejection must reach its diagnostic"
            );
        }
        assert!(chat.pending.items.contains_key(&key));
        let lines = String::from_utf8(output).unwrap();
        assert!(
            lines
                .lines()
                .any(|line| line.starts_with("diagnostic\tpublish-rejected"))
        );
        assert!(!lines.lines().any(|line| line.starts_with("error:")));
        node.stop().unwrap();
    }

    #[test]
    fn initial_bind_retries_once_without_changing_an_explicit_port() {
        let root = tempfile::tempdir().unwrap();
        crate::ensure_state(root.path()).unwrap();
        let args = Args::parse_from(["chat", "--plain", "--local-first"]);
        let recipe = profiles::load_recipe("relaxed").unwrap();
        let (mut node, _) = open_local(&args, root.path(), &recipe, false).unwrap();
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = occupied.local_addr().unwrap();
        let mut network = ChatNetwork {
            bind,
            pointer: bind,
            airplane: false,
            has_pointers: false,
            initial: None,
        };
        let ring = || BlockingRing {
            bind,
            seeds: Vec::new(),
        };
        let mut retries = 0;
        let error = install_selected_with_port(&mut node, ring(), &mut network, false, |ip| {
            retries += 1;
            assert_eq!(ip, bind.ip());
            Ok(bind) // Force the second collision too.
        })
        .unwrap_err();
        assert!(port_collision(&error));
        assert_eq!(retries, 1);
        assert!(node.status().unwrap().peers.is_empty());
        let error = install_selected_with_port(&mut node, ring(), &mut network, true, |_| {
            panic!("an explicit port must never be replaced")
        })
        .unwrap_err();
        assert!(port_collision(&error));
        node.stop().unwrap();
    }
}
