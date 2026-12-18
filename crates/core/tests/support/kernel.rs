//! Deterministic kernel trace, NOT a mover/authentication proof. Network facts
//! are controlled test inputs; cryptography and file-store completions are real.
use crate::support::FixedEntropy;
use airgraph_core::contract::*;
use airgraph_core::events::{
    Command, Node, NodeConfig, NodeEvent, PolicyObservation, decode_event, validated_session_input,
};
use airgraph_core::recovery::{AuthorIntent, PersistOperation, Snapshot, decode_persist};
use airgraph_store::{DurableBytes, FileStore, OpenMode, Reservation, StoreLimits, Transaction};
use airgraph_wire::schema::{Response, Verb, decode_verb};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

enum Work {
    Input(usize, Input),
    Request {
        to: usize,
        from: usize,
        envelope: Box<NetworkEnvelope>,
        original: NetworkMetadata,
    },
}
#[derive(Debug)]
pub enum Trace {
    BodyRead {
        node: usize,
        hash: [u8; 32],
    },
    Durable {
        node: usize,
        operation: &'static str,
    },
    EntryCheckpoint {
        node: usize,
        entry_id: [u8; 32],
        transaction: TransactionId,
    },
    Receipt {
        node: usize,
        transaction: TransactionId,
    },
    Data {
        from: usize,
        to: usize,
        count: usize,
    },
    Message {
        node: usize,
        entry_id: [u8; 32],
    },
    Placed {
        node: usize,
        entry_id: [u8; 32],
    },
    Wake {
        from: usize,
        to: usize,
    },
    Policy {
        node: usize,
        observation: PolicyObservation,
    },
}
pub struct KernelNode {
    pub core: Node,
    store: FileStore,
    intents: HashMap<TransactionId, (Reservation, AuthorIntent)>,
    commits: HashMap<TransactionId, Transaction>,
    placements: HashMap<[u8; 32], [u8; 32]>,
    path: PathBuf,
    archive_proof_fixture: bool,
}
pub struct Kernel {
    pub nodes: Vec<KernelNode>,
    pub events: Vec<(usize, NodeEvent)>,
    pub publication_outcomes: Vec<(usize, CommandId, NodeEvent)>,
    queue: VecDeque<Work>,
    deadlines: HashMap<(usize, DeadlineToken), Deadline>,
    owners: HashMap<(usize, RequestId), (usize, RequestToken)>,
    held_lookup: Option<(usize, [u8; 32])>,
    pre_ready_lookup_tokens: HashSet<RequestToken>,
    pre_ready_lookup_replies: usize,
    held_lookup_tokens: HashSet<RequestToken>,
    held_lookup_replies: Vec<Work>,
    pub clock: ClockSample,
    entropy: Box<dyn Entropy>,
    pub trace: Vec<Trace>,
    entry_probe: Option<(usize, [u8; 32])>,
    external: HashSet<(usize, RequestId)>,
    pub replies: Vec<(usize, NetworkMetadata, Response)>,
}
fn limits() -> StoreLimits {
    StoreLimits {
        max_state_bytes: 16 * 1024 * 1024,
    }
}
fn durable(state: VersionedBytes) -> DurableBytes {
    DurableBytes::new(state.version.0, state.bytes.into_vec())
}

impl Kernel {
    pub fn new(
        root: &std::path::Path,
        configs: Vec<NodeConfig>,
        states: Vec<Snapshot>,
        wall: WallTime,
    ) -> Self {
        let nodes = configs
            .into_iter()
            .zip(states)
            .enumerate()
            .map(|(index, (config, state))| {
                let path = root.join(format!("node-{index}"));
                let bytes = state.encode(ByteLimit(16 * 1024 * 1024)).unwrap();
                let store =
                    FileStore::open_exclusive(&path, OpenMode::Create(durable(bytes)), limits())
                        .unwrap();
                let recovered = store.recover_current().unwrap();
                let mut core = Node::new(config).unwrap();
                core.step(
                    Input::Restore(VersionedBytes {
                        version: SchemaVersion(recovered.state.schema()),
                        bytes: BoundedBytes::new(
                            recovered.state.as_slice().to_vec(),
                            ByteLimit(16 * 1024 * 1024),
                        )
                        .unwrap(),
                    }),
                    ClockSample {
                        wall,
                        monotonic: MonotonicTime(Duration::ZERO),
                    },
                    &mut FixedEntropy(50),
                )
                .unwrap();
                KernelNode {
                    core,
                    store,
                    intents: HashMap::new(),
                    commits: HashMap::new(),
                    placements: HashMap::new(),
                    path,
                    archive_proof_fixture: false,
                }
            })
            .collect();
        Self {
            nodes,
            events: Vec::new(),
            publication_outcomes: Vec::new(),
            queue: VecDeque::new(),
            deadlines: HashMap::new(),
            owners: HashMap::new(),
            held_lookup: None,
            pre_ready_lookup_tokens: HashSet::new(),
            pre_ready_lookup_replies: 0,
            held_lookup_tokens: HashSet::new(),
            held_lookup_replies: Vec::new(),
            clock: ClockSample {
                wall,
                monotonic: MonotonicTime(Duration::ZERO),
            },
            entropy: Box::new(FixedEntropy(1)),
            trace: Vec::new(),
            entry_probe: None,
            external: HashSet::new(),
            replies: Vec::new(),
        }
    }
    pub fn set_entropy(&mut self, entropy: impl Entropy + 'static) {
        self.entropy = Box::new(entropy);
    }
    pub fn command(&mut self, node: usize, command: Command) {
        self.queue
            .push_back(Work::Input(node, command.encode(CommandId(1)).unwrap()));
    }
    pub fn input(&mut self, node: usize, input: Input) {
        self.queue.push_back(Work::Input(node, input));
    }
    pub fn input_next(&mut self, node: usize, input: Input) {
        self.queue.push_front(Work::Input(node, input));
    }
    pub fn hold_reader_lookup(&mut self, node: usize, target: [u8; 32]) {
        assert!(self.held_lookup.replace((node, target)).is_none());
    }
    pub fn lookup_cut(&self) -> (usize, usize) {
        (
            self.pre_ready_lookup_replies,
            self.held_lookup_replies.len(),
        )
    }
    pub fn release_lookup(&mut self) {
        assert!(self.held_lookup.take().is_some());
        assert!(!self.held_lookup_replies.is_empty());
        self.held_lookup_tokens.clear();
        self.queue.extend(self.held_lookup_replies.drain(..));
    }
    /// Observe the first real checkpoint for this entry, before the batch marker.
    pub fn watch_entry_checkpoint(&mut self, node: usize, entry_id: [u8; 32]) {
        assert!(self.entry_probe.is_none());
        assert!(!self.recovered(node).batch.completed.contains(&entry_id));
        self.entry_probe = Some((node, entry_id));
    }

    pub fn receipt_queued(&self, node: usize, transaction: TransactionId) -> bool {
        self.queue.iter().any(|work| {
            matches!(work, Work::Input(owner, Input::Durable(id)) if *owner == node && *id == transaction)
        })
    }

    pub fn first_process_marker(&self, node: usize, since: usize) -> Option<usize> {
        self.trace[since..]
            .iter()
            .position(|item| {
                matches!(item, Trace::Durable { node: owner, operation: "marker" } if *owner == node)
            })
            .map(|offset| since + offset)
    }

    pub fn until_process_marker(&mut self, node: usize, since: usize) -> usize {
        self.until(|kernel| kernel.first_process_marker(node, since).is_some());
        let batch = self.recovered(node).batch;
        assert!(batch.marker_durable && batch.remaining.is_none());
        assert_eq!(self.journal_marker(node), Some(batch.number));
        self.first_process_marker(node, since).unwrap()
    }

    pub fn journal_marker(&self, node: usize) -> Option<u64> {
        self.nodes[node]
            .store
            .recover_current()
            .unwrap()
            .process_marker
    }
    /// A deliberately controlled authenticated network fact, not a mover proof.
    pub fn request(&mut self, from: usize, to: usize, verb: Verb) -> NetworkMetadata {
        let context = self.nodes[to]
            .core
            .context_for(super::context().ring)
            .unwrap();
        let origin = self.nodes[from].core.peer_for(context.ring).unwrap();
        let recipient = self.nodes[to].core.peer_for(context.ring).unwrap();
        let mut bytes = [0; 32];
        self.entropy.fill(&mut bytes).unwrap();
        let request = RequestToken {
            context,
            id: RequestId(bytes),
        };
        self.external.insert((to, request.id));
        let body = verb.encode().unwrap();
        let limit = body.len();
        let metadata = NetworkMetadata {
            request,
            origin,
            recipient,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken(bytes)),
        };
        self.input(
            to,
            validated_session_input(context, origin, Some([from as u8 + 1; 16])).unwrap(),
        );
        self.queue.push_back(Work::Request {
            to,
            from,
            envelope: Box::new(NetworkEnvelope {
                metadata,
                body: BoundedBytes::new(body, ByteLimit(limit)).unwrap(),
            }),
            original: metadata,
        });
        metadata
    }
    fn persist(&mut self, node: usize, persist: Persist) {
        let transaction = persist.transaction;
        let operation = decode_persist(&persist).unwrap();
        let owned = &mut self.nodes[node];
        let label = match &operation {
            PersistOperation::ReserveIntent { .. } => "reserve",
            PersistOperation::CommitExact { .. } => "commit",
            PersistOperation::Replace { .. } => "replace",
            PersistOperation::EnqueueEmission { .. } => "enqueue",
            PersistOperation::Erase { .. } => "erase",
            PersistOperation::ProcessMarker { .. } => "marker",
        };
        match operation {
            PersistOperation::ReserveIntent {
                scope,
                state,
                intent,
            } => {
                owned.store.replace_durable(durable(state)).unwrap();
                let reservation = owned.store.reserve_intent(durable(intent)).unwrap();
                owned.intents.insert(transaction, (reservation, scope));
            }
            PersistOperation::CommitExact {
                scope,
                intent,
                exact,
                state,
            } => {
                let (reservation, reserved_scope) = owned
                    .intents
                    .remove(&intent)
                    .expect("original intent mapping");
                assert_eq!(scope, reserved_scope);
                let receipt = owned
                    .store
                    .commit_exact(reservation, durable(exact), durable(state))
                    .unwrap();
                assert_ne!(receipt.transaction, reservation.transaction);
                owned.commits.insert(transaction, receipt.transaction);
            }
            PersistOperation::Replace { state } | PersistOperation::EnqueueEmission { state } => {
                if owned.archive_proof_fixture {
                    let prepared = owned
                        .core
                        .take_archive_checkpoint(transaction)
                        .unwrap()
                        .prepared
                        .unwrap();
                    let writes: Vec<_> = prepared
                        .uploads
                        .held
                        .iter()
                        .filter(|(_, boxed, _)| !boxed.is_archived())
                        .map(|(shelf, boxed, received)| {
                            let placement = airgraph_wire::schema::encode_placement;
                            airgraph_store::BoxWrite {
                                header: airgraph_store::BoxHeader {
                                    own_commit: None,
                                    role: airgraph_store::BoxRole::Tenant,
                                    protocol_id: boxed.id(),
                                    shelf: placement(&shelf.placement()),
                                    placement: placement(&boxed.placement().placement()),
                                    expires: received.0.as_secs()
                                        + airgraph_core::clock::TENANT_TTL.as_secs(),
                                    conversation: None,
                                    ring: [0; 9],
                                },
                                body: airgraph_store::BoxBody::New(boxed.bytes()),
                            }
                        })
                        .collect();
                    owned
                        .store
                        .replace_checkpoint(airgraph_store::ArchiveCheckpoint {
                            state: durable(state),
                            facts: airgraph_store::FactUpdate::Unchanged,
                            writes: &writes,
                            removals: &[],
                        })
                        .unwrap();
                } else {
                    owned.store.replace_durable(durable(state)).unwrap();
                }
            }
            PersistOperation::Erase { state, retain } => {
                let before = owned.store.recover_current().unwrap();
                let previous = Snapshot::decode(VersionedBytes {
                    version: SchemaVersion(before.state.schema()),
                    bytes: BoundedBytes::new(before.state.as_slice().to_vec(), ByteLimit(16 << 20))
                        .unwrap(),
                })
                .unwrap();
                let next = Snapshot::decode(VersionedBytes {
                    version: state.version,
                    bytes: BoundedBytes::new(state.bytes.as_slice().to_vec(), ByteLimit(16 << 20))
                        .unwrap(),
                })
                .unwrap();
                for entry in previous
                    .outbox
                    .iter()
                    .filter(|e| !retain.contains(&e.transaction))
                {
                    if let Some((_, held, _)) = next
                        .held
                        .iter()
                        .find(|(_, held, _)| held.id() == entry.boxed.id())
                    {
                        assert_eq!(held.body_hash(), entry.boxed.body_hash());
                        let core_commit = owned.commits[&entry.transaction];
                        let committed = owned.store.placement_bytes(core_commit).unwrap();
                        if held.is_archived() {
                            assert_eq!(
                                owned.store.read_box_body(held.body_hash()).unwrap(),
                                committed.as_slice()
                            );
                        } else {
                            assert_eq!(held.bytes(), committed.as_slice());
                        }
                        for (_, entry_id) in entry.members() {
                            owned.placements.insert(entry_id, held.id());
                        }
                    }
                }
                let retain: Vec<_> = retain
                    .iter()
                    .map(|core| *owned.commits.get(core).expect("core/store commit map"))
                    .collect();
                owned.store.erase_expired(durable(state), &retain).unwrap();
                owned.intents.clear();
            }
            PersistOperation::ProcessMarker { marker, state } => {
                owned
                    .store
                    .write_process_marker(marker, durable(state))
                    .unwrap();
            }
        }
        self.trace.push(Trace::Durable {
            node,
            operation: label,
        });
        // This opt-in readback does not re-decode every checkpoint in other tests.
        if let Some((owner, entry_id)) = self.entry_probe
            && owner == node
        {
            let state = self.recovered(node);
            if !state.batch.marker_durable && state.batch.completed.contains(&entry_id) {
                assert_eq!(state.transaction, transaction);
                self.trace.push(Trace::EntryCheckpoint {
                    node,
                    entry_id,
                    transaction,
                });
                self.entry_probe = None;
            }
        }
        // The only synthetic part is delivery of the REAL successful receipt.
        self.queue
            .push_back(Work::Input(node, Input::Durable(transaction)));
    }
    fn effects(&mut self, from: usize, effects: Effects) {
        for effect in effects {
            match effect {
                Effect::Persist(persist) => self.persist(from, persist),
                Effect::ArmDeadline(deadline) => {
                    self.deadlines.insert((from, deadline.token), deadline);
                }
                Effect::CancelDeadline(token) => {
                    self.deadlines.remove(&(from, token));
                }
                Effect::Emit(event) => {
                    let command = event.command;
                    let event = decode_event(&event).unwrap();
                    if matches!(
                        &event,
                        NodeEvent::PublishCommitted { .. }
                            | NodeEvent::PublishRejected { .. }
                            | NodeEvent::PublishFull { .. }
                    ) {
                        self.publication_outcomes.push((
                            from,
                            command.expect("publish command correlation"),
                            event.clone(),
                        ));
                    }
                    if let NodeEvent::Message {
                        conv_id, entry_id, ..
                    } = &event
                    {
                        assert!(
                            self.recovered(from).conversations[conv_id]
                                .reader
                                .audit_entry_ids()
                                .any(|(id, installed)| installed && id == *entry_id),
                            "plaintext must follow real durable progress for this entry"
                        );
                        self.trace.push(Trace::Message {
                            node: from,
                            entry_id: *entry_id,
                        });
                    }
                    if let NodeEvent::ContentPlaced {
                        entry_id, blob_id, ..
                    } = &event
                    {
                        let recovered = self.recovered(from);
                        assert!(
                            recovered
                                .outbox
                                .iter()
                                .all(|e| { e.members().all(|(_, member)| member != *entry_id) })
                        );
                        assert!(
                            recovered
                                .held
                                .iter()
                                .any(|(_, box_, _)| box_.id() == *blob_id)
                        );
                        assert_eq!(self.nodes[from].placements.remove(entry_id), Some(*blob_id));
                        self.trace.push(Trace::Placed {
                            node: from,
                            entry_id: *entry_id,
                        });
                    }
                    self.events.push((from, event));
                }
                Effect::Send(envelope) => self.send(from, *envelope),
            }
        }
    }
    fn send(&mut self, from: usize, envelope: NetworkEnvelope) {
        let verb = decode_verb(envelope.body.as_slice());
        if verb.is_err() {
            // Record every reply for the test requester, including duplicates.
            if self
                .external
                .contains(&(from, envelope.metadata.request.id))
            {
                self.replies.push((
                    from,
                    envelope.metadata,
                    Response::decode(envelope.body.as_slice()).unwrap(),
                ));
                return;
            }
            let Some((to, request)) = self
                .owners
                .get(&(from, envelope.metadata.request.id))
                .copied()
            else {
                panic!("reply has no owning request");
            };
            let metadata = NetworkMetadata {
                request,
                origin_validation: OriginValidation::ReturnRoutable,
                ..envelope.metadata
            };
            if let Ok(airgraph_wire::schema::Response::Data(airgraph_wire::schema::Verb::Data {
                boxes,
                ..
            })) = airgraph_wire::schema::Response::decode(envelope.body.as_slice())
            {
                self.trace.push(Trace::Data {
                    from,
                    to,
                    count: boxes.len(),
                });
            }
            let reply = Work::Input(
                to,
                Input::Network(NetworkEnvelope {
                    metadata,
                    body: envelope.body,
                }),
            );
            if self.held_lookup_tokens.contains(&request) {
                self.held_lookup_replies.push(reply);
            } else {
                if self.pre_ready_lookup_tokens.remove(&request) {
                    self.pre_ready_lookup_replies += 1;
                }
                self.queue.push_back(reply);
            }
            return;
        }
        let to = self
            .nodes
            .iter()
            .position(|node| {
                node.core
                    .peer_for(envelope.metadata.request.context.ring)
                    .is_some_and(|peer| peer.pointer == envelope.metadata.recipient.pointer)
            })
            .expect("named test recipient");
        if matches!(verb, Ok(Verb::Wake { .. })) {
            self.trace.push(Trace::Wake { from, to });
        }
        let original = envelope.metadata;
        if let Ok(Verb::FindNode { target }) = verb
            && self.held_lookup == Some((from, target))
        {
            if self.events.iter().any(|(owner, event)| {
                *owner == from && matches!(event, NodeEvent::LocalReady { .. })
            }) {
                self.held_lookup_tokens.insert(original.request);
            } else {
                self.pre_ready_lookup_tokens.insert(original.request);
            }
        }
        self.owners
            .insert((to, original.request.id), (from, original.request));
        let context = self.nodes[to]
            .core
            .context_for(original.request.context.ring)
            .unwrap();
        let recipient = self.nodes[to].core.peer_for(context.ring).unwrap();
        let metadata = NetworkMetadata {
            request: RequestToken {
                context,
                id: original.request.id,
            },
            recipient,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(ReversePathToken(original.request.id.0)),
            ..original
        };
        self.queue.push_back(Work::Input(
            to,
            validated_session_input(context, metadata.origin, Some([from as u8 + 1; 16])).unwrap(),
        ));
        self.queue.push_back(Work::Request {
            to,
            from,
            envelope: Box::new(NetworkEnvelope {
                metadata,
                body: envelope.body,
            }),
            original,
        });
    }
    pub fn deadlines(&self, node: usize) -> impl Iterator<Item = Deadline> + '_ {
        self.deadlines
            .iter()
            .filter_map(move |(&(owner, _), &deadline)| (owner == node).then_some(deadline))
    }

    pub fn hold_due_calendar(&mut self, node: usize) -> Deadline {
        let deadlines: Vec<_> = self
            .deadlines(node)
            .filter(|deadline| {
                deadline.token.scope == DeadlineScope::Node
                    && matches!(deadline.at, DeadlineAt::Calendar(at) if at <= self.clock.wall)
            })
            .collect();
        let [deadline] = deadlines.as_slice() else {
            panic!("expected one pending PROCESS deadline: {deadlines:?}")
        };
        self.deadlines.remove(&(node, deadline.token)).unwrap()
    }

    pub fn release_deadline(&mut self, node: usize, deadline: Deadline) {
        assert!(
            self.deadlines
                .insert((node, deadline.token), deadline)
                .is_none()
        );
    }

    pub fn fire(&mut self, node: usize, deadline: Deadline) {
        assert_eq!(
            self.deadlines.remove(&(node, deadline.token)),
            Some(deadline)
        );
        match deadline.at {
            DeadlineAt::Calendar(wall) => {
                let delta = wall.0.saturating_sub(self.clock.wall.0);
                self.clock.wall.0 = self.clock.wall.0.max(wall.0);
                self.clock.monotonic.0 = self.clock.monotonic.0.saturating_add(delta);
            }
            DeadlineAt::Monotonic(at) => {
                self.clock.monotonic.0 = self.clock.monotonic.0.max(at.0);
            }
        }
        self.input(node, Input::Deadline(deadline.token));
    }

    pub fn drain(&mut self) {
        while self.step_queued() {}
    }

    pub fn drain_current(&mut self) {
        self.drain_current_until(|_| false);
    }

    pub fn drain_current_until(&mut self, condition: impl Fn(&Self) -> bool) {
        loop {
            if condition(self) {
                return;
            }
            if self.step_queued() {
                continue;
            }
            let ready = self.deadlines.iter().find_map(|(&(node, _), &deadline)| {
                let due = match deadline.at {
                    DeadlineAt::Calendar(wall) => wall <= self.clock.wall,
                    DeadlineAt::Monotonic(at) => at <= self.clock.monotonic,
                };
                due.then_some((node, deadline))
            });
            let Some((node, deadline)) = ready else {
                return;
            };
            self.fire(node, deadline);
        }
    }

    // Hold a real reply without replacing its body, token or routing metadata.
    #[track_caller]
    pub fn take_reply(
        &mut self,
        to: usize,
        matches: impl Fn(&NetworkEnvelope, Response) -> bool,
    ) -> NetworkEnvelope {
        self.take_reply_with_drive(to, |_, reply, body| matches(reply, body), |_| false)
    }

    #[track_caller]
    pub fn take_paced_reply(
        &mut self,
        to: usize,
        matches: impl Fn(&Self, &NetworkEnvelope, Response) -> bool,
    ) -> NetworkEnvelope {
        self.take_reply_with_drive(to, matches, Self::fire_next_index_burst)
    }

    #[track_caller]
    fn take_reply_with_drive(
        &mut self,
        to: usize,
        matches: impl Fn(&Self, &NetworkEnvelope, Response) -> bool,
        drive: impl Fn(&mut Self) -> bool,
    ) -> NetworkEnvelope {
        loop {
            if let Some(index) = self.queue.iter().position(|work| match work {
                Work::Input(node, Input::Network(envelope)) if *node == to => {
                    Response::decode(envelope.body.as_slice())
                        .is_ok_and(|response| matches(self, envelope, response))
                }
                _ => false,
            }) {
                let Some(Work::Input(_, Input::Network(envelope))) = self.queue.remove(index)
                else {
                    unreachable!();
                };
                return envelope;
            }
            assert!(
                self.step_queued() || drive(self),
                "expected response was never queued"
            );
        }
    }

    pub fn fire_next_index_burst(&mut self) -> bool {
        // The fixture only advances the existing monotonic INDEX pace here,
        // never a wall-clock pull, registration jitter, or wake opportunity.
        let next = self
            .deadlines
            .iter()
            .filter_map(|((node, _), deadline)| match deadline.at {
                DeadlineAt::Monotonic(at) => Some((at, *node, *deadline)),
                DeadlineAt::Calendar(_) => None,
            })
            .min_by_key(|(at, node, deadline)| (*at, *node, deadline.token.id.0));
        let Some((_, node, deadline)) = next else {
            return false;
        };
        self.fire(node, deadline);
        true
    }

    pub fn drain_index_bursts(&mut self) {
        loop {
            self.drain();
            if !self.fire_next_index_burst() {
                break;
            }
        }
    }

    pub fn until(&mut self, condition: impl Fn(&Self) -> bool) {
        // Diagnostic bound for a stuck trace, not a speed assertion or product
        // quota. All assertions below inspect state/event order and real bytes.
        for _ in 0..100_000 {
            if condition(self) {
                return;
            }
            assert!(self.step_or_fire_deadline(), "trace stalled without work");
        }
        panic!(
            "stuck kernel trace: {} queued inputs, {} events, {} deadlines",
            self.queue.len(),
            self.events.len(),
            self.deadlines.len()
        );
    }

    pub fn step_or_fire_deadline(&mut self) -> bool {
        if self.queue.is_empty() {
            let next = self
                .deadlines
                .iter()
                .min_by_key(|(_, deadline)| match deadline.at {
                    DeadlineAt::Calendar(wall) => wall.0,
                    DeadlineAt::Monotonic(monotonic) => monotonic.0,
                });
            let Some((&(node, _), &deadline)) = next else {
                return false;
            };
            self.fire(node, deadline);
        }
        self.step_queued()
    }

    #[allow(dead_code)] // only stream_harness observes individual GET rounds
    pub fn front_get(&self) -> Option<(usize, usize, RequestToken, Verb)> {
        let Work::Request {
            from,
            to,
            envelope,
            original,
        } = self.queue.front()?
        else {
            return None;
        };
        let verb = decode_verb(envelope.body.as_slice()).ok()?;
        matches!(verb, Verb::Get { .. }).then_some((*from, *to, original.request, verb))
    }

    #[allow(dead_code)] // only stream_harness supplies an alternate GET reply
    pub fn answer_front_get(&mut self, response: Response) {
        assert!(self.front_get().is_some());
        let Some(Work::Request {
            to,
            from,
            envelope,
            original,
        }) = self.queue.pop_front()
        else {
            unreachable!("front GET");
        };
        self.queue.push_back(Work::Input(
            from,
            Input::NetworkCompletion(NetworkCompletion {
                metadata: original,
                outcome: NetworkOutcome::FinalDelivered,
            }),
        ));
        let body = response.encode().unwrap();
        let limit = ByteLimit(body.len());
        let metadata = envelope.metadata;
        self.send(
            to,
            NetworkEnvelope {
                metadata: NetworkMetadata {
                    origin: metadata.recipient,
                    recipient: metadata.origin,
                    ..metadata
                },
                body: BoundedBytes::new(body, limit).unwrap(),
            },
        );
    }

    pub fn step_queued(&mut self) -> bool {
        let Some(work) = self.queue.pop_front() else {
            return false;
        };
        let (node, input) = match work {
            Work::Input(node, input) => (node, input),
            Work::Request {
                to,
                from,
                envelope,
                original,
            } => {
                self.queue.push_back(Work::Input(
                    from,
                    Input::NetworkCompletion(NetworkCompletion {
                        metadata: original,
                        outcome: NetworkOutcome::FinalDelivered,
                    }),
                ));
                (to, Input::Network(*envelope))
            }
        };
        if let Input::Durable(transaction) = &input {
            self.trace.push(Trace::Receipt {
                node,
                transaction: *transaction,
            });
        }
        let KernelNode { core, store, .. } = &mut self.nodes[node];
        let trace = &mut self.trace;
        let effects = core
            .step_with_archive(input, self.clock, self.entropy.as_mut(), &mut |hash| {
                trace.push(Trace::BodyRead { node, hash });
                store.read_box_body(hash).ok()
            })
            .unwrap();
        self.trace.extend(
            core.take_observations()
                .into_iter()
                .map(|observation| Trace::Policy { node, observation }),
        );
        self.effects(node, effects);
        true
    }
    pub fn store(&mut self, node: usize) -> &mut FileStore {
        &mut self.nodes[node].store
    }

    pub fn recovered(&self, node: usize) -> Snapshot {
        let state = self.nodes[node].store.recover_current().unwrap().state;
        Snapshot::decode(VersionedBytes {
            version: SchemaVersion(state.schema()),
            bytes: BoundedBytes::new(state.as_slice().to_vec(), ByteLimit(16 * 1024 * 1024))
                .unwrap(),
        })
        .unwrap()
    }
    pub fn restart(&mut self, index: usize, config: NodeConfig) {
        self.restart_inner(index, config, false);
    }

    #[allow(dead_code)] // only the stream harness uses the archive proof fixture
    pub fn restart_with_commit_proofs(&mut self, index: usize, config: NodeConfig) {
        self.restart_inner(index, config, true);
    }

    fn restart_inner(&mut self, index: usize, config: NodeConfig, own_proofs: bool) {
        self.queue.retain(|work| match work {
            Work::Input(node, _) => *node != index,
            Work::Request { to, from, .. } => *to != index && *from != index,
        });
        self.deadlines.retain(|(node, _), _| *node != index);
        self.owners
            .retain(|(node, _), (owner, _)| *node != index && *owner != index);
        let KernelNode {
            core: _,
            store,
            intents: _,
            commits,
            placements,
            path,
            archive_proof_fixture: _,
        } = self.nodes.remove(index);
        drop(store);
        let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits()).unwrap();
        let recovered = store.recover_current().unwrap();
        let mut core = Node::new(config).unwrap();
        let image = VersionedBytes {
            version: SchemaVersion(recovered.state.schema()),
            bytes: BoundedBytes::new(recovered.state.as_slice().to_vec(), ByteLimit(16 << 20))
                .unwrap(),
        };
        if own_proofs {
            let mut state = Snapshot::decode(image).unwrap();
            for file in store.box_files().unwrap() {
                if let Some(proof) = file.header.own_commit {
                    state.own_commit_proofs.insert(
                        file.body,
                        airgraph_core::recovery::OwnCommitProof {
                            conversation: proof.conversation,
                            cert: proof.cert,
                            blob_ref: proof.blob_ref,
                            stream: proof.stream,
                            position: airgraph_core::stream::Position {
                                epoch: proof.epoch,
                                counter: proof.first_counter,
                            },
                            count: proof.count,
                        },
                    );
                }
            }
            core.restore_archive(state, self.clock).unwrap();
        } else {
            core.step(Input::Restore(image), self.clock, self.entropy.as_mut())
                .unwrap();
        }
        self.nodes.insert(
            index,
            KernelNode {
                core,
                store,
                intents: HashMap::new(),
                commits,
                placements,
                path,
                archive_proof_fixture: own_proofs,
            },
        );
    }
}
