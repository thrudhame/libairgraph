//! Opt-in diagnostic facts without protocol secrets or plaintext.
use crate::udp::{Datagram, SessionSlotsSnapshot};
use airgraph_core::contract::{
    GenerationContext, NetworkMetadata, NetworkOutcome, NetworkPath, Peer, RequestToken,
};
use airgraph_core::recovery::Snapshot;
use airgraph_crypto::digest::{LocalHashPurpose, hash_local};
use airgraph_wire::mover_frame::{FrameKind, MessageOpen, decode_frame};
use std::net::SocketAddr;

pub use airgraph_core::contract::{AddressFamily, RingKey};
pub use airgraph_core::{
    events::{AskDecision, AskPath, PolicyObservation},
    pull::AskKind,
};

#[derive(Debug)]
pub enum Trace {
    Policy(PolicyObservation),
    Request(RequestObservation),
    EvictedHoldings {
        count: u64,
    },
    SessionSlots {
        ring: RingKey,
        snapshot: SessionSlotsSnapshot,
    },
    UdpSent {
        token: [u8; 32],
        to: SocketAddr,
        reply: bool,
    },
    UdpReceived {
        token: RequestToken,
        from: SocketAddr,
    },
    State {
        airplane: bool,
        conversation: Option<[u8; 32]>,
        author: Option<([u8; 32], [u8; 32])>,
    },
    Ring {
        context: GenerationContext,
        epoch: u64,
        own: Peer,
    },
    Exact {
        conv_id: [u8; 32],
        entry: [u8; 32],
        blob: [u8; 32],
        digest: [u8; 32],
        epoch: u64,
        counter: u64,
    },
}

/// Trace-only identifiers and counters. No protocol payload or credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestObservation {
    pub stage: &'static str,
    pub reason: &'static str,
    pub context: Option<GenerationContext>,
    pub token: Option<[u8; 32]>,
    pub pointer: SocketAddr,
    pub session: Option<[u8; 16]>,
    pub reply: Option<bool>,
    pub round: Option<u64>,
    pub occupied: Option<usize>,
    pub bound: Option<usize>,
    pub os_error: Option<i32>,
}

impl RequestObservation {
    pub(crate) fn new(
        stage: &'static str,
        reason: &'static str,
        pointer: SocketAddr,
        context: Option<GenerationContext>,
    ) -> Self {
        Self {
            stage,
            reason,
            context,
            pointer,
            token: None,
            session: None,
            reply: None,
            round: None,
            occupied: None,
            bound: None,
            os_error: None,
        }
    }
    pub(crate) fn envelope(
        stage: &'static str,
        reason: &'static str,
        metadata: NetworkMetadata,
    ) -> Self {
        let pointer = match metadata.path {
            NetworkPath::Direct => metadata.recipient.pointer,
            NetworkPath::Carried { carrier } => carrier.pointer,
        };
        Self {
            token: Some(metadata.request.id.0),
            ..Self::new(stage, reason, pointer, Some(metadata.request.context))
        }
    }
    pub(crate) fn occupancy(mut self, occupied: usize, bound: usize) -> Self {
        self.occupied = Some(occupied);
        self.bound = Some(bound);
        self
    }
}

pub(crate) fn outcome_reason(outcome: NetworkOutcome) -> &'static str {
    match outcome {
        NetworkOutcome::DirectUnreachable => "direct_unreachable",
        NetworkOutcome::IntermediateAccepted { .. } => "intermediate_accepted",
        NetworkOutcome::RelayHopHandedOff => "relay_hop_handed_off",
        NetworkOutcome::FinalDelivered => "final_delivered",
        NetworkOutcome::CarrierRefused { .. } => "refused",
        NetworkOutcome::Refused => "refused",
        NetworkOutcome::GaveUp => "gave_up",
    }
}

pub(crate) fn mover_reason(error: &crate::MoverError) -> &'static str {
    use crate::MoverError::*;
    match error {
        Socket(_) => "socket",
        Wire(_) => "wire",
        Crypto(_) => "crypto",
        Unvalidated => "unvalidated",
        WrongPeer => "wrong_peer",
        Replay => "replay",
        Expired => "expired",
        Limit => "limit",
        Conflict => "conflict",
        UnknownRequest => "unknown_request",
        Exhausted => "exhausted",
        Offline => "offline",
        InvalidState => "invalid_state",
    }
}

pub(crate) fn datagram_observation(
    stage: &'static str,
    context: Option<GenerationContext>,
    to: SocketAddr,
    bytes: &[u8],
) -> Option<RequestObservation> {
    let frame = decode_frame(bytes).ok()?;
    let (reason, reply, round) = match frame.kind {
        FrameKind::Hello => ("hello", None, None),
        FrameKind::Challenge => ("challenge", None, None),
        FrameKind::Confirm => ("confirm", None, None),
        FrameKind::Ready => ("ready", None, None),
        FrameKind::RequestOpen => (
            "open",
            Some(false),
            MessageOpen::decode(&frame.payload)
                .ok()
                .map(|open| open.round),
        ),
        FrameKind::ReplyOpen => (
            "open",
            Some(true),
            MessageOpen::decode_reply(&frame.payload)
                .ok()
                .map(|(open, _)| open.round),
        ),
        FrameKind::RequestPart | FrameKind::ReplyPart
            if frame.part_index == 0
                || matches!(stage, "udp_failed" | "udp_warning" | "inbound_rejected") =>
        {
            (
                if frame.part_index == 0 {
                    "first_part"
                } else {
                    "later_part"
                },
                Some(frame.kind == FrameKind::ReplyPart),
                crate::parts::part_round(&frame).ok(),
            )
        }
        FrameKind::MessageAdmitted if stage == "inbound_rejected" => {
            let (reply, round) = crate::udp::decode_transfer(&frame.payload).ok().unzip();
            ("message_admitted", reply, round)
        }
        _ => return None,
    };
    Some(RequestObservation {
        token: (!matches!(
            frame.kind,
            FrameKind::Hello | FrameKind::Challenge | FrameKind::Confirm | FrameKind::Ready
        ))
        .then_some(frame.token),
        session: Some(frame.session),
        reply,
        round,
        ..RequestObservation::new(stage, reason, to, context)
    })
}

pub(crate) fn sent_trace(datagram: &Datagram) -> Option<Trace> {
    let frame = decode_frame(&datagram.bytes).ok()?;
    let reply = match frame.kind {
        FrameKind::RequestPart => false,
        FrameKind::ReplyPart => true,
        _ => return None,
    };
    (frame.part_index == 0).then_some(Trace::UdpSent {
        token: frame.token,
        to: datagram.to,
        reply,
    })
}

pub(crate) fn state_trace(snapshot: &Snapshot) -> impl Iterator<Item = Trace> + '_ {
    let conversations = snapshot
        .conversations
        .values()
        .map(Some)
        .chain(snapshot.conversations.is_empty().then_some(None));
    conversations
        .map(|conversation| Trace::State {
            airplane: snapshot.airplane,
            conversation: conversation.map(|conv| conv.knowledge.conv_id),
            author: conversation
                .and_then(|conv| conv.author.as_ref())
                .map(|author| {
                    let cert = &author.identity.local.cert;
                    (cert.persona_pub, cert.device_pub)
                }),
        })
        .chain(snapshot.rings.iter().map(|ring| Trace::Ring {
            context: ring.context,
            epoch: ring.epoch,
            own: ring.peer,
        }))
        .chain(snapshot.outbox.iter().map(|entry| Trace::Exact {
            conv_id: entry.conv_id,
            entry: entry.entry_id,
            blob: entry.boxed.id(),
            digest: hash_local(LocalHashPurpose::TraceFrame, entry.boxed.bytes()),
            epoch: entry.position.epoch,
            counter: entry.position.counter,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use airgraph_wire::mover_frame::CarriedResultProof;

    #[test]
    fn field_delivery_reply_open_trace_keeps_round_with_or_without_proof() {
        let open = MessageOpen {
            sender_id: [1; 32],
            recipient_id: [2; 32],
            forwarded_for: None,
            carrier_id: None,
            body_bytes: 3,
            round: 19,
        };
        let proof = CarriedResultProof {
            session: [3; 16],
            tag: [4; 32],
        };
        for proof in [None, Some(proof)] {
            let mut frame = crate::session::control(
                FrameKind::ReplyOpen,
                [5; 16],
                [6; 32],
                open.encode_reply(proof).unwrap(),
            );
            frame.mac = Some([7; 32]);
            let observation = datagram_observation(
                "udp_prepared",
                None,
                "127.0.0.1:19000".parse().unwrap(),
                &frame.encode().unwrap(),
            )
            .unwrap();
            assert_eq!(observation.reply, Some(true));
            assert_eq!(observation.round, Some(open.round));
        }
    }
}
