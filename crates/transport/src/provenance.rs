//! Payload-free identities at the driver-to-mover boundary.

use crate::parts::MessageKey;
use airgraph_core::contract::*;
use airgraph_wire::mover_frame::MessageOpen;
use std::{fmt, net::SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreInput {
    Command(CommandId),
    Restore,
    Network(RequestToken),
    NetworkCompletion(RequestToken, NetworkOutcome),
    PathRecovered(RingKey),
    Deadline(DeadlineToken),
    ClockAdvanced,
    Durable(TransactionId),
    PersistenceFailed(TransactionId),
    ObservedPointer(GenerationContext, SocketAddr),
    ValidatedSession(GenerationContext, SocketAddr, Option<[u8; 16]>),
}

impl From<&Input> for CoreInput {
    fn from(input: &Input) -> Self {
        match input {
            Input::Command(command) => Self::Command(command.id),
            Input::Restore(_) => Self::Restore,
            Input::Network(envelope) => Self::Network(envelope.metadata.request),
            Input::NetworkCompletion(completion) => {
                Self::NetworkCompletion(completion.metadata.request, completion.outcome)
            }
            Input::Deadline(token) => Self::Deadline(*token),
            Input::PathRecovered(ring) => Self::PathRecovered(*ring),
            Input::ClockAdvanced => Self::ClockAdvanced,
            Input::Durable(transaction) => Self::Durable(*transaction),
            Input::PersistenceFailed { transaction, .. } => Self::PersistenceFailed(*transaction),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Producer {
    Core {
        input: CoreInput,
        step: u64,
        effect: usize,
    },
    /// The mover API was called directly; no core input or effect is known.
    MoverApi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Duplicate,
    Conflict,
}

#[derive(Debug)]
pub struct Enqueuer {
    pub producer: Producer,
    pub verb: &'static str,
    pub request: RequestToken,
    pub recipient: Peer,
    pub path: NetworkPath,
    pub target: SocketAddr,
    pub open: MessageOpen,
}

#[derive(Debug)]
pub struct TransferAdmission {
    pub outcome: AdmissionOutcome,
    /// Absent for a provisional-key match before session resolution.
    pub key: Option<MessageKey>,
    pub reply: bool,
    pub original: Enqueuer,
    pub competing: Enqueuer,
}

impl fmt::Display for TransferAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session=")?;
        if let Some(key) = self.key {
            for byte in key.session {
                write!(f, "{byte:02x}")?;
            }
        } else {
            write!(f, "pending")?;
        }
        write!(
            f,
            " round={} direction={}",
            self.original.open.round,
            if self.reply { "reply" } else { "request" }
        )?;
        for (role, who) in [("original", &self.original), ("competing", &self.competing)] {
            write!(f, "; {role} {{")?;
            match who.producer {
                Producer::Core {
                    input,
                    step,
                    effect,
                } => {
                    write!(f, "input={input:02x?} step={step} effect_index={effect}")?;
                }
                Producer::MoverApi => write!(f, "input=unavailable(mover_api)")?,
            }
            write!(
                f,
                " verb={} connection={} generation={} target={} path={:02x?} recipient={:02x?} wire_sender={:02x?} wire_recipient={:02x?} forwarded_for={:?} carrier={:02x?} length={}}}",
                who.verb,
                who.request.context.ring.connection.0,
                who.request.context.generation.0,
                who.target,
                who.path,
                who.recipient,
                who.open.sender_id,
                who.open.recipient_id,
                who.open.forwarded_for,
                who.open.carrier_id,
                who.open.body_bytes
            )?;
        }
        Ok(())
    }
}
