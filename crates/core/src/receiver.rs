//! The full verification chain ends here, before any application content event.
use crate::compact::SortedMap;
use crate::contract::WallTime;
use crate::identity::{
    Knowledge, WriterRow, cert_digest, check_device_cert, check_device_signing_key,
};
use crate::stream::{Position, encode_inner_secret, erase_value, stream_seal, stream_shelf};
use crate::tenant::{CheckedFrame, ReadBoxBody, Shelf, VerifiedBox};
use airgraph_crypto::aead::aead_open;
use airgraph_crypto::agreement::EphemeralPublic;
use airgraph_crypto::digest::hash_raw;
use airgraph_crypto::sign::CheckedVerifyingKey;
use airgraph_wire::codec::{Value, decode_padded_one, decode_strict};
use airgraph_wire::schema::{DeviceCert, EntryBody, InnerEnvelope, Piece, PrekeyEntry, b, tuple};
use airgraph_wire::v0::TYPE_ENTRIES;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveError {
    Outer,
    Seal,
    Shape,
    Certificate,
    PieceSignature,
    InnerSignature,
    ControlSignature,
    PrekeyBinding,
    ForeignConversation,
    NotCurrentWriter,
    Position,
    Unopenable,
    PieceConflict,
}

#[derive(Debug)]
pub struct VerifiedEntry {
    pub entry_id: [u8; 32],
    signed_content: [u8; 32],
    pub author_cert: [u8; 32],
    pub(crate) stream_index: [u8; 16],
    pub position: Position,
    pub parents: Vec<[u8; 32]>,
    pub display_timestamp: u64,
    pub k_attested: u16,
    pub body: EntryBody,
    pub encrypted: Vec<u8>,
    signed: SignedBranch,
}

// The validated public certificate makes this record independently verifiable
// even if a later roster no longer names the device. No receive key is stored.
#[derive(Clone)]
struct SignedBranch {
    certificate: DeviceCert,
    bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SignedBranch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedBranch")
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installation {
    New,
    Duplicate,
    Fork,
    Older,
    EvidenceOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryAdmission {
    Install,
    EvidenceOnly,
}

type EntryBranches = SortedMap<[u8; 32], EntryBranch>;
pub(crate) type EntryPosition = ([u8; 32], [u8; 16], Position);
type InstalledPositions = SortedMap<EntryPosition, ()>;

fn mark_fork_branches(branches: &mut EntryBranches) {
    for branch in branches.values_mut() {
        if matches!(branch.evidence, BranchEvidence::Ordinary) {
            branch.evidence = BranchEvidence::Missing;
        }
    }
}

impl VerifiedEntry {
    pub fn content(&self) -> Option<&[u8]> {
        self.body.as_content()
    }

    pub(crate) fn stream_position(&self) -> EntryPosition {
        (self.author_cert, self.stream_index, self.position)
    }
}

#[derive(Debug)]
enum BranchEvidence {
    Ordinary,
    Missing,
    Readable(Box<SignedBranch>),
}

impl BranchEvidence {
    fn value(&self) -> Value {
        match self {
            Self::Ordinary => Value::Null,
            Self::Missing => Value::Bool(false),
            Self::Readable(signed) => {
                Value::Array(vec![signed.certificate.value(), b(&signed.bytes)])
            }
        }
    }

    fn restore(
        value: &Value,
        fork: bool,
        cert: [u8; 32],
        position: Position,
        content: [u8; 32],
        conversation: Option<[u8; 32]>,
    ) -> Result<Self, ReceiveError> {
        match (fork, value) {
            (false, Value::Null) => Ok(Self::Ordinary),
            (true, Value::Bool(false)) => Ok(Self::Missing),
            (true, Value::Array(fields)) if fields.len() == 2 => {
                let certificate =
                    DeviceCert::from_value(&fields[0]).map_err(|_| ReceiveError::Shape)?;
                let device_key =
                    check_device_cert(&certificate).map_err(|_| ReceiveError::Certificate)?;
                if cert_digest(&certificate).map_err(|_| ReceiveError::Certificate)? != cert {
                    return Err(ReceiveError::Certificate);
                }
                let bytes = fields[1].bytes().map_err(|_| ReceiveError::Shape)?;
                let mut value = decode_strict(bytes).map_err(|_| ReceiveError::Shape)?;
                let parsed = InnerEnvelope::from_value(&value);
                erase_value(&mut value);
                let inner = parsed.map_err(|_| ReceiveError::Shape)?;
                let digest = verify_inner(
                    &inner,
                    &device_key,
                    conversation.unwrap_or(inner.conv_id),
                    position,
                )?;
                if let EntryBody::Prekey(prekey) = &inner.body {
                    verify_prekey_binding(prekey, certificate.persona_pub, cert, inner.conv_id)?;
                }
                if digest != content {
                    return Err(ReceiveError::InnerSignature);
                }
                Ok(Self::Readable(Box::new(SignedBranch {
                    certificate,
                    bytes: Zeroizing::new(bytes.to_vec()),
                })))
            }
            _ => Err(ReceiveError::Shape),
        }
    }
}

fn log_branch_custody(content: &[u8; 32], readable: bool) {
    let custody = if readable { "readable" } else { "unavailable" };
    eprintln!("airgraph: verified entry fork branch {content:02x?}: signed record {custody}");
}

#[derive(Debug)]
struct EntryBranch {
    entry_id: [u8; 32],
    body: Option<[u8; 32]>,
    installed: bool,
    flagged_receipt: bool,
    receipt_until: Option<WallTime>,
    evidence: BranchEvidence,
}

#[derive(Clone, Copy)]
pub(crate) struct ReceiptMember {
    pub position: Position,
    pub entry_id: [u8; 32],
    signed_content: [u8; 32],
    flagged: bool,
}

#[derive(Debug)]
struct StreamTip {
    position: Position,
    last_installed_entry_id: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct MissingParent {
    claimed_at: Position,
    expires: WallTime,
}

#[derive(Debug, Default)]
pub struct Reader {
    entries: BTreeMap<EntryPosition, EntryBranches>,
    tips: BTreeMap<([u8; 32], [u8; 16]), StreamTip>,
    missing_parents: BTreeMap<[u8; 32], MissingParent>,
    dirty: BTreeSet<EntryPosition>,
    installed: BTreeMap<[u8; 32], InstalledPositions>,
    last_attestations: BTreeMap<([u8; 32], [u8; 16]), (Position, u16)>,
}

#[cfg(test)]
pub(crate) fn ordinary_receive_collections(index: usize) -> impl Sized {
    let mut branches = EntryBranches::new();
    branches.insert(
        [1; 32],
        EntryBranch {
            entry_id: [2; 32],
            body: Some([3; 32]),
            installed: true,
            flagged_receipt: false,
            receipt_until: Some(WallTime(std::time::Duration::from_secs(100))),
            evidence: BranchEvidence::Ordinary,
        },
    );
    let mut installed = InstalledPositions::new();
    installed.insert(
        (
            [4; 32],
            [5; 16],
            Position {
                epoch: 1,
                counter: index as u64,
            },
        ),
        (),
    );
    (branches, installed)
}

/// Authenticated positions seen by the first-write verifier. Only the actual
/// Reader may install them. A fork uses its existing branch/evidence owner.
#[derive(Default)]
pub(crate) struct OwnHistory {
    entries: BTreeMap<EntryPosition, BTreeMap<[u8; 32], Vec<OwnObservation>>>,
}

struct OwnObservation {
    entry_id: [u8; 32],
    body: [u8; 32],
    piece: crate::piece_history::PieceId,
}

impl OwnHistory {
    pub(crate) fn observe(
        &mut self,
        entry: &VerifiedEntry,
        body: [u8; 32],
        piece: crate::piece_history::PieceId,
    ) {
        self.entries
            .entry(entry.stream_position())
            .or_default()
            .entry(entry.signed_content)
            .or_default()
            .push(OwnObservation {
                entry_id: entry.entry_id,
                body,
                piece,
            });
    }

    pub(crate) fn positions(&self) -> impl Iterator<Item = EntryPosition> + '_ {
        self.entries.keys().copied()
    }

    pub(crate) fn head(
        &self,
        mut eligible: impl FnMut([u8; 32], Position, crate::piece_history::PieceId) -> bool,
    ) -> Option<(Position, [u8; 32])> {
        self.entries
            .iter()
            .rev()
            .find_map(|(&(_, _, position), entries)| {
                if entries.len() != 1 {
                    return None;
                }
                entries
                    .values()
                    .next()?
                    .iter()
                    .find(|entry| eligible(entry.body, position, entry.piece))
                    .map(|entry| (position, entry.entry_id))
            })
    }
}

impl OwnObservation {
    fn evidence(&self) -> EntryBranch {
        EntryBranch {
            entry_id: self.entry_id,
            body: Some(self.body),
            installed: false,
            flagged_receipt: false,
            receipt_until: None,
            evidence: BranchEvidence::Ordinary,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceOnlyEvidenceError {
    EmptyReader,
    EmptyPosition,
    Fork,
    MissingBodyReference,
    RetainedDerivedEvidence,
}

impl Reader {
    pub(crate) fn record_attestation(&mut self, entry: &VerifiedEntry) {
        let last = self
            .last_attestations
            .entry((entry.author_cert, entry.stream_index))
            .or_insert((entry.position, entry.k_attested));
        if entry.position > last.0 {
            *last = (entry.position, entry.k_attested);
        }
    }

    /// Exact unresolved parent IDs in this conversation, in byte order.
    pub fn missing_parents(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.missing_parents.keys().copied()
    }

    /// Compare authenticated inner records wherever they were observed. A
    /// C19 observation never installs an ordinary branch. Only the same
    /// position/content disagreement as PROCESS enters durable fork custody.
    pub(crate) fn merge_own_fork(
        &mut self,
        position: EntryPosition,
        history: &OwnHistory,
        mut available: impl FnMut([u8; 32]) -> bool,
    ) -> bool {
        let Some(observed) = history.entries.get(&position) else {
            return false;
        };
        let existing = self.entries.get(&position);
        if observed.len() == 1
            && !existing.is_some_and(|branches| {
                branches.keys().any(|digest| !observed.contains_key(digest))
            })
        {
            return false;
        }
        let branches = self.entries.entry(position).or_default();
        let mut changed = false;
        for (&digest, duplicates) in observed {
            if branches.get(&digest).is_none() {
                let first = duplicates
                    .iter()
                    .find(|candidate| available(candidate.body))
                    .unwrap_or(&duplicates[0]);
                branches.insert(digest, first.evidence());
                changed = true;
            }
        }
        if changed {
            mark_fork_branches(branches);
            self.dirty.insert(position);
        }
        changed
    }

    pub(crate) fn has_dispute_at(&self, position: EntryPosition) -> bool {
        self.entries
            .get(&position)
            .is_some_and(|branches| branches.len() > 1)
    }

    pub(crate) fn has_install_at(&self, position: EntryPosition) -> bool {
        self.entries
            .get(&position)
            .is_some_and(|branches| branches.values().any(|entry| entry.installed))
    }

    pub(crate) fn original_receipt(
        &self,
        body: [u8; 32],
        cert: [u8; 32],
        stream: [u8; 16],
        position: Position,
    ) -> Option<ReceiptMember> {
        let branches = self.entries.get(&(cert, stream, position))?;
        let (&signed_content, branch) = branches.iter().next()?;
        (branches.len() == 1 && branch.installed && branch.body == Some(body)).then_some(
            ReceiptMember {
                position,
                entry_id: branch.entry_id,
                signed_content,
                flagged: branch.flagged_receipt,
            },
        )
    }
    pub(crate) fn undisputed_head(
        &self,
        cert: [u8; 32],
        stream_index: [u8; 16],
        mut eligible: impl FnMut(Option<[u8; 32]>) -> bool,
    ) -> Option<(Position, [u8; 32])> {
        self.entries
            .range(
                (
                    cert,
                    stream_index,
                    Position {
                        epoch: 0,
                        counter: 0,
                    },
                )
                    ..=(
                        cert,
                        stream_index,
                        self.tips.get(&(cert, stream_index))?.position,
                    ),
            )
            .rev()
            .find_map(|(&(_, _, position), branches)| {
                let branch = branches.values().next()?;
                (branches.len() == 1 && branch.installed && eligible(branch.body))
                    .then_some((position, branch.entry_id))
            })
    }

    pub fn record_verified(&mut self, entry: &VerifiedEntry) -> Installation {
        self.record_verified_body(entry, None, EntryAdmission::Install)
    }

    pub(crate) fn record_verified_body(
        &mut self,
        entry: &VerifiedEntry,
        body: Option<[u8; 32]>,
        admission: EntryAdmission,
    ) -> Installation {
        let branches = self.entries.entry(entry.stream_position()).or_default();
        let disputed = branches.len() > 1;
        let install = admission == EntryAdmission::Install;
        if let Some(previous) = branches.get_mut(&entry.signed_content) {
            if previous.entry_id == entry.entry_id && previous.body.is_none() && body.is_some() {
                previous.body = body;
                self.dirty.insert(entry.stream_position());
            }
            if previous.installed || disputed {
                return Installation::Duplicate;
            }
            if !install {
                return Installation::EvidenceOnly;
            }
            if previous.entry_id != entry.entry_id {
                previous.entry_id = entry.entry_id;
                previous.body = body;
            }
            previous.installed = true;
        } else {
            self.dirty.insert(entry.stream_position());
            let fork = !branches.is_empty();
            let evidence = if fork {
                mark_fork_branches(branches);
                log_branch_custody(&entry.signed_content, true);
                BranchEvidence::Readable(Box::new(entry.signed.clone()))
            } else {
                BranchEvidence::Ordinary
            };
            branches.insert(
                entry.signed_content,
                EntryBranch {
                    entry_id: entry.entry_id,
                    body,
                    installed: install && !fork,
                    flagged_receipt: false,
                    receipt_until: None,
                    evidence,
                },
            );
            if fork {
                return Installation::Fork;
            }
            if !install {
                return Installation::EvidenceOnly;
            }
        }
        let position = entry.stream_position();
        self.dirty.insert(position);
        self.installed
            .entry(entry.entry_id)
            .or_default()
            .insert(position, ());
        self.missing_parents.remove(&entry.entry_id);
        let stream = (entry.author_cert, entry.stream_index);
        if self
            .tips
            .get(&stream)
            .is_some_and(|tip| tip.position > entry.position)
        {
            return Installation::Older;
        }
        self.tips.insert(
            stream,
            StreamTip {
                position: entry.position,
                last_installed_entry_id: entry.entry_id,
            },
        );
        Installation::New
    }

    pub(crate) fn record_received(
        &mut self,
        entry: &VerifiedEntry,
        body: [u8; 32],
        admission: EntryAdmission,
        expires: WallTime,
    ) -> Installation {
        // Check parents before installing the child. In particular the
        // child itself is not proof of an earlier receipt of its parent.
        let missing: Vec<_> = entry
            .parents
            .iter()
            .copied()
            .filter(|parent| !self.has_seen_parent(parent))
            .collect();
        let installation = self.record_verified_body(entry, Some(body), admission);
        if matches!(installation, Installation::New | Installation::Older) {
            for parent in missing {
                let claim = MissingParent {
                    claimed_at: entry.position,
                    expires,
                };
                let retained = self.missing_parents.entry(parent).or_insert(claim);
                if (claim.expires, claim.claimed_at) > (retained.expires, retained.claimed_at) {
                    *retained = claim;
                }
            }
        }
        installation
    }

    fn has_seen_parent(&self, parent: &[u8; 32]) -> bool {
        self.installed.contains_key(parent)
            || self
                .tips
                .values()
                .any(|tip| &tip.last_installed_entry_id == parent)
    }

    /// Called only for a newly proved fork; never processes a piece as ingress.
    pub(crate) fn recover_fork_branches(
        &mut self,
        position: EntryPosition,
        knowledge: &Knowledge,
        epochs: &std::ops::RangeInclusive<u64>,
        maximum_derive: u64,
        read: &mut ReadBoxBody<'_>,
    ) {
        let branches = self.entries.get_mut(&position).expect("recorded fork");
        debug_assert!(branches.len() > 1);
        let (cert, stream, entry_position) = position;
        let row = knowledge.row(&cert).filter(|row| {
            row.current_writer()
                && row.stream_index == stream
                && epochs.contains(&entry_position.epoch)
        });
        for (&content, branch) in branches.iter_mut() {
            if !matches!(branch.evidence, BranchEvidence::Missing) {
                continue;
            }
            let signed = row.and_then(|row| {
                let hash = branch.body?;
                let bytes = read(hash)?;
                let frame = CheckedFrame::verify_original(&bytes, hash).ok()?;
                recover_signed_branch(
                    knowledge,
                    row,
                    position,
                    maximum_derive,
                    &frame,
                    branch.entry_id,
                    content,
                )
                .ok()
            });
            log_branch_custody(&content, signed.is_some());
            if let Some(signed) = signed {
                branch.evidence = BranchEvidence::Readable(Box::new(signed));
                self.dirty.insert(position);
            }
        }
    }
    /// Re-offer only the original receipt, never a re-encrypted copy or a
    /// previously disputed position.
    pub(crate) fn is_original_unforked_receipt(&self, entry: &VerifiedEntry) -> bool {
        self.entries
            .get(&entry.stream_position())
            .is_some_and(|branches| {
                branches.len() == 1
                    && branches
                        .get(&entry.signed_content)
                        .is_some_and(|branch| branch.installed && branch.entry_id == entry.entry_id)
            })
    }

    /// An unacknowledged receipt is re-offered with its original status.
    /// A burn observed later must not relabel a previously processed receipt.
    pub(crate) fn receipt_flag(&mut self, entry: &VerifiedEntry, flag_now: bool) -> bool {
        let branch = self
            .entries
            .get_mut(&entry.stream_position())
            .and_then(|branches| branches.get_mut(&entry.signed_content))
            .expect("entry evidence recorded before receipt");
        if flag_now && !branch.flagged_receipt {
            branch.flagged_receipt = true;
            self.dirty.insert(entry.stream_position());
        }
        branch.flagged_receipt
    }

    pub(crate) fn open_original_receipt(&mut self, entry: &VerifiedEntry, expiry: WallTime) {
        let key = entry.stream_position();
        let branch = self
            .entries
            .get_mut(&key)
            .and_then(|branches| branches.get_mut(&entry.signed_content))
            .expect("installed before offer");
        debug_assert!(branch.installed && branch.receipt_until.is_none());
        branch.receipt_until = Some(expiry);
        self.dirty.insert(key);
    }

    pub(crate) fn next_expiry(&self) -> Option<WallTime> {
        self.entries
            .values()
            .flat_map(SortedMap::values)
            .filter_map(|branch| {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.receipt);
                branch.receipt_until
            })
            .chain(self.missing_parents.values().map(|claim| claim.expires))
            .min()
    }

    pub(crate) fn expire_missing_parents(
        &mut self,
        now: Option<WallTime>,
        first_epoch: Option<u64>,
    ) -> bool {
        let before = self.missing_parents.len();
        self.missing_parents.retain(|_, claim| {
            now.is_none_or(|now| now < claim.expires)
                && first_epoch.is_none_or(|first| claim.claimed_at.epoch >= first)
        });
        self.missing_parents.len() != before
    }

    pub(crate) fn expire_receipts(
        &mut self,
        now: Option<WallTime>,
        first_epoch: Option<u64>,
    ) -> Vec<[u8; 32]> {
        let mut expired = Vec::new();
        for (&key, branches) in &mut self.entries {
            for branch in branches.values_mut() {
                #[cfg(test)]
                crate::expiry_work::visit(|w| &mut w.receipt);
                if branch.receipt_until.is_some_and(|expiry| {
                    now.is_some_and(|now| now >= expiry)
                        || first_epoch.is_some_and(|first| key.2.epoch < first)
                }) {
                    branch.receipt_until = None;
                    expired.push(branch.entry_id);
                    self.dirty.insert(key);
                }
            }
        }
        expired
    }
    pub(crate) fn fork_bodies(&self, position: EntryPosition) -> Vec<[u8; 32]> {
        self.entries
            .get(&position)
            .filter(|entries| entries.len() > 1)
            .map_or_else(Vec::new, |entries| {
                entries.values().filter_map(|branch| branch.body).collect()
            })
    }

    pub(crate) fn all_fork_bodies(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.entries
            .values()
            .filter(|entries| entries.len() > 1)
            .flat_map(|entries| entries.values().filter_map(|branch| branch.body))
    }
    pub fn entry_forks(&self) -> usize {
        self.entries
            .values()
            .filter(|branches| branches.len() > 1)
            .count()
    }

    /// Conformance readback of exact entry IDs and whether Reader installed them.
    /// A branch authenticated as evidence alone is not an installation.
    #[doc(hidden)]
    pub fn audit_entry_ids(&self) -> impl Iterator<Item = ([u8; 32], bool)> + '_ {
        self.entries
            .values()
            .flat_map(|branches| branches.values())
            .map(|branch| (branch.entry_id, branch.installed))
    }

    /// Conformance audit for a workload expected to leave only ordinary
    /// reader evidence. Counts positions, without exposing checkpoint layout.
    pub fn audit_reference_only_evidence(&self) -> Result<usize, ReferenceOnlyEvidenceError> {
        use ReferenceOnlyEvidenceError::{
            EmptyPosition, EmptyReader, Fork, MissingBodyReference, RetainedDerivedEvidence,
        };

        if self.entries.is_empty() {
            return Err(EmptyReader);
        }
        for branches in self.entries.values() {
            let mut branches = branches.values();
            let branch = branches.next().ok_or(EmptyPosition)?;
            if branches.next().is_some() {
                return Err(Fork);
            }
            // Width is checked by restore and carried by these typed fields.
            let _: &[u8; 32] = &branch.entry_id;
            let _: &[u8; 32] = branch.body.as_ref().ok_or(MissingBodyReference)?;
            if !matches!(branch.evidence, BranchEvidence::Ordinary) {
                return Err(RetainedDerivedEvidence);
            }
        }
        Ok(self.entries.len())
    }

    /// The caller's recovery window is also the window in which ordinary
    /// entries can be reopened. Keep per-stream tips even after that window.
    pub(crate) fn erase_before(&mut self, epoch: u64) -> (bool, Vec<[u8; 32]>) {
        let mut erased = Vec::new();
        self.entries.retain(|&key @ (_, _, position), ids| {
            if position.epoch < epoch && ids.len() < 2 {
                for branch in ids.values() {
                    erased.push(branch.entry_id);
                    if let Some(positions) = self.installed.get_mut(&branch.entry_id) {
                        positions.remove(&key);
                        if positions.is_empty() {
                            self.installed.remove(&branch.entry_id);
                        }
                    }
                }
                self.dirty.insert(key);
                false
            } else {
                true
            }
        });
        (!erased.is_empty(), erased)
    }
    pub fn value(&self) -> Value {
        self.checkpoint_value(false)
    }

    pub(crate) fn checkpoint_value(&self, reference_facts: bool) -> Value {
        let entries = Value::Array(if reference_facts {
            Vec::new()
        } else {
            self.entries
                .iter()
                .map(|(&key, branches)| Self::position_value(key, branches))
                .collect()
        });
        let tips = Value::Array(
            self.tips
                .iter()
                .map(|((cert, stream), tip)| {
                    Value::Array(vec![
                        b(cert),
                        b(stream),
                        tip.position.value(),
                        b(&tip.last_installed_entry_id),
                    ])
                })
                .collect(),
        );
        let missing_parents = Value::Array(
            self.missing_parents
                .iter()
                .map(|(id, claim)| {
                    Value::Array(vec![
                        b(id),
                        claim.claimed_at.value(),
                        Value::Uint(claim.expires.0.as_secs()),
                    ])
                })
                .collect(),
        );
        Value::Array(vec![entries, tips, missing_parents])
    }

    fn position_value((cert, stream, position): EntryPosition, branches: &EntryBranches) -> Value {
        Value::Array(vec![
            b(&cert),
            position.value(),
            Value::Array(
                branches
                    .iter()
                    .map(|(content, branch)| {
                        Value::Array(vec![
                            b(content),
                            b(&branch.entry_id),
                            branch.body.as_ref().map_or(Value::Null, |hash| b(hash)),
                            Value::Uint(
                                u64::from(branch.installed) + u64::from(branch.flagged_receipt),
                            ),
                            b(&stream),
                            branch.evidence.value(),
                            branch
                                .receipt_until
                                .map_or(Value::Null, |expiry| Value::Uint(expiry.0.as_secs())),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    pub(crate) fn fact_positions(&self) -> impl Iterator<Item = EntryPosition> + '_ {
        self.entries.keys().copied()
    }

    pub(crate) fn take_dirty(&mut self) -> BTreeSet<EntryPosition> {
        std::mem::take(&mut self.dirty)
    }

    pub(crate) fn position_fact(
        &self,
        key: EntryPosition,
        mut consumed: impl FnMut(&[u8; 32]) -> bool,
    ) -> Option<Value> {
        let branches = self.entries.get(&key)?;
        let flags = branches
            .values()
            .map(|branch| Value::Bool(branch.receipt_until.is_some() && consumed(&branch.entry_id)))
            .collect();
        Some(Value::Array(vec![
            Self::position_value(key, branches),
            Value::Array(flags),
        ]))
    }

    /// Match original installed IDs only; a second ciphertext of the same
    /// signed entry, or an evidence-only branch, never becomes an ACK target.
    pub(crate) fn has_live_receipt(
        &self,
        id: &[u8; 32],
        epochs: &std::ops::RangeInclusive<u64>,
        now: WallTime,
    ) -> bool {
        self.installed
            .get(id)
            .into_iter()
            .flat_map(SortedMap::keys)
            .any(|key| {
                epochs.contains(&key.2.epoch)
                    && self.entries[key].values().any(|branch| {
                        &branch.entry_id == id
                            && branch.receipt_until.is_some_and(|expiry| now < expiry)
                    })
            })
    }

    pub(crate) fn dirty_receipt(&mut self, id: &[u8; 32]) {
        self.dirty.extend(
            self.installed
                .get(id)
                .into_iter()
                .flat_map(SortedMap::keys)
                .copied(),
        );
    }
    pub fn restore(value: &Value) -> Result<Self, ReceiveError> {
        Self::restore_in(value, None)
    }

    pub(crate) fn restore_in(
        value: &Value,
        conversation: Option<[u8; 32]>,
    ) -> Result<Self, ReceiveError> {
        let mut reader = Self::default();
        let sections = tuple(value, 3).map_err(|_| ReceiveError::Shape)?;
        for tip in sections[1].array().map_err(|_| ReceiveError::Shape)? {
            let fields = tuple(tip, 4).map_err(|_| ReceiveError::Shape)?;
            let cert = fields[0].fixed().map_err(|_| ReceiveError::Shape)?;
            let stream = fields[1].fixed().map_err(|_| ReceiveError::Shape)?;
            let position = Position::from_value(&fields[2]).map_err(|_| ReceiveError::Shape)?;
            let last_installed_entry_id = fields[3].fixed().map_err(|_| ReceiveError::Shape)?;
            let tip = StreamTip {
                position,
                last_installed_entry_id,
            };
            if reader.tips.insert((cert, stream), tip).is_some() {
                return Err(ReceiveError::Shape);
            }
        }
        for claim in sections[2].array().map_err(|_| ReceiveError::Shape)? {
            let fields = tuple(claim, 3).map_err(|_| ReceiveError::Shape)?;
            let id = fields[0].fixed().map_err(|_| ReceiveError::Shape)?;
            let claimed_at = Position::from_value(&fields[1]).map_err(|_| ReceiveError::Shape)?;
            let expires = WallTime(std::time::Duration::from_secs(
                fields[2].uint().map_err(|_| ReceiveError::Shape)?,
            ));
            if reader
                .missing_parents
                .insert(
                    id,
                    MissingParent {
                        claimed_at,
                        expires,
                    },
                )
                .is_some()
            {
                return Err(ReceiveError::Shape);
            }
        }
        for record in sections[0].array().map_err(|_| ReceiveError::Shape)? {
            let fields = tuple(record, 3).map_err(|_| ReceiveError::Shape)?;
            let cert = fields[0].fixed().map_err(|_| ReceiveError::Shape)?;
            let position = Position::from_value(&fields[1]).map_err(|_| ReceiveError::Shape)?;
            let mut branches = EntryBranches::new();
            let rows = fields[2].array().map_err(|_| ReceiveError::Shape)?;
            let mut stream_index = None;
            for row in rows {
                let row = tuple(row, 7).map_err(|_| ReceiveError::Shape)?;
                let content = row[0].fixed().map_err(|_| ReceiveError::Shape)?;
                let entry_id = row[1].fixed().map_err(|_| ReceiveError::Shape)?;
                let body = if row[2] == Value::Null {
                    None
                } else {
                    Some(row[2].fixed().map_err(|_| ReceiveError::Shape)?)
                };
                let (installed, flagged_receipt) =
                    match row[3].uint().map_err(|_| ReceiveError::Shape)? {
                        0 => (false, false),
                        1 => (true, false),
                        2 => (true, true),
                        _ => return Err(ReceiveError::Shape),
                    };
                let index = row[4].fixed().map_err(|_| ReceiveError::Shape)?;
                if stream_index
                    .replace(index)
                    .is_some_and(|previous| previous != index)
                {
                    return Err(ReceiveError::Shape);
                }
                let evidence = BranchEvidence::restore(
                    &row[5],
                    rows.len() > 1,
                    cert,
                    position,
                    content,
                    conversation,
                )?;
                let receipt_until = match row[6] {
                    Value::Null => None,
                    Value::Uint(seconds) if installed => {
                        Some(WallTime(std::time::Duration::from_secs(seconds)))
                    }
                    _ => return Err(ReceiveError::Shape),
                };
                if branches
                    .insert(
                        content,
                        EntryBranch {
                            entry_id,
                            body,
                            installed,
                            flagged_receipt,
                            receipt_until,
                            evidence,
                        },
                    )
                    .is_some()
                {
                    return Err(ReceiveError::Shape);
                }
            }
            let stream_index = stream_index.ok_or(ReceiveError::Shape)?;
            if branches.values().any(|branch| branch.installed)
                && reader.tips.get(&(cert, stream_index)).is_none_or(|tip| {
                    tip.position < position
                        || tip.position == position
                            && !branches.values().any(|branch| {
                                branch.installed && branch.entry_id == tip.last_installed_entry_id
                            })
                })
            {
                return Err(ReceiveError::Shape);
            }
            for branch in branches.values().filter(|branch| branch.installed) {
                reader
                    .installed
                    .entry(branch.entry_id)
                    .or_default()
                    .insert((cert, stream_index, position), ());
            }
            if reader
                .entries
                .insert((cert, stream_index, position), branches)
                .is_some()
            {
                return Err(ReceiveError::Shape);
            }
        }
        Ok(reader)
    }
}

#[cfg(test)]
fn unsigned_fixture_branch() -> SignedBranch {
    SignedBranch {
        certificate: DeviceCert {
            persona_pub: [0; 32],
            device_pub: [0; 32],
            sig: [0; 64],
        },
        bytes: Zeroizing::new(Vec::new()),
    }
}

#[cfg(test)]
fn sign_fixture_branch(entry: &mut VerifiedEntry) {
    use airgraph_crypto::{
        Secret,
        sign::{public_key, sign},
    };
    let signer = Secret::new([7; 32]);
    let certificate =
        crate::identity::mint_device_cert(&Secret::new([8; 32]), public_key(&signer)).unwrap();
    let mut inner = InnerEnvelope {
        conv_id: [9; 32],
        position: entry.position,
        parents: entry.parents.clone(),
        ts: entry.display_timestamp,
        body: entry.body.clone(),
        k_attested: entry.k_attested,
        sender_sig: [0; 64],
    };
    let preimage = encode_inner_secret(&inner, false).unwrap();
    inner.sender_sig = sign(&signer, &preimage);
    entry.author_cert = cert_digest(&certificate).unwrap();
    entry.signed_content = airgraph_crypto::digest::body_hash(&preimage);
    entry.signed = SignedBranch {
        certificate,
        bytes: encode_inner_secret(&inner, true).unwrap(),
    };
}

#[cfg(test)]
fn reference_audit_entry() -> VerifiedEntry {
    VerifiedEntry {
        entry_id: [1; 32],
        signed_content: [2; 32],
        author_cert: [3; 32],
        stream_index: [4; 16],
        position: Position {
            epoch: 10,
            counter: 0,
        },
        parents: vec![],
        display_timestamp: 0,
        k_attested: 4,
        body: EntryBody::content(vec![42]),
        encrypted: vec![],
        signed: unsigned_fixture_branch(),
    }
}

#[test]
fn latest_attestation_follows_the_signed_position() {
    let mut reader = Reader::default();
    let mut entry = reference_audit_entry();
    entry.position.counter = 2;
    entry.k_attested = 9;
    reader.record_attestation(&entry);
    let latest = entry.position;
    entry.position.counter = 1;
    entry.k_attested = 2;
    reader.record_attestation(&entry);
    assert_eq!(
        reader.last_attestations[&(entry.author_cert, entry.stream_index)],
        (latest, 9)
    );
}

#[test]
fn c10_exact_gaps_ignore_duplicates_and_forks_without_regressing_tip() {
    let mut reader = Reader::default();
    let expires = WallTime(std::time::Duration::from_secs(100));
    let body = [9; 32];
    let mut child = reference_audit_entry();
    child.position.counter = 5;
    child.parents = vec![[6; 32], [5; 32]];
    assert_eq!(
        reader.record_received(&child, body, EntryAdmission::Install, expires),
        Installation::New
    );
    assert_eq!(
        reader.missing_parents().collect::<Vec<_>>(),
        [[5; 32], [6; 32]]
    );
    let mut parent = reference_audit_entry();
    parent.entry_id = [5; 32];
    parent.signed_content = [4; 32];
    assert_eq!(
        reader.record_received(&parent, body, EntryAdmission::Install, expires),
        Installation::Older
    );
    let tip = &reader.tips[&(child.author_cert, child.stream_index)];
    assert_eq!(tip.position, child.position);
    assert_eq!(tip.last_installed_entry_id, child.entry_id);
    let mut reader = Reader::restore(&reader.value()).unwrap();
    parent.entry_id = [6; 32];
    assert_eq!(
        reader.record_received(&parent, body, EntryAdmission::Install, expires),
        Installation::Duplicate
    );
    parent.parents = vec![[7; 32]];
    parent.signed_content = [8; 32];
    assert_eq!(
        reader.record_received(&parent, body, EntryAdmission::Install, expires),
        Installation::Fork
    );
    parent.position.counter = 1;
    assert_eq!(
        reader.record_received(&parent, body, EntryAdmission::EvidenceOnly, expires),
        Installation::EvidenceOnly
    );
    assert_eq!(reader.missing_parents().collect::<Vec<_>>(), [[6; 32]]);
}

#[test]
fn c10_tip_links_across_counter_burn_epoch_reset_and_parent_retirement() {
    let mut reader = Reader::default();
    let expires = WallTime(std::time::Duration::from_secs(100));
    let body = [9; 32];
    let mut writer = reference_audit_entry();
    assert_eq!(
        reader.record_received(&writer, body, EntryAdmission::Install, expires),
        Installation::New
    );
    writer.parents = vec![writer.entry_id];
    writer.entry_id = [5; 32];
    writer.position.counter = 3;
    assert_eq!(
        reader.record_received(&writer, body, EntryAdmission::Install, expires),
        Installation::New
    );
    assert!(reader.missing_parents().next().is_none());

    reader.erase_before(writer.position.epoch + 1);
    let mut reader = Reader::restore(&reader.value()).unwrap();
    writer.parents = vec![writer.entry_id];
    writer.entry_id = [6; 32];
    writer.position.epoch += 1;
    writer.position.counter = 0;
    assert_eq!(
        reader.record_received(&writer, body, EntryAdmission::Install, expires),
        Installation::New
    );
    assert!(reader.missing_parents().next().is_none());
}

#[test]
fn c10_parent_claims_retire_at_wall_or_recovery_cut() {
    let mut reader = Reader::default();
    let at = |seconds| WallTime(std::time::Duration::from_secs(seconds));
    let body = [9; 32];
    let mut child = reference_audit_entry();
    child.parents = vec![[5; 32]];
    reader.record_received(&child, body, EntryAdmission::Install, at(100));
    child.position.counter = 1;
    child.entry_id = [6; 32];
    reader.record_received(&child, body, EntryAdmission::Install, at(120));
    child.position.epoch += 1;
    child.position.counter = 0;
    child.entry_id = [7; 32];
    child.parents = vec![[8; 32]];
    reader.record_received(&child, body, EntryAdmission::Install, at(110));
    let mut reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(reader.next_expiry(), Some(at(110)));
    assert!(!reader.expire_missing_parents(Some(at(109)), None));
    assert!(reader.expire_missing_parents(Some(at(110)), None));
    assert_eq!(reader.next_expiry(), Some(at(120)));
    assert!(reader.expire_missing_parents(None, Some(child.position.epoch)));
    assert_eq!(reader.next_expiry(), None);
    assert!(reader.missing_parents().next().is_none());
}

#[cfg(test)]
pub(crate) fn seed_expiry_receipt(
    reader: &mut Reader,
    position: Position,
    expiry: WallTime,
) -> [u8; 32] {
    let mut entry = reference_audit_entry();
    entry.position = position;
    assert_eq!(reader.record_verified(&entry), Installation::New);
    reader.open_original_receipt(&entry, expiry);
    entry.entry_id
}

#[test]
fn reference_only_audit_counts_ordinary_positions_after_restore() {
    let mut reader = Reader::default();
    let mut entry = reference_audit_entry();
    assert_eq!(
        reader.record_verified_body(&entry, Some([5; 32]), EntryAdmission::Install),
        Installation::New
    );
    entry.position.counter += 1;
    entry.entry_id = [6; 32];
    entry.signed_content = [7; 32];
    assert_eq!(
        reader.record_verified_body(&entry, Some([8; 32]), EntryAdmission::Install),
        Installation::New
    );
    let reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(reader.audit_reference_only_evidence(), Ok(2));
}

#[test]
fn reference_only_audit_rejects_an_empty_reader() {
    assert_eq!(
        Reader::default().audit_reference_only_evidence(),
        Err(ReferenceOnlyEvidenceError::EmptyReader)
    );
}

#[test]
fn reference_only_audit_rejects_an_empty_position() {
    let mut reader = Reader::default();
    reader.entries.insert(
        reference_audit_entry().stream_position(),
        EntryBranches::new(),
    );
    assert_eq!(
        reader.audit_reference_only_evidence(),
        Err(ReferenceOnlyEvidenceError::EmptyPosition)
    );
}

#[test]
fn reference_only_audit_rejects_a_fork() {
    let mut reader = Reader::default();
    let mut entry = reference_audit_entry();
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, Some([5; 32]), EntryAdmission::Install),
        Installation::New
    );
    entry.entry_id = [6; 32];
    entry.display_timestamp += 1;
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, Some([8; 32]), EntryAdmission::Install),
        Installation::Fork
    );
    let reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(
        reader.audit_reference_only_evidence(),
        Err(ReferenceOnlyEvidenceError::Fork)
    );
}

#[test]
fn reference_only_audit_rejects_a_missing_body_reference() {
    let mut reader = Reader::default();
    assert_eq!(
        reader.record_verified(&reference_audit_entry()),
        Installation::New
    );
    let reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(
        reader.audit_reference_only_evidence(),
        Err(ReferenceOnlyEvidenceError::MissingBodyReference)
    );
}

#[test]
fn reference_only_audit_rejects_retained_derived_evidence() {
    let mut reader = Reader::default();
    let mut entry = reference_audit_entry();
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, Some([5; 32]), EntryAdmission::Install),
        Installation::New
    );
    let position = entry.stream_position();
    for evidence in [
        BranchEvidence::Missing,
        BranchEvidence::Readable(Box::new(entry.signed)),
    ] {
        reader
            .entries
            .get_mut(&position)
            .unwrap()
            .get_mut(&entry.signed_content)
            .unwrap()
            .evidence = evidence;
        assert_eq!(
            reader.audit_reference_only_evidence(),
            Err(ReferenceOnlyEvidenceError::RetainedDerivedEvidence)
        );
    }
}

#[test]
fn reader_evidence_levels_off_and_never_persists_entry_bodies() {
    let mut reader = Reader::default();
    let mut steady = Vec::new();
    let body = vec![0xff; 1024];
    for epoch in 100..200u64 {
        for counter in 0..100u64 {
            let id = hash_raw(&[epoch.to_be_bytes(), counter.to_be_bytes()].concat());
            let entry = VerifiedEntry {
                entry_id: id,
                signed_content: [42; 32],
                author_cert: [1; 32],
                stream_index: [4; 16],
                position: Position { epoch, counter },
                parents: vec![],
                display_timestamp: 0,
                k_attested: 4,
                body: EntryBody::content(Vec::new()),
                encrypted: body.clone(),
                signed: unsigned_fixture_branch(),
            };
            assert_eq!(reader.record_verified(&entry), Installation::New);
        }
        reader.erase_before(epoch - 3);
        let value = reader.value();
        let encoded = airgraph_wire::codec::encode_canonical(&value);
        assert!(!encoded.windows(body.len()).any(|w| w == body));
        if epoch > 105 {
            assert_eq!(reader.entries.len(), 400);
            steady.push(encoded.len());
        }
        reader = Reader::restore(&value).unwrap();
    }
    assert!(steady.iter().all(|n| *n == steady[0]));
}

#[test]
fn fork_bodies_are_referenced_beyond_the_ordinary_evidence_window() {
    let mut reader = Reader::default();
    let mut entry = VerifiedEntry {
        entry_id: [1; 32],
        signed_content: [1; 32],
        author_cert: [9; 32],
        stream_index: [4; 16],
        position: Position {
            epoch: 10,
            counter: 0,
        },
        parents: Vec::new(),
        display_timestamp: 0,
        k_attested: 4,
        body: EntryBody::content(Vec::new()),
        encrypted: Vec::new(),
        signed: unsigned_fixture_branch(),
    };
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, Some([10; 32]), EntryAdmission::Install),
        Installation::New
    );
    assert!(reader.is_original_unforked_receipt(&entry));
    entry.entry_id = [3; 32];
    assert_eq!(
        reader.record_verified_body(&entry, Some([30; 32]), EntryAdmission::Install),
        Installation::Duplicate
    );
    assert!(!reader.is_original_unforked_receipt(&entry));
    assert_eq!(reader.all_fork_bodies().count(), 0);
    entry.entry_id = [2; 32];
    entry.display_timestamp = 1;
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, Some([20; 32]), EntryAdmission::Install),
        Installation::Fork
    );
    let mut restored = Reader::restore(&reader.value()).unwrap();
    assert!(!restored.is_original_unforked_receipt(&entry));
    restored.erase_before(11);
    let mut bodies = restored.all_fork_bodies().collect::<Vec<_>>();
    bodies.sort_unstable();
    assert_eq!(bodies, vec![[10; 32], [20; 32]]);
}

#[test]
fn receipt_flag_survives_restore_without_relabeling_earlier_receipts() {
    let mut reader = Reader::default();
    let mut entry = VerifiedEntry {
        entry_id: [1; 32],
        signed_content: [1; 32],
        author_cert: [9; 32],
        stream_index: [4; 16],
        position: Position {
            epoch: 10,
            counter: 0,
        },
        parents: vec![],
        display_timestamp: 0,
        k_attested: 4,
        body: EntryBody::content(Vec::new()),
        encrypted: vec![],
        signed: unsigned_fixture_branch(),
    };
    reader.record_verified(&entry);
    assert!(!reader.receipt_flag(&entry, false));
    entry.position.counter += 1;
    reader.record_verified(&entry);
    assert!(reader.receipt_flag(&entry, true));
    let mut reader = Reader::restore(&reader.value()).unwrap();
    assert!(reader.receipt_flag(&entry, false));
    entry.position.counter -= 1;
    assert!(!reader.receipt_flag(&entry, false));
}

#[test]
fn evidence_only_can_prove_a_fork_but_cannot_install_or_be_reoffered() {
    let mut reader = Reader::default();
    let mut entry = VerifiedEntry {
        entry_id: [1; 32],
        signed_content: [1; 32],
        author_cert: [9; 32],
        stream_index: [4; 16],
        position: Position {
            epoch: 10,
            counter: 3,
        },
        parents: vec![],
        display_timestamp: 0,
        k_attested: 4,
        body: EntryBody::content(Vec::new()),
        encrypted: vec![],
        signed: unsigned_fixture_branch(),
    };
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, None, EntryAdmission::EvidenceOnly),
        Installation::EvidenceOnly
    );
    let mut reader = Reader::restore(&reader.value()).unwrap();
    assert!(reader.tips.is_empty());
    assert_eq!(
        reader.audit_entry_ids().collect::<Vec<_>>(),
        [(entry.entry_id, false)]
    );
    assert!(!reader.is_original_unforked_receipt(&entry));
    // A separately admissible piece may carry the same signed entry later.
    assert_eq!(reader.record_verified(&entry), Installation::New);
    assert_eq!(
        reader.audit_entry_ids().collect::<Vec<_>>(),
        [(entry.entry_id, true)]
    );
    assert_eq!(
        reader.undisputed_head(entry.author_cert, entry.stream_index, |_| true),
        Some((entry.position, entry.entry_id))
    );
    assert_eq!(
        reader.undisputed_head(entry.author_cert, [5; 16], |_| true),
        None
    );
    entry.position.counter += 1;
    assert_eq!(
        reader.record_verified_body(&entry, None, EntryAdmission::EvidenceOnly),
        Installation::EvidenceOnly
    );
    entry.display_timestamp = 1;
    sign_fixture_branch(&mut entry);
    assert_eq!(
        reader.record_verified_body(&entry, None, EntryAdmission::EvidenceOnly),
        Installation::Fork
    );
    let reader = Reader::restore(&reader.value()).unwrap();
    assert_eq!(
        reader.tips[&(entry.author_cert, entry.stream_index)]
            .position
            .counter,
        3
    );
    assert_eq!(reader.entry_forks(), 1);
}

pub struct OpenedPiece {
    pub conv_id: [u8; 32],
    pub cert: [u8; 32],
    pub signer: [u8; 32],
    pub piece: Piece,
    pub epoch: u64,
    pub entries: Vec<VerifiedEntry>,
}

pub(crate) struct AuthenticatedPiece {
    pub(crate) cert: [u8; 32],
    certificate: DeviceCert,
    device_key: CheckedVerifyingKey,
    pub(crate) piece: Piece,
    pub(crate) epoch: u64,
}

pub(crate) enum BodyProbe {
    NoSeal,
    Rejected,
    Authenticated(Box<AuthenticatedPiece>),
    Ready(ProcessScanner),
}

struct OpenContext {
    authenticated: Arc<AuthenticatedPiece>,
    stream_index: [u8; 16],
    writer_generation: u64,
    conv: [u8; 32],
    tip: crate::stream::Tip,
    encrypted: Arc<[Option<Vec<u8>>]>,
}

/// A work cursor is not a protocol counter ceiling. Each encrypted entry has
/// its own cursor, so batching cannot strand an entry in an earlier slice.
struct EntryTrials {
    context: OpenContext,
    next: Vec<Option<u64>>,
    turn: usize,
    last_counter: u64,
}

impl EntryTrials {
    fn new(context: OpenContext) -> Self {
        let next = context
            .encrypted
            .iter()
            .map(|slot| slot.as_ref().map(|_| 0))
            .collect();
        Self {
            context,
            next,
            turn: 0,
            last_counter: u64::MAX,
        }
    }

    fn trial(
        &mut self,
        budget: &mut u64,
    ) -> Option<(usize, Result<Option<VerifiedEntry>, ReceiveError>)> {
        if *budget == 0 {
            return None;
        }
        let count = self.next.len();
        let selected = (0..count)
            .map(|offset| (self.turn + offset) % count)
            .find(|&index| self.next[index].is_some())?;
        self.turn = (selected + 1) % count;
        Some((selected, self.trial_slot(selected, budget)))
    }

    fn trial_slot(
        &mut self,
        selected: usize,
        budget: &mut u64,
    ) -> Result<Option<VerifiedEntry>, ReceiveError> {
        let counter = self.next[selected].expect("selected active counter");
        *budget -= 1;
        let encrypted = self.context.encrypted[selected]
            .as_deref()
            .expect("selected encrypted slot");
        let result = open_inner(&self.context, counter, encrypted);
        self.next[selected] = if matches!(result, Ok(None)) {
            counter
                .checked_add(1)
                .filter(|&next| next <= self.last_counter)
        } else {
            None
        };
        result
    }
}

/// Whole-piece verification for own-history and other strict callers.
pub struct EntryScanner {
    trials: EntryTrials,
    ready: Vec<Option<VerifiedEntry>>,
    finished: bool,
}

impl EntryScanner {
    pub fn conv_id(&self) -> [u8; 32] {
        self.trials.context.conv
    }

    pub fn epoch(&self) -> u64 {
        self.authenticated().epoch
    }
    pub fn authenticated_piece(&self) -> ([u8; 32], &Piece) {
        (self.authenticated().cert, &self.authenticated().piece)
    }
    pub(crate) fn authenticated_signer(&self) -> [u8; 32] {
        self.authenticated().signer()
    }
    fn authenticated(&self) -> &AuthenticatedPiece {
        &self.trials.context.authenticated
    }
    pub fn new(
        knowledge: &Knowledge,
        boxed: &VerifiedBox,
        epochs: &[u64],
        maximum_derive: u64,
    ) -> Result<Self, ReceiveError> {
        let frame = boxed.checked_frame().map_err(|_| ReceiveError::Outer)?;
        let context = open_context(knowledge, &frame, |_| epochs, maximum_derive)?
            .ok_or(ReceiveError::Seal)?;
        Ok(Self::from_context(context))
    }

    /// PROCESS only. Only `NoSeal` conclusively rules out the held scope.
    /// A verified piece is independent of whether it can stage inner work.
    pub(crate) fn probe_placement(
        knowledge: &Knowledge,
        frame: &CheckedFrame,
        placement: Shelf,
        epochs: &[u64],
        maximum_derive: u64,
    ) -> BodyProbe {
        let Ok(candidates) = seal_candidates(placement, knowledge, epochs) else {
            return BodyProbe::Rejected;
        };
        let (piece, row) = match authenticate_piece(knowledge, frame, |row| {
            candidates.get(&row).map_or(&[], Vec::as_slice)
        }) {
            Ok(Some(authenticated)) => authenticated,
            Ok(None) => return BodyProbe::NoSeal,
            Err(_) => return BodyProbe::Rejected,
        };
        match piece.entry_material(row, maximum_derive) {
            Ok(material) => BodyProbe::Ready(ProcessScanner::from_context(
                piece.into_context(knowledge, row, material),
            )),
            Err(_) => BodyProbe::Authenticated(Box::new(piece)),
        }
    }

    pub(crate) fn probe_row(
        knowledge: &Knowledge,
        cert: [u8; 32],
        stream: [u8; 16],
        frame: &CheckedFrame,
        epochs: &[u64],
        maximum_derive: u64,
    ) -> Result<Option<Self>, ReceiveError> {
        let Some(row) = knowledge
            .row(&cert)
            .filter(|row| row.current_writer() && row.stream_index == stream)
        else {
            return Ok(None);
        };
        // Unlike open_context, the scoped probe historically checked only the
        // device signature after a matching seal. Do not admit public row edits.
        let device_key = knowledge.admitted_device_key(&row.cert);
        for &epoch in epochs {
            if let Some(context) = open_stream_piece(
                knowledge,
                row,
                device_key,
                cert,
                epoch,
                maximum_derive,
                frame,
            )? {
                return Ok(Some(Self::from_context(context)));
            }
        }
        Ok(None)
    }

    fn from_context(context: OpenContext) -> Self {
        let count = context.encrypted.len();
        Self {
            trials: EntryTrials::new(context),
            ready: (0..count).map(|_| None).collect(),
            finished: false,
        }
    }
    /// An image-owned range bounds every slot, regardless of its array index.
    pub(crate) fn open_own_commit_at(
        mut self,
        first: u64,
        count: u64,
    ) -> Result<OpenedPiece, ReceiveError> {
        if count == 0 || self.trials.next.len() as u64 != count {
            return Err(ReceiveError::Shape);
        }
        self.trials.last_counter = first.checked_add(count - 1).ok_or(ReceiveError::Position)?;
        self.trials.next.fill(Some(first));
        let budget = count.checked_mul(count).ok_or(ReceiveError::Shape)?;
        self.advance(budget)?.ok_or(ReceiveError::Unopenable)
    }

    /// At most budget actual message-key trials, across the whole piece. All
    /// staged plaintext is zeroizing and caller bounds this scanner by box TTL.
    pub fn advance(&mut self, mut budget: u64) -> Result<Option<OpenedPiece>, ReceiveError> {
        if self.finished {
            return Err(ReceiveError::Position);
        }
        while let Some((selected, result)) = self.trials.trial(&mut budget) {
            if let Some(entry) = result? {
                self.ready[selected] = Some(entry);
            }
        }
        if !self.ready.iter().all(Option::is_some) {
            if budget != 0 {
                return Err(ReceiveError::Unopenable);
            }
            return Ok(None);
        }
        let mut entries: Vec<_> = self
            .ready
            .iter_mut()
            .map(|entry| entry.take().expect("complete entries"))
            .collect();
        validate_batch(&mut entries)?;
        self.finished = true;
        Ok(Some(OpenedPiece {
            conv_id: self.conv_id(),
            cert: self.authenticated().cert,
            signer: self.authenticated_signer(),
            piece: self.authenticated().piece.clone(),
            epoch: self.epoch(),
            entries,
        }))
    }
}

pub(crate) struct ProcessScanner {
    trials: EntryTrials,
    unresolved: usize,
    positions: Vec<Position>,
}

impl ProcessScanner {
    fn from_context(context: OpenContext) -> Self {
        let unresolved = context
            .encrypted
            .iter()
            .filter(|slot| slot.is_some())
            .count();
        Self {
            trials: EntryTrials::new(context),
            unresolved,
            positions: Vec::new(),
        }
    }

    pub(crate) fn conv_id(&self) -> [u8; 32] {
        self.trials.context.conv
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.authenticated().epoch
    }

    pub(crate) fn stream(&self) -> [u8; 16] {
        self.trials.context.stream_index
    }

    pub(crate) fn authenticated(&self) -> &AuthenticatedPiece {
        &self.trials.context.authenticated
    }

    pub(crate) fn next_positions(&self) -> impl Iterator<Item = (Position, usize)> + '_ {
        self.trials
            .next
            .iter()
            .enumerate()
            .filter_map(|(slot, _)| Some((self.next_position(slot)?, slot)))
    }

    pub(crate) fn next_position(&self, slot: usize) -> Option<Position> {
        self.trials.next[slot].map(|counter| Position {
            epoch: self.epoch(),
            counter,
        })
    }

    pub(crate) fn trial_slot(&mut self, slot: usize, budget: &mut u64) -> Option<VerifiedEntry> {
        let entry = self.trials.trial_slot(slot, budget).ok().flatten();
        if self.trials.next[slot].is_none() {
            self.unresolved -= 1;
        }
        if let Some(entry) = &entry {
            self.positions.push(entry.position);
        }
        if self.finished() {
            self.positions.sort_unstable();
        }
        entry
    }

    pub(crate) fn finished(&self) -> bool {
        self.unresolved == 0
    }

    // Garbage has no signed position. It can finish its slot, but cannot
    // supply coverage or make a proved duplicate or too-wide span consecutive.
    pub(crate) fn completed_positions(&self) -> Option<(&[Position], bool)> {
        let positions = self.positions.as_slice();
        let first = positions.first()?;
        let last = positions.last()?;
        let slots = self.trials.next.len();
        (self.finished()
            && first.epoch == last.epoch
            && last.counter - first.counter < slots as u64
            && positions.windows(2).all(|pair| pair[0] < pair[1]))
        .then_some((positions, positions.len() == slots))
    }
}

/// Counters are a bounded WORK SLICE, not a protocol maximum. Callers can resume
/// with the next range on Unopenable; silence or work exhaustion grants nothing.
pub fn verify_open_entry(
    knowledge: &Knowledge,
    boxed: &VerifiedBox,
    epochs: &[u64],
    counters: Range<u64>,
    maximum_derive: u64,
) -> Result<OpenedPiece, ReceiveError> {
    let frame = boxed.checked_frame().map_err(|_| ReceiveError::Outer)?;
    let context =
        open_context(knowledge, &frame, |_| epochs, maximum_derive)?.ok_or(ReceiveError::Seal)?;
    let mut entries = Vec::new();
    for encrypted in context.encrypted.iter() {
        let encrypted = encrypted.as_deref().expect("strict encrypted slot");
        let mut found = None;
        for counter in counters.clone() {
            if let Some(entry) = open_inner(&context, counter, encrypted)? {
                found = Some(entry);
                break;
            }
        }
        entries.push(found.ok_or(ReceiveError::Unopenable)?);
    }
    validate_batch(&mut entries)?;
    let authenticated = Arc::into_inner(context.authenticated).expect("unshared strict receive");
    Ok(OpenedPiece {
        conv_id: context.conv,
        cert: authenticated.cert,
        signer: authenticated.signer(),
        piece: authenticated.piece,
        epoch: authenticated.epoch,
        entries,
    })
}

/// Candidate epochs keyed by the held writer's row index. Keep all matches at
/// the box's write depth, in the caller's eligible epoch order for each row.
fn seal_candidates(
    placement: Shelf,
    knowledge: &Knowledge,
    epochs: &[u64],
) -> Result<BTreeMap<usize, Vec<u64>>, ReceiveError> {
    let mut candidates = BTreeMap::<_, Vec<_>>::new();
    for (index, row) in knowledge.writers.iter().enumerate() {
        if !row.current_writer() {
            continue;
        }
        for &epoch in epochs {
            let stamp = stream_shelf(
                &knowledge.secret,
                &row.stream_index,
                epoch,
                placement.depth(),
            )
            .map_err(|_| ReceiveError::Seal)?;
            if stamp == placement {
                candidates.entry(index).or_default().push(epoch);
            }
        }
    }
    Ok(candidates)
}

#[test]
fn p3_seal_candidates_keeps_each_matching_writer_and_epoch_in_order() {
    use crate::clock::FamilyClock;
    use crate::identity::mint_device_cert;
    use crate::stream::Tip;
    use airgraph_crypto::{Secret, sign::public_key};
    use airgraph_wire::schema::Card;

    let rows = [10, 20].map(|n| {
        let cert =
            mint_device_cert(&Secret::new([n; 32]), public_key(&Secret::new([n + 1; 32]))).unwrap();
        WriterRow {
            card: Card {
                persona_pub: cert.persona_pub,
                h_next: [n; 32],
                pq_fp: [n; 32],
            },
            generation: 1,
            cert,
            stream_index: [n; 16],
            status: 0,
            tip: Some(Tip {
                epoch: 0,
                chain: Secret::new([n; 32]),
            }),
        }
    });
    let mut knowledge = Knowledge::established(
        [3; 32],
        Secret::new([3; 32]),
        FamilyClock::new(2, 2, 8192).unwrap(),
        rows,
    )
    .unwrap();
    let paid = stream_shelf(&knowledge.secret, &[10; 16], 0, 5).unwrap();
    assert_eq!(
        seal_candidates(paid, &knowledge, &[1, 0]).unwrap(),
        BTreeMap::from([(0, vec![0])])
    );
    assert!(seal_candidates(paid, &knowledge, &[1]).unwrap().is_empty());
    let colliding = Shelf::cut(0, paid.key()).unwrap();
    assert_eq!(
        seal_candidates(colliding, &knowledge, &[1, 0]).unwrap(),
        BTreeMap::from([(0, vec![1, 0]), (1, vec![1, 0])])
    );
    knowledge.writers[0].status = 2;
    assert_eq!(
        seal_candidates(colliding, &knowledge, &[1, 0]).unwrap(),
        BTreeMap::from([(1, vec![1, 0])])
    );
}

fn open_context<'a>(
    knowledge: &Knowledge,
    frame: &CheckedFrame,
    epochs_for: impl Fn(usize) -> &'a [u64],
    maximum_derive: u64,
) -> Result<Option<OpenContext>, ReceiveError> {
    authenticate_piece(knowledge, frame, epochs_for)?
        .map(|(piece, row)| piece.open_context(knowledge, row, maximum_derive))
        .transpose()
}

fn authenticate_piece<'a, 'b>(
    knowledge: &'a Knowledge,
    frame: &CheckedFrame,
    epochs_for: impl Fn(usize) -> &'b [u64],
) -> Result<Option<(AuthenticatedPiece, &'a WriterRow)>, ReceiveError> {
    for (index, row) in knowledge.writers.iter().enumerate() {
        if !row.current_writer() {
            continue;
        }
        let device_key = knowledge
            .verify_device_key(&row.cert)
            .map_err(|_| ReceiveError::Certificate)?;
        let cert = cert_digest(&row.cert).map_err(|_| ReceiveError::Certificate)?;
        for &epoch in epochs_for(index) {
            if let Some(piece) = authenticate_stream_piece(
                &knowledge.secret,
                row,
                Some(device_key),
                cert,
                epoch,
                frame,
            )? {
                return Ok(Some((piece, row)));
            }
        }
    }
    Ok(None)
}

fn open_stream_piece(
    knowledge: &Knowledge,
    row: &WriterRow,
    device_key: Option<CheckedVerifyingKey>,
    cert: [u8; 32],
    epoch: u64,
    maximum_derive: u64,
    frame: &CheckedFrame,
) -> Result<Option<OpenContext>, ReceiveError> {
    authenticate_stream_piece(&knowledge.secret, row, device_key, cert, epoch, frame)?
        .map(|piece| piece.open_context(knowledge, row, maximum_derive))
        .transpose()
}

fn authenticate_stream_piece(
    secret: &airgraph_crypto::Secret<32>,
    row: &WriterRow,
    device_key: Option<CheckedVerifyingKey>,
    cert: [u8; 32],
    epoch: u64,
    frame: &CheckedFrame,
) -> Result<Option<AuthenticatedPiece>, ReceiveError> {
    #[cfg(test)]
    crate::tenant::verify_box_work::record(|work| work.seals += 1);
    let key = stream_seal(secret, &row.stream_index, epoch).map_err(|_| ReceiveError::Seal)?;
    let Ok(plaintext) = aead_open(&key, &[], frame.wire_piece()) else {
        return Ok(None);
    };
    let piece = Piece::decode(plaintext.as_slice()).map_err(|_| ReceiveError::Shape)?;
    let preimage = piece.signed_preimage().map_err(|_| ReceiveError::Shape)?;
    let device_key = match device_key {
        Some(key) => key,
        None => check_device_signing_key(&row.cert.device_pub)
            .map_err(|_| ReceiveError::PieceSignature)?,
    };
    device_key
        .verify_strict(&preimage, &piece.piece_sig)
        .map_err(|_| ReceiveError::PieceSignature)?;
    if piece.frag.kind != 0 || piece.frag.count != 1 || piece.frag.index != 0 {
        return Err(ReceiveError::Shape);
    }
    Ok(Some(AuthenticatedPiece {
        cert,
        certificate: row.cert,
        device_key,
        piece,
        epoch,
    }))
}

struct EntryMaterial {
    tip: crate::stream::Tip,
    encrypted: Vec<Option<Vec<u8>>>,
}

impl AuthenticatedPiece {
    pub(crate) fn signer(&self) -> [u8; 32] {
        self.certificate.device_pub
    }

    fn entry_material(
        &self,
        row: &WriterRow,
        maximum_derive: u64,
    ) -> Result<EntryMaterial, ReceiveError> {
        let encrypted = self.encrypted_slots()?;
        let tip = row
            .tip
            .as_ref()
            .ok_or(ReceiveError::Unopenable)?
            .advance(self.epoch, maximum_derive)
            .map_err(|_| ReceiveError::Unopenable)?;
        Ok(EntryMaterial { tip, encrypted })
    }

    fn encrypted_slots(&self) -> Result<Vec<Option<Vec<u8>>>, ReceiveError> {
        let payload = decode_strict(&self.piece.payload).map_err(|_| ReceiveError::Shape)?;
        let fields = tuple(&payload, 2).map_err(|_| ReceiveError::Shape)?;
        if fields[0].uint().map_err(|_| ReceiveError::Shape)? != u64::from(TYPE_ENTRIES) {
            return Err(ReceiveError::Shape);
        }
        let encrypted = fields[1]
            .array()
            .map_err(|_| ReceiveError::Shape)?
            .iter()
            .map(|entry| entry.bytes().ok().map(<[u8]>::to_vec))
            .collect::<Vec<_>>();
        if encrypted.is_empty() {
            return Err(ReceiveError::Shape);
        }
        Ok(encrypted)
    }

    fn open_context(
        self,
        knowledge: &Knowledge,
        row: &WriterRow,
        maximum_derive: u64,
    ) -> Result<OpenContext, ReceiveError> {
        let material = self.entry_material(row, maximum_derive)?;
        if material.encrypted.iter().any(Option::is_none) {
            return Err(ReceiveError::Shape);
        }
        Ok(self.into_context(knowledge, row, material))
    }

    fn into_context(
        self,
        knowledge: &Knowledge,
        row: &WriterRow,
        material: EntryMaterial,
    ) -> OpenContext {
        OpenContext {
            authenticated: Arc::new(self),
            stream_index: row.stream_index,
            writer_generation: row.generation,
            conv: knowledge.conv_id,
            tip: material.tip,
            encrypted: material.encrypted.into(),
        }
    }
}

/// A checked B ENTRIES piece shared by all starting-epoch hypotheses.
pub(crate) struct WitnessPiece {
    authenticated: Arc<AuthenticatedPiece>,
    encrypted: Arc<[Option<Vec<u8>>]>,
}

impl WitnessPiece {
    pub(crate) fn authenticate(
        secret: &airgraph_crypto::Secret<32>,
        row: &WriterRow,
        epoch: u64,
        frame: &CheckedFrame,
    ) -> Result<Option<Self>, ReceiveError> {
        let cert = cert_digest(&row.cert).map_err(|_| ReceiveError::Certificate)?;
        let Some(authenticated) = authenticate_stream_piece(secret, row, None, cert, epoch, frame)?
        else {
            return Ok(None);
        };
        let encrypted = authenticated.encrypted_slots()?;
        Ok(Some(Self {
            authenticated: Arc::new(authenticated),
            encrypted: encrypted.into(),
        }))
    }

    pub(crate) fn piece_id(&self) -> crate::piece_history::PieceId {
        crate::piece_history::PieceId::of(self.authenticated.signer(), &self.authenticated.piece)
    }

    pub(crate) fn trials(
        &self,
        conv: [u8; 32],
        row: &WriterRow,
        tip: crate::stream::Tip,
    ) -> WitnessTrials {
        debug_assert_eq!(tip.epoch, self.authenticated.epoch);
        WitnessTrials(EntryTrials::new(OpenContext {
            authenticated: Arc::clone(&self.authenticated),
            stream_index: row.stream_index,
            writer_generation: row.generation,
            conv,
            tip,
            encrypted: Arc::clone(&self.encrypted),
        }))
    }
}

pub(crate) struct WitnessTrials(EntryTrials);

impl WitnessTrials {
    pub(crate) fn advance(
        &mut self,
        budget: &mut u64,
        eligible: impl Fn(&VerifiedEntry) -> bool,
    ) -> Option<crate::opening::OpeningEntry> {
        while let Some((_, result)) = self.0.trial(budget) {
            if let Ok(Some(entry)) = result
                && eligible(&entry)
            {
                return Some(crate::opening::OpeningEntry {
                    position: entry.position,
                    entry_id: entry.entry_id,
                });
            }
        }
        None
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.0.next.iter().all(Option::is_none)
    }
}

#[test]
fn witness_checks_inner_scope_and_resumes_one_member_without_waiting_for_its_siblings() {
    use crate::identity::mint_device_cert;
    use crate::stream::Tip;
    use airgraph_crypto::Secret;
    use airgraph_crypto::aead::aead_seal;
    use airgraph_crypto::sign::{public_key, sign};
    use airgraph_wire::schema::{Card, FragHeader};

    let device = Secret::new([11; 32]);
    let certificate = mint_device_cert(&Secret::new([10; 32]), public_key(&device)).unwrap();
    let cert = cert_digest(&certificate).unwrap();
    let row = WriterRow {
        card: Card {
            persona_pub: certificate.persona_pub,
            h_next: [0; 32],
            pq_fp: [0; 32],
        },
        generation: 1,
        cert: certificate,
        stream_index: [9; 16],
        status: 0,
        tip: None,
    };
    let conv = [17; 32];
    let tip = Tip {
        epoch: 4,
        chain: Secret::new([29; 32]),
    };
    let encrypted = |conv_id, signed_counter, nonce: u8, counter, signer| {
        let mut inner = InnerEnvelope {
            conv_id,
            position: Position {
                epoch: 4,
                counter: signed_counter,
            },
            parents: vec![[21; 32]],
            ts: 0,
            body: EntryBody::content(b"witness".to_vec()),
            k_attested: 4,
            sender_sig: [0; 64],
        };
        inner.sender_sig = sign(signer, &encode_inner_secret(&inner, false).unwrap());
        aead_seal(
            &tip.message_key(counter).unwrap(),
            &[nonce; 24],
            &[],
            &encode_inner_secret(&inner, true).unwrap(),
        )
        .unwrap()
    };
    let valid = encrypted(conv, 3, 4, 3, &device);
    let expected = crate::opening::OpeningEntry {
        position: Position {
            epoch: 4,
            counter: 3,
        },
        entry_id: hash_raw(&valid),
    };
    let piece = WitnessPiece {
        authenticated: Arc::new(AuthenticatedPiece {
            cert,
            certificate,
            device_key: check_device_signing_key(&certificate.device_pub).unwrap(),
            piece: Piece {
                frag: FragHeader {
                    kind: 0,
                    blob_ref: [0; 32],
                    index: 0,
                    count: 1,
                },
                payload: Vec::new(),
                piece_sig: [0; 64],
            },
            epoch: 4,
        }),
        encrypted: vec![
            Some(encrypted([19; 32], 0, 1, 0, &device)),
            Some(encrypted(conv, 1, 2, 0, &device)),
            Some(encrypted(conv, 0, 3, 0, &Secret::new([12; 32]))),
            Some(vec![1, 2, 3]),
            Some(valid),
        ]
        .into(),
    };
    let mut trials = piece.trials(conv, &row, tip);
    for _ in 0..10 {
        assert!(trials.advance(&mut 1, |_| true).is_none());
    }
    assert_eq!(trials.advance(&mut 1, |_| true), Some(expected));
    assert!(!trials.exhausted());
}

fn recover_signed_branch(
    knowledge: &Knowledge,
    row: &WriterRow,
    (cert, _, position): EntryPosition,
    maximum_derive: u64,
    frame: &CheckedFrame,
    entry_id: [u8; 32],
    signed_content: [u8; 32],
) -> Result<SignedBranch, ReceiveError> {
    let key = knowledge
        .verify_device_key(&row.cert)
        .map_err(|_| ReceiveError::Certificate)?;
    let context = open_stream_piece(
        knowledge,
        row,
        Some(key),
        cert,
        position.epoch,
        maximum_derive,
        frame,
    )?
    .ok_or(ReceiveError::Seal)?;
    open_receipt_member(&context, position, entry_id, signed_content).map(|entry| entry.signed)
}

/// Reopen original members at known authenticated positions, not via PROCESS.
/// The caller has already checked the exact body reference, dispute, ACK and TTL.
pub(crate) fn reopen_receipts(
    knowledge: &Knowledge,
    frame: &CheckedFrame,
    cert: [u8; 32],
    stream: [u8; 16],
    epoch: u64,
    maximum_derive: u64,
    members: &[ReceiptMember],
) -> Result<Vec<(VerifiedEntry, bool)>, ReceiveError> {
    let row = knowledge
        .row(&cert)
        .filter(|row| row.current_writer() && row.stream_index == stream)
        .ok_or(ReceiveError::Certificate)?;
    let key = knowledge
        .verify_device_key(&row.cert)
        .map_err(|_| ReceiveError::Certificate)?;
    let context = open_stream_piece(
        knowledge,
        row,
        Some(key),
        cert,
        epoch,
        maximum_derive,
        frame,
    )?
    .ok_or(ReceiveError::Seal)?;
    Ok(members
        .iter()
        .filter_map(|member| {
            open_receipt_member(
                &context,
                member.position,
                member.entry_id,
                member.signed_content,
            )
            .ok()
            .map(|entry| (entry, member.flagged))
        })
        .collect())
}

fn open_receipt_member(
    context: &OpenContext,
    position: Position,
    entry_id: [u8; 32],
    signed_content: [u8; 32],
) -> Result<VerifiedEntry, ReceiveError> {
    // Locate by original ciphertext identity and derive only its known key.
    let encrypted = context
        .encrypted
        .iter()
        .filter_map(|slot| slot.as_deref())
        .find(|bytes| hash_raw(bytes) == entry_id)
        .ok_or(ReceiveError::Unopenable)?;
    let entry =
        open_inner(context, position.counter, encrypted)?.ok_or(ReceiveError::Unopenable)?;
    if entry.position != position || entry.signed_content != signed_content {
        return Err(ReceiveError::InnerSignature);
    }
    Ok(entry)
}

fn verify_inner(
    inner: &InnerEnvelope,
    device_key: &CheckedVerifyingKey,
    conversation: [u8; 32],
    position: Position,
) -> Result<[u8; 32], ReceiveError> {
    if inner.position != position {
        return Err(ReceiveError::Position);
    }
    if inner.conv_id != conversation {
        return Err(ReceiveError::ForeignConversation);
    }
    let preimage = encode_inner_secret(inner, false).map_err(|_| ReceiveError::Shape)?;
    device_key
        .verify_strict(&preimage, &inner.sender_sig)
        .map_err(|_| ReceiveError::InnerSignature)?;
    verify_control_signature(&inner.body, device_key)?;
    Ok(airgraph_crypto::digest::body_hash(&preimage))
}

fn verify_control_signature(
    body: &EntryBody,
    device_key: &CheckedVerifyingKey,
) -> Result<(), ReceiveError> {
    let (preimage, sig) = match body {
        EntryBody::Content(_) => return Ok(()),
        EntryBody::Prekey(prekey) => (
            prekey.signed_preimage().map_err(|_| ReceiveError::Shape)?,
            &prekey.sig,
        ),
        EntryBody::Fate(fate) => (fate.signed_preimage(), &fate.sig),
    };
    device_key
        .verify_strict(&preimage, sig)
        .map_err(|_| ReceiveError::ControlSignature)
}

fn verify_prekey_binding(
    prekey: &PrekeyEntry,
    persona: [u8; 32],
    cert: [u8; 32],
    conv_id: [u8; 32],
) -> Result<(), ReceiveError> {
    if prekey.persona_pub != persona || prekey.cert_digest != cert || prekey.conv_id != conv_id {
        return Err(ReceiveError::PrekeyBinding);
    }
    EphemeralPublic::from_bytes(prekey.public_key)
        .validate()
        .map_err(|_| ReceiveError::PrekeyBinding)
}

#[test]
fn signed_envelope_cannot_substitute_for_a_fate_signature() {
    use airgraph_crypto::{
        Secret,
        sign::{public_key, sign},
    };
    use airgraph_wire::schema::FateEntry;

    let secret = Secret::new([3; 32]);
    let key = check_device_signing_key(&public_key(&secret)).unwrap();
    let mut fate = FateEntry {
        reply_entropy: [4; 16],
        accepter_ephemeral: [5; 32],
        winner: None,
        transcript_hash: [6; 32],
        sig: [0; 64],
    };
    fate.sig = sign(&secret, &fate.signed_preimage());
    let mut inner = InnerEnvelope {
        conv_id: [7; 32],
        position: Position {
            epoch: 2,
            counter: 0,
        },
        parents: Vec::new(),
        ts: 0,
        body: EntryBody::Fate(fate.clone()),
        k_attested: 4,
        sender_sig: [0; 64],
    };
    inner.sender_sig = sign(&secret, &encode_inner_secret(&inner, false).unwrap());
    verify_inner(&inner, &key, inner.conv_id, inner.position).unwrap();

    fate.reply_entropy[0] ^= 1;
    inner.body = EntryBody::Fate(fate);
    inner.sender_sig = sign(&secret, &encode_inner_secret(&inner, false).unwrap());
    assert_eq!(
        verify_inner(&inner, &key, inner.conv_id, inner.position),
        Err(ReceiveError::ControlSignature)
    );
}

fn open_inner(
    context: &OpenContext,
    counter: u64,
    encrypted: &[u8],
) -> Result<Option<VerifiedEntry>, ReceiveError> {
    let key = context
        .tip
        .message_key(counter)
        .map_err(|_| ReceiveError::Unopenable)?;
    let Ok(inner_bytes) = aead_open(&key, &[], encrypted) else {
        return Ok(None);
    };
    let (mut value, used) =
        decode_padded_one(inner_bytes.as_slice()).map_err(|_| ReceiveError::Shape)?;
    let parsed = InnerEnvelope::from_value(&value);
    erase_value(&mut value);
    let inner = parsed.map_err(|_| ReceiveError::Shape)?;
    let signed_content = verify_inner(
        &inner,
        &context.authenticated.device_key,
        context.conv,
        Position {
            epoch: context.tip.epoch,
            counter,
        },
    )?;
    if let EntryBody::Prekey(prekey) = &inner.body {
        if prekey.generation != context.writer_generation {
            return Err(ReceiveError::PrekeyBinding);
        }
        verify_prekey_binding(
            prekey,
            context.authenticated.certificate.persona_pub,
            context.authenticated.cert,
            context.conv,
        )?;
    }
    Ok(Some(VerifiedEntry {
        entry_id: hash_raw(encrypted),
        signed_content,
        author_cert: context.authenticated.cert,
        stream_index: context.stream_index,
        position: inner.position,
        parents: inner.parents,
        display_timestamp: inner.ts,
        k_attested: inner.k_attested,
        body: inner.body,
        encrypted: encrypted.to_vec(),
        signed: SignedBranch {
            certificate: context.authenticated.certificate,
            bytes: Zeroizing::new(inner_bytes.as_slice()[..used].to_vec()),
        },
    }))
}

fn validate_batch(entries: &mut [VerifiedEntry]) -> Result<(), ReceiveError> {
    entries.sort_unstable_by_key(|entry| entry.position);
    if entries.is_empty()
        || entries.windows(2).any(|pair| {
            pair[0].position.epoch != pair[1].position.epoch
                || pair[0].position.counter.checked_add(1) != Some(pair[1].position.counter)
        })
    {
        Err(ReceiveError::Position)
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn strict_own_batch(counters: [u64; 2]) -> EntryScanner {
    use crate::stream::Tip;
    use airgraph_crypto::{Secret, aead::aead_seal};
    use airgraph_wire::codec::encode_canonical;
    use airgraph_wire::schema::FragHeader;

    let tip = Tip {
        epoch: 10,
        chain: Secret::new([29; 32]),
    };
    let mut fixture = reference_audit_entry();
    let members = counters
        .into_iter()
        .enumerate()
        .map(|(index, counter)| {
            fixture.position.counter = counter;
            sign_fixture_branch(&mut fixture);
            Value::Bytes(
                aead_seal(
                    &tip.message_key(counter).unwrap(),
                    &[index as u8; 24],
                    &[],
                    &fixture.signed.bytes,
                )
                .unwrap(),
            )
        })
        .collect();
    let certificate = fixture.signed.certificate;
    let authenticated = Arc::new(AuthenticatedPiece {
        cert: fixture.author_cert,
        certificate,
        device_key: check_device_signing_key(&certificate.device_pub).unwrap(),
        piece: Piece {
            frag: FragHeader {
                kind: 0,
                blob_ref: [0; 32],
                index: 0,
                count: 1,
            },
            payload: encode_canonical(&Value::Array(vec![
                Value::Uint(u64::from(TYPE_ENTRIES)),
                Value::Array(members),
            ])),
            piece_sig: [0; 64],
        },
        epoch: tip.epoch,
    });
    EntryScanner::from_context(OpenContext {
        encrypted: authenticated.encrypted_slots().unwrap().into(),
        authenticated,
        stream_index: fixture.stream_index,
        writer_generation: 1,
        conv: [9; 32],
        tip,
    })
}

#[test]
fn strict_batch_own_commit_members_can_open_in_reverse_array_order() {
    let opened = strict_own_batch([8, 7]).open_own_commit_at(7, 2).unwrap();
    assert_eq!(
        opened
            .entries
            .iter()
            .map(|entry| entry.position.counter)
            .collect::<Vec<_>>(),
        [7, 8]
    );
}

#[test]
fn strict_batch_own_commit_does_not_try_past_its_range() {
    assert_eq!(
        strict_own_batch([7, 9]).open_own_commit_at(7, 2).err(),
        Some(ReceiveError::Unopenable)
    );
}

#[test]
fn strict_batch_validation_rejects_different_epochs() {
    let mut entries = [reference_audit_entry(), reference_audit_entry()];
    entries[1].position.epoch += 1;
    entries[1].position.counter += 1;
    assert_eq!(validate_batch(&mut entries), Err(ReceiveError::Position));
}
