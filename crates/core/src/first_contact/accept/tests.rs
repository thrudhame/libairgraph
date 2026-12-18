use super::*;
use crate::first_contact::tests::{DEPTH, EPOCH, TestEntropy, fixture, identity, target, terms};
use crate::first_contact::{build_knock_thread, open_knock_drop};
use crate::identity::mint_device_cert;
use crate::tenant::Shelf;
use airgraph_crypto::digest::{hkdf_sha256, mine_outer_postage};
use airgraph_crypto::sign::{public_key, sign};
use airgraph_wire::schema::BoxFrame;
use airgraph_wire::v0::PROOF_BYTES;

fn own_row(index: [u8; 16]) -> WriterRow {
    let bob = &fixture().bob;
    WriterRow {
        card: bob.card(),
        generation: 1,
        cert: bob.local().cert,
        stream_index: index,
        status: 0,
        tip: None,
    }
}

fn build(roster: impl FnOnce([u8; 16]) -> Vec<WriterRow>) -> Result<BuiltAcceptance, AcceptError> {
    let f = fixture();
    let knock = open_knock_drop(&f.bob, EPOCH, DEPTH, &f.first).unwrap();
    build_acceptance(&f.bob, &knock, roster, &mut TestEntropy(53))
}

fn built() -> BuiltAcceptance {
    build(|index| vec![own_row(index)]).unwrap()
}

fn seal(accept: &KeptAcceptance, epoch: u64, entropy: u64) -> VerifiedBox {
    accept
        .seal_drop(
            &fixture().thread.keys,
            epoch,
            DEPTH,
            &mut TestEntropy(entropy),
        )
        .unwrap()
}

fn open(epoch: u64, drop: &VerifiedBox) -> Result<OpenedAcceptance, AcceptError> {
    let f = fixture();
    open_acceptance(&f.alice, &f.thread, epoch, drop)
}

fn assert_keys(actual: &AcceptKeys, expected: &AcceptKeys) {
    assert!(
        actual.master.as_bytes() == expected.master.as_bytes(),
        "master"
    );
    assert!(
        actual.conv_secret.as_bytes() == expected.conv_secret.as_bytes(),
        "conv_secret"
    );
    assert!(
        actual.root_a.as_bytes() == expected.root_a.as_bytes(),
        "root_A"
    );
    assert!(
        actual.root_b.as_bytes() == expected.root_b.as_bytes(),
        "root_B"
    );
    assert!(
        actual.mac.as_bytes() == expected.mac.as_bytes(),
        "K_accept_mac"
    );
    assert!(
        actual.inner.as_bytes() == expected.inner.as_bytes(),
        "accept-inner key"
    );
    assert_eq!(actual.conv_id, expected.conv_id);
}

#[test]
fn round_trip() {
    let built = built();
    let accept = built.recordable();
    let drop = seal(accept, EPOCH, 61);
    let opened = open(EPOCH, &drop).unwrap();
    assert_keys(&opened.keys, &accept.keys);
    assert_eq!(
        opened.binding.ephemeral_public,
        accept.binding.ephemeral_public
    );
    assert!(opened.binding.reply_entropy.as_bytes() == accept.binding.reply_entropy.as_bytes());
    assert_eq!(opened.cert, fixture().bob.local().cert);
    assert_eq!(opened.roster.len(), 1);
    assert_eq!(opened.roster[0].card, fixture().bob.card());
    assert_eq!(opened.roster[0].stream_index, opened.stream_index);
    let geometry = derive_box_geometry().unwrap();
    assert_eq!(one_box_inner_capacity().unwrap(), 9777);
    assert_eq!(drop.bytes().len(), geometry.box_bytes);
    assert_eq!(
        drop.checked_frame().unwrap().wire_piece().len(),
        geometry.wire_piece_bytes
    );
}

#[test]
fn acceptance_records_round_trip_exact_body_and_rederive_the_candidate() {
    use crate::clock::TENANT_TTL;
    use crate::contract::{ByteLimit, WallTime};
    use crate::first_contact::{AcceptanceCandidate, AcceptedKnock, InboundKnock, OutboundKnock};
    use crate::recovery::Snapshot;
    use airgraph_wire::v0::NETWORK_EPOCH_HOURS;
    use std::time::Duration;

    let f = fixture();
    let clock = |epoch| WallTime(Duration::from_secs(epoch * NETWORK_EPOCH_HOURS * 3600));
    let admitted = open_knock_drop(&f.bob, EPOCH, DEPTH, &f.first).unwrap();
    let built = built();
    // The act can occur one edition after the latest admission.
    let reply = seal(built.recordable(), EPOCH + 1, 91);
    let inbound = InboundKnock {
        received: WallTime(clock(EPOCH + 1).0 - Duration::from_secs(1)),
        latest_admitted_epoch: EPOCH,
        opened: admitted,
    };
    let journal = AcceptedKnock::new(
        &inbound,
        &f.bob,
        built.recordable(),
        clock(EPOCH + 1),
        reply.clone(),
    )
    .unwrap();
    let epoch0 = crate::opening::first_contact_epoch(
        journal.accept_epoch,
        inbound.opened.offer.terms.epoch_hours,
    )
    .unwrap();
    let conversation = crate::recovery::Conversation::from_first_contact(
        &inbound.opened.offer,
        &journal.accepted,
        &f.bob,
        crate::opening::ContactOrigin::Accepter {
            thread_id: journal.thread_id,
        },
        epoch0,
    )
    .unwrap();
    let mut b = Snapshot {
        self_identity: Some(SelfIdentity::restore(f.bob.card(), f.bob.local().clone()).unwrap()),
        inbound_knocks: vec![inbound],
        accepted_knocks: vec![journal],
        conversations: [(conversation.knowledge.conv_id, conversation)].into(),
        ..Snapshot::default()
    };
    let state_limit = ByteLimit(64 * 1024);
    let inline = b.encode(state_limit).unwrap();
    let private = built.ephemeral.as_bytes();
    assert!(
        !inline
            .bytes
            .as_slice()
            .windows(private.len())
            .any(|part| part == private)
    );
    let restored = Snapshot::decode(inline).unwrap();
    let journal = &restored.accepted_knocks[0];
    assert_eq!(journal.accept_epoch, EPOCH + 1);
    assert_eq!(
        journal.drops()[&journal.accept_epoch].boxed.bytes(),
        reply.bytes()
    );
    assert_keys(&journal.accepted.keys, &built.recordable().keys);
    let image = b.encode_reference_state(state_limit).unwrap();
    let mut reopened = Snapshot::decode(image).unwrap();
    let cut = reopened.accepted_knocks[0].reanswer_until;
    assert!(!reopened.validate_acceptance_body(&reply, cut.0.as_secs() - 1));
    assert!(reopened.validate_acceptance_body(&reply, cut.0.as_secs()));
    assert!(reopened.erase_expired(cut, TENANT_TTL));
    assert!(reopened.accepted_knocks[0].drops().is_empty());
    assert_keys(
        &reopened.accepted_knocks[0].accepted.keys,
        &built.recordable().keys,
    );
    b.inbound_knocks.clear();
    assert!(Snapshot::decode(b.encode(state_limit).unwrap()).is_err());

    let mut entropy = TestEntropy(15);
    let (card, pq) = target(&f.bob);
    let thread = build_knock_thread(&f.alice, card, &pq, terms(), &mut entropy).unwrap();
    let thread_id = thread.keys.thread_id;
    let knock = crate::first_contact::seal_knock_drop(&thread, EPOCH, DEPTH, &mut entropy).unwrap();
    let admitted = open_knock_drop(&f.bob, EPOCH, DEPTH, &knock).unwrap();
    let built = build_acceptance(&f.bob, &admitted, |i| vec![own_row(i)], &mut entropy).unwrap();
    let reply = built
        .recordable()
        .seal_drop(&thread.keys, EPOCH, DEPTH, &mut entropy)
        .unwrap();
    let opened = open_acceptance(&f.alice, &thread, EPOCH, &reply).unwrap();
    let mut a = Snapshot {
        self_identity: Some(
            SelfIdentity::restore(f.alice.card(), f.alice.local().clone()).unwrap(),
        ),
        outbound_knocks: vec![OutboundKnock {
            started: clock(EPOCH),
            first_drop: Some(clock(EPOCH)),
            posted_epochs: [EPOCH].into(),
            observed_epoch: Some(EPOCH),
            crossed_epoch: false,
            window_closed: false,
            thread,
        }],
        acceptance_candidates: vec![AcceptanceCandidate {
            thread_id,
            found_epoch: EPOCH,
            accepted: opened,
            root: crate::first_contact::CandidateRoot::Pending,
        }],
        ..Snapshot::default()
    };
    let restored = Snapshot::decode(a.encode_reference_state(state_limit).unwrap()).unwrap();
    assert_keys(
        &restored.acceptance_candidates[0].accepted.keys,
        &built.recordable().keys,
    );
    use crate::author::{Author, WriterIdentity};
    use crate::first_contact::CandidateRoot;
    use crate::identity::Knowledge;
    use crate::opening::{ContactOrigin, LocalOpening, Opening, first_contact_epoch};
    use crate::recovery::Conversation;

    assert_eq!(
        restored.acceptance_candidates[0].root,
        CandidateRoot::Pending
    );
    let row = &a.acceptance_candidates[0];
    let offer = &a.outbound_knocks[0].thread.offer;
    let origin = ContactOrigin::Requester {
        thread_id,
        e_b: row.accepted.binding.ephemeral_public,
    };
    let epoch0 = first_contact_epoch(EPOCH, offer.terms.epoch_hours).unwrap();
    let knowledge =
        Knowledge::from_first_contact(offer, &row.accepted, &f.alice, origin, epoch0).unwrap();
    let author = Author::new(
        WriterIdentity {
            local: f.alice.local().clone(),
            stream_index: offer.stream_index,
        },
        knowledge.writers[0]
            .tip
            .as_ref()
            .unwrap()
            .advance(epoch0, 0)
            .unwrap(),
        None,
        Vec::new(),
    );
    let mut conv = Conversation::new(knowledge, Some(author));
    conv.opening = Some(Opening {
        origin,
        epoch0,
        reply_placed: false,
        local: LocalOpening::Due,
        peer: Default::default(),
        blocked: Default::default(),
    });
    let conv_id = conv.knowledge.conv_id;
    a.acceptance_candidates[0].root = CandidateRoot::Settled {
        epoch0,
        witness: None,
    };
    assert!(
        Snapshot::decode(a.encode(state_limit).unwrap()).is_err(),
        "settled candidates need their conversation"
    );
    a.conversations.insert(conv_id, conv);
    let restored = Snapshot::decode(a.encode_reference_state(state_limit).unwrap()).unwrap();
    assert_eq!(
        restored.conversations[&conv_id]
            .opening
            .as_ref()
            .unwrap()
            .epoch0,
        epoch0
    );
    a.acceptance_candidates[0].accepted.transcript_hash[0] ^= 1;
    assert!(Snapshot::decode(a.encode(state_limit).unwrap()).is_err());
}

fn reference_kdf(label: &str, fields: Vec<Value>) -> Secret<32> {
    let mut value = Value::Array(fields);
    let bytes = Zeroizing::new(encode_canonical(&value));
    erase_value(&mut value);
    hkdf_sha256(label.as_bytes(), &bytes, &[]).unwrap()
}

#[test]
fn schema_29_opening_uses_independent_roots_and_erases_only_the_local_private_prekey() {
    use crate::author::{Author, WriterIdentity};
    use crate::contract::{ByteLimit, WallTime};
    use crate::first_contact::{AcceptedKnock, InboundKnock};
    use crate::identity::{Knowledge, cert_digest};
    use crate::opening::{
        ContactOrigin, LocalOpening, Opening, OpeningEntry, OwnPrekey, PrekeyPolicy, StoredPrekey,
        first_contact_epoch,
    };
    use crate::recovery::{Conversation, Snapshot};
    use crate::stream::Position;
    use airgraph_crypto::constant_time_eq as secret_eq;
    use airgraph_wire::schema::PrekeyEntry;
    use std::time::Duration;

    let f = fixture();
    let built = built();
    let reply = seal(built.recordable(), EPOCH, 65);
    let first = WallTime(Duration::from_secs(EPOCH * 64 * 3600 + 9));
    let inbound = InboundKnock {
        received: first,
        latest_admitted_epoch: EPOCH,
        opened: open_knock_drop(&f.bob, EPOCH, DEPTH, &f.first).unwrap(),
    };
    let accepted = AcceptedKnock::new(&inbound, &f.bob, built.recordable(), first, reply).unwrap();
    let origin = ContactOrigin::Accepter {
        thread_id: accepted.thread_id,
    };
    let epoch0 = first_contact_epoch(
        accepted.accept_epoch,
        inbound.opened.offer.terms.epoch_hours,
    )
    .unwrap();
    assert!(first_contact_epoch(accepted.accept_epoch, 128).is_none());
    assert!(first_contact_epoch(u64::MAX, 64).is_none());
    let knowledge = Knowledge::from_first_contact(
        &inbound.opened.offer,
        &accepted.accepted,
        &f.bob,
        origin,
        epoch0,
    )
    .unwrap();
    let gen_pos = Position {
        epoch: epoch0 + 2,
        counter: 7,
    };
    assert_eq!(knowledge.writers[0].tip.as_ref().unwrap().epoch, epoch0);
    assert_eq!(knowledge.writers[1].tip.as_ref().unwrap().epoch, epoch0);
    assert!(secret_eq(
        knowledge.writers[0].tip.as_ref().unwrap().chain.as_bytes(),
        accepted.accepted.keys.root_a.as_bytes()
    ));
    assert!(secret_eq(
        knowledge.writers[1].tip.as_ref().unwrap().chain.as_bytes(),
        accepted.accepted.keys.root_b.as_bytes()
    ));
    let clock = knowledge.clock;
    let author = Author::new(
        WriterIdentity {
            local: f.bob.local().clone(),
            stream_index: accepted.accepted.stream_index,
        },
        knowledge.writers[1]
            .tip
            .as_ref()
            .unwrap()
            .advance(gen_pos.epoch, 2)
            .unwrap(),
        Some(gen_pos),
        vec![[13; 32]],
    );
    let conv_id = knowledge.conv_id;
    let mut conv = Conversation::new(knowledge, Some(author));
    conv.opening = Some(Opening {
        origin,
        epoch0,
        reply_placed: true,
        local: LocalOpening::Placed(OpeningEntry {
            position: gen_pos,
            entry_id: [13; 32],
        }),
        peer: Default::default(),
        blocked: Default::default(),
    });
    let policy = PrekeyPolicy {
        window_epochs: 3,
        settle_epochs: 2,
    };
    let (end_epoch, erase_at) = policy.bounds(clock, gen_pos.epoch).unwrap();
    let private = EphemeralSecret::from_bytes(Secret::new([61; 32]));
    let mut body = PrekeyEntry {
        public_key: *private.public_key().as_bytes(),
        persona_pub: f.bob.card().persona_pub,
        generation: 1,
        cert_digest: cert_digest(&f.bob.local().cert).unwrap(),
        conv_id,
        start_epoch: gen_pos.epoch,
        end_epoch,
        supersedes: None,
        burn: false,
        sig: [0; 64],
    };
    body.sig = sign(&f.bob.local().device_seed, &body.signed_preimage().unwrap());
    let digest = hash_canonical(&body.value().unwrap()).unwrap();
    conv.prekeys.own = Some(OwnPrekey {
        saved: StoredPrekey { body, digest },
        private: Some(private),
        erase_at,
        settle_epochs: policy.settle_epochs,
    });
    let mut snapshot = Snapshot {
        self_identity: Some(SelfIdentity::restore(f.bob.card(), f.bob.local().clone()).unwrap()),
        inbound_knocks: vec![inbound],
        accepted_knocks: vec![accepted],
        conversations: [(conv_id, conv)].into(),
        ..Snapshot::default()
    };
    // A prekey-only due cut must dirty the image independently of reply/cache work.
    snapshot.accepted_knocks[0].expire(erase_at);
    let limit = ByteLimit(128 * 1024);
    for image in [
        snapshot.encode(limit).unwrap(),
        snapshot.encode_reference_state(limit).unwrap(),
    ] {
        let mut restored = Snapshot::decode(image).unwrap();
        let before = WallTime(erase_at.0 - Duration::from_secs(1));
        assert_eq!(
            restored.next_expiry(before, crate::clock::TENANT_TTL),
            Some(erase_at)
        );
        assert!(!restored.erase_expired(before, crate::clock::TENANT_TTL));
        assert!(restored.erase_expired(erase_at, crate::clock::TENANT_TTL));
        assert!(!restored.erase_expired(before, crate::clock::TENANT_TTL));
        let reopened = Snapshot::decode(restored.encode(limit).unwrap()).unwrap();
        let saved = reopened.conversations[&conv_id]
            .prekeys
            .own
            .as_ref()
            .unwrap();
        assert_eq!(saved.saved.digest, digest);
        assert!(saved.private.is_none());
    }
    snapshot
        .conversations
        .get_mut(&conv_id)
        .unwrap()
        .prekeys
        .own
        .as_mut()
        .unwrap()
        .private = Some(EphemeralSecret::from_bytes(Secret::new([62; 32])));
    assert!(Snapshot::decode(snapshot.encode(limit).unwrap()).is_err());
}

fn reference_transcript_1(thread: &KnockThread) -> Value {
    let offer = &thread.offer;
    Value::Array(vec![
        b(&hash_canonical(&thread.recipient.value()).unwrap()),
        b(&thread.ct_1),
        offer.sender.value(),
        Value::Uint(offer.generation),
        offer.cert.value(),
        b(&offer.ephemeral_public),
        b(&offer.pq_public),
        b(&offer.stream_index),
        b(offer.reply_entropy.as_bytes()),
        Value::Uint(offer.terms.epoch_hours),
        Value::Uint(offer.terms.window_hours),
        offer.terms.intro.as_deref().map_or(Value::Null, b),
    ])
}

#[test]
fn all_derivations_match_the_spec() {
    let f = fixture();
    let built = built();
    let accept = built.recordable();
    let eb = EphemeralPublic::from_bytes(accept.binding.ephemeral_public);
    let sb = PersonaPublic::from_ed25519(&f.thread.recipient.persona_pub).unwrap();
    let es = f.thread.ephemeral.agree_persona(&sb).unwrap();
    let se = agree_persona_ephemeral(&f.alice.local().persona_seed, &eb).unwrap();
    let ee = f.thread.ephemeral.agree_ephemeral(&eb).unwrap();
    let knock = reference_kdf(
        "airgraph:knock:v0",
        vec![
            b(es.as_bytes()),
            reference_transcript_1(&f.thread),
            b(f.thread.pq_1.as_bytes()),
        ],
    );
    assert!(knock.as_bytes() == f.thread.keys.knock.as_bytes());
    let drop = seal(accept, EPOCH, 61);
    let outer = outer_plaintext(&drop, &knock);
    let offer = outer.array().unwrap();
    let head = offer[2].array().unwrap();
    assert_eq!(
        head[0].fixed::<32>().unwrap(),
        accept.binding.ephemeral_public
    );
    assert_eq!(head[1].fixed::<1088>().unwrap(), accept.ct_2);
    let mut expected = None;
    let pq = PqCompanion::from_seed(Secret::new(*f.thread.pq_seed.as_bytes()));
    let plaintext = decapsulate_authenticated_open(&pq, &accept.ct_2, |pq_2| {
        let transcript_2 = Value::Array(vec![
            reference_transcript_1(&f.thread),
            b(eb.as_bytes()),
            b(&accept.ct_2),
        ]);
        let master = reference_kdf(
            "airgraph:root:v0",
            vec![
                b(es.as_bytes()),
                b(se.as_bytes()),
                b(ee.as_bytes()),
                transcript_2,
                b(f.thread.pq_1.as_bytes()),
                b(pq_2.as_bytes()),
            ],
        );
        let mut id_input = Value::Array(vec![
            Value::Text("airgraph:conv-id:v0".into()),
            b(master.as_bytes()),
        ]);
        let conv_id = hash_canonical(&id_input).unwrap();
        erase_value(&mut id_input);
        let keys = AcceptKeys {
            conv_secret: reference_kdf("airgraph:conv-secret:v0", vec![b(master.as_bytes())]),
            root_a: reference_kdf(
                "airgraph:chain-root:v0",
                vec![b(master.as_bytes()), Value::Uint(0)],
            ),
            root_b: reference_kdf(
                "airgraph:chain-root:v0",
                vec![b(master.as_bytes()), Value::Uint(1)],
            ),
            mac: reference_kdf("airgraph:accept-mac:v0", vec![b(master.as_bytes())]),
            inner: reference_kdf("airgraph:accept-inner:v0", vec![b(master.as_bytes())]),
            master,
            conv_id,
        };
        let plaintext = aead_open(&keys.inner, &[], offer[3].bytes().unwrap())?;
        expected = Some(keys);
        Ok(plaintext)
    })
    .unwrap();
    let expected = expected.unwrap();
    assert_keys(&accept.keys, &expected);
    assert_keys(&open(EPOCH, &drop).unwrap().keys, &expected);
    let (mut inner, _) = decode_padded_one(plaintext.as_slice()).unwrap();
    let fields = inner.array().unwrap();
    let preimage = Zeroizing::new(encode_canonical(&Value::Array(fields[..5].to_vec())));
    let tag = airgraph_crypto::digest::mac_raw(expected.mac.as_bytes(), &preimage);
    assert!(fields[5].fixed::<32>().unwrap() == tag);
    erase_value(&mut inner);
}

fn outer_plaintext(drop: &VerifiedBox, knock: &Secret<32>) -> Value {
    let key = reference_kdf("airgraph:accept-seal:v0", vec![b(knock.as_bytes())]);
    let frame = drop.checked_frame().unwrap();
    let plaintext = aead_open(&key, &[], frame.wire_piece()).unwrap();
    decode_strict(plaintext.as_slice()).unwrap()
}

fn inner_bytes(accept: &KeptAcceptance, outer: &Value) -> SecretBytes {
    let ciphertext = outer.array().unwrap()[3].bytes().unwrap();
    aead_open(&accept.keys.inner, &[], ciphertext).unwrap()
}

#[test]
fn reseal_keeps_plaintext_and_master_across_turn() {
    let built = built();
    let accept = built.recordable();
    let first = seal(accept, EPOCH, 61);
    let next = seal(accept, EPOCH + 1, 67);
    assert_ne!(first.placement(), next.placement());
    assert!(first.bytes() != next.bytes());
    assert!(open(EPOCH + 1, &first).is_err());
    assert_keys(
        &open(EPOCH, &first).unwrap().keys,
        &open(EPOCH + 1, &next).unwrap().keys,
    );
    let knock = &fixture().thread.keys.knock;
    let first_outer = outer_plaintext(&first, knock);
    let next_outer = outer_plaintext(&next, knock);
    assert_ne!(
        first_outer.array().unwrap()[1],
        next_outer.array().unwrap()[1]
    );
    assert_eq!(
        first_outer.array().unwrap()[2],
        next_outer.array().unwrap()[2]
    );
    for outer in [&first_outer, &next_outer] {
        let inner = inner_bytes(accept, outer);
        let (mut value, used) = decode_padded_one(inner.as_slice()).unwrap();
        assert!(inner.as_slice()[..used] == *accept.inner_plaintext());
        erase_value(&mut value);
    }
}

fn fields_mut(value: &mut Value) -> &mut [Value] {
    let Value::Array(fields) = value else {
        panic!("expected array");
    };
    fields
}

fn flip_first_byte(value: &mut Value) {
    let Value::Bytes(bytes) = value else {
        panic!("expected byte string");
    };
    bytes[0] ^= 1;
}

fn verified_wire_piece(placement: Shelf, wire_piece: Vec<u8>) -> VerifiedBox {
    let seed = Secret::new([5; 32]);
    let mut frame = BoxFrame {
        outer_key: public_key(&seed),
        outer_sig: sign(&seed, &wire_piece),
        placement: placement.placement(),
        proof: [0; PROOF_BYTES],
        wire_piece,
    };
    frame.proof = mine_outer_postage(&frame).unwrap();
    VerifiedBox::verify(frame.encode(), placement).unwrap()
}

fn seal_test_outer(placement: Shelf, outer: &Value) -> VerifiedBox {
    let knock = &fixture().thread.keys.knock;
    let key = reference_kdf("airgraph:accept-seal:v0", vec![b(knock.as_bytes())]);
    let wire_piece = aead_seal(&key, &[71; 24], &[], &encode_canonical(outer)).unwrap();
    verified_wire_piece(placement, wire_piece)
}

fn alter_outer(accept: &KeptAcceptance, change: impl FnOnce(&mut [Value])) -> VerifiedBox {
    let first = seal(accept, EPOCH, 61);
    let mut outer = outer_plaintext(&first, &fixture().thread.keys.knock);
    change(fields_mut(&mut outer));
    seal_test_outer(first.placement(), &outer)
}

fn alter_inner(
    accept: &KeptAcceptance,
    update_mac: bool,
    change: impl FnOnce(&mut [Value]),
) -> VerifiedBox {
    alter_outer(accept, |outer| {
        let inner = aead_open(&accept.keys.inner, &[], outer[3].bytes().unwrap()).unwrap();
        let (mut value, _) = decode_padded_one(inner.as_slice()).unwrap();
        let fields = fields_mut(&mut value);
        change(fields);
        if update_mac {
            let mut preimage = Value::Array(fields[..5].to_vec());
            fields[5] = b(&mac(accept.keys.mac.as_bytes(), &preimage).unwrap());
            erase_value(&mut preimage);
        }
        let mut padded = Zeroizing::new(encode_canonical(&value));
        erase_value(&mut value);
        padded.resize(inner.as_slice().len(), 77);
        outer[3] = Value::Bytes(aead_seal(&accept.keys.inner, &[73; 24], &[], &padded).unwrap());
    })
}

fn auth_error(drop: &VerifiedBox) {
    assert_eq!(
        open(EPOCH, drop).err(),
        Some(AcceptError::Crypto(CryptoError::Authentication))
    );
}

#[test]
fn rejects_wrong_thread() {
    let f = fixture();
    let (card, pq_pk) = target(&f.bob);
    let other = build_knock_thread(&f.alice, card, &pq_pk, terms(), &mut TestEntropy(29)).unwrap();
    let built = built();
    let drop = seal(built.recordable(), EPOCH, 61);
    let where_other = reply_shelf(other.offer.reply_entropy.as_bytes(), EPOCH, DEPTH).unwrap();
    let wire_piece = drop.checked_frame().unwrap().wire_piece().to_vec();
    let repaid = verified_wire_piece(where_other, wire_piece);
    assert_eq!(
        open_acceptance(&f.alice, &other, EPOCH, &repaid).err(),
        Some(AcceptError::Crypto(CryptoError::Authentication))
    );
}

#[test]
fn rejects_altered_ephemeral() {
    let built = built();
    let drop = alter_outer(built.recordable(), |outer| {
        let replacement = EphemeralSecret::from_bytes(Secret::new([37; 32])).public_key();
        fields_mut(&mut outer[2])[0] = b(replacement.as_bytes());
    });
    auth_error(&drop);
}

#[test]
fn rejects_altered_kem_without_a_distinct_diagnostic() {
    let built = built();
    let drop = alter_outer(built.recordable(), |outer| {
        flip_first_byte(&mut fields_mut(&mut outer[2])[1])
    });
    auth_error(&drop);
}

#[test]
fn rejects_altered_inner_ciphertext() {
    let built = built();
    auth_error(&alter_outer(built.recordable(), |outer| {
        flip_first_byte(&mut outer[3])
    }));
}

#[test]
fn rejects_wrong_mac_even_under_the_inner_seal() {
    let built = built();
    auth_error(&alter_inner(built.recordable(), false, |inner| {
        flip_first_byte(&mut inner[5])
    }));
}

#[test]
fn rejects_wrong_h_next_even_with_valid_mac() {
    let built = built();
    auth_error(&alter_inner(built.recordable(), true, |inner| {
        flip_first_byte(&mut inner[2])
    }));
}

#[test]
fn rejects_cert_that_does_not_chain_to_the_held_card() {
    let built = built();
    auth_error(&alter_inner(built.recordable(), true, |inner| {
        inner[3] = identity(8).local().cert.value()
    }));
}

#[test]
fn rejects_wrong_card_prefix_including_the_kem_fingerprint() {
    let built = built();
    auth_error(&alter_inner(built.recordable(), true, |inner| {
        flip_first_byte(&mut fields_mut(&mut fields_mut(&mut inner[4])[0])[2]);
    }));
}

#[test]
fn rejects_low_order_ephemeral() {
    let built = built();
    let drop = alter_outer(built.recordable(), |outer| {
        fields_mut(&mut outer[2])[0] = b(&[0; 32])
    });
    auth_error(&drop);
}

#[test]
fn parse_row_rejects_status_outside_u8() {
    let mut value = own_row([1; 16]).value();
    fields_mut(&mut value)[6] = Value::Uint(256);
    assert_eq!(parse_row(&value).err(), Some(WireError::Schema("status")));
}

#[test]
fn rejects_invalid_roster_even_with_valid_mac() {
    let built = built();
    auth_error(&alter_inner(built.recordable(), true, |inner| {
        fields_mut(&mut fields_mut(&mut inner[4])[0])[6] = Value::Uint(1);
    }));
}

#[test]
fn impostor_opens_the_outer_but_not_the_inner() {
    let f = fixture();
    let built = built();
    let drop = seal(built.recordable(), EPOCH, 61);
    let ephem_a = &f.thread.ephemeral;
    let sb = PersonaPublic::from_ed25519(&f.thread.recipient.persona_pub).unwrap();
    let es = ephem_a.agree_persona(&sb).unwrap();
    let knock = reference_kdf(
        "airgraph:knock:v0",
        vec![
            b(es.as_bytes()),
            reference_transcript_1(&f.thread),
            b(f.thread.pq_1.as_bytes()),
        ],
    );
    let outer = outer_plaintext(&drop, &knock);
    let fields = outer.array().unwrap();
    let head = fields[2].array().unwrap();
    let eb = EphemeralPublic::from_bytes(head[0].fixed().unwrap());
    let ct_2 = head[1].bytes().unwrap();
    let ee = ephem_a.agree_ephemeral(&eb).unwrap();
    let guess = reference_kdf(
        "airgraph:root:v0",
        vec![
            b(es.as_bytes()),
            b(&[0; 32]), // The impostor has no persona private key for se.
            b(ee.as_bytes()),
            Value::Array(vec![
                reference_transcript_1(&f.thread),
                b(eb.as_bytes()),
                b(ct_2),
            ]),
            b(f.thread.pq_1.as_bytes()),
            b(&[0; 32]), // Nor A's per-thread KEM secret for pq_2.
        ],
    );
    let key = reference_kdf("airgraph:accept-inner:v0", vec![b(guess.as_bytes())]);
    assert_eq!(
        aead_open(&key, &[], fields[3].bytes().unwrap()).err(),
        Some(CryptoError::Authentication)
    );
}

#[test]
fn accepts_and_ignores_the_own_row_tip() {
    let built = built();
    let accept = built.recordable();
    let null = open(EPOCH, &seal(accept, EPOCH, 61)).unwrap();
    let tipped = alter_inner(accept, true, |inner| {
        fields_mut(&mut fields_mut(&mut inner[4])[0])[7] =
            Value::Array(vec![Value::Uint(607), b(&[7; 32])]);
    });
    let tipped = open(EPOCH, &tipped).unwrap();
    assert_keys(&null.keys, &tipped.keys);
    assert_eq!(null.cert, tipped.cert);
    assert_eq!(null.stream_index, tipped.stream_index);
    assert_eq!(null.roster[0].card, tipped.roster[0].card);
    assert!(null.roster[0].tip.is_none() && tipped.roster[0].tip.is_none());
}

#[test]
fn oversized_roster_is_reported_at_build() {
    let result = build(|index| {
        let seed = &fixture().bob.local().persona_seed;
        let mut rows = vec![own_row(index)];
        for n in 1..45 {
            let index = [n; 16];
            let mut row = own_row(index);
            row.cert = mint_device_cert(seed, public_key(&Secret::new([n; 32]))).unwrap();
            row.tip = Some(Tip {
                epoch: 42,
                chain: Secret::new([n; 32]),
            });
            rows.push(row);
        }
        rows
    });
    assert_eq!(result.err(), Some(AcceptError::TooLargeForOneBox));
}

#[test]
fn multi_box_is_reported_after_opening_the_outer() {
    let built = built();
    let drop = alter_outer(built.recordable(), |outer| {
        fields_mut(&mut outer[1])[2] = Value::Uint(2)
    });
    assert_eq!(
        open(EPOCH, &drop).err(),
        Some(AcceptError::MultiBoxUnsupported)
    );
}

#[test]
fn only_the_kept_form_survives_the_erasure_boundary() {
    let built = built();
    let before = open(EPOCH, &seal(built.recordable(), EPOCH, 61)).unwrap();
    assert_eq!(
        *built.ephemeral.public_key().as_bytes(),
        before.binding.ephemeral_public
    );
    let kept = built.into_kept();
    let KeptAcceptance {
        binding: _,
        ct_2: _,
        keys: _,
        transcript_hash: _,
        plaintext: _,
    } = &kept;
    let after = open(EPOCH + 1, &seal(&kept, EPOCH + 1, 67)).unwrap();
    assert_keys(&before.keys, &after.keys);
    assert_eq!(
        before.binding.ephemeral_public,
        after.binding.ephemeral_public
    );
}
