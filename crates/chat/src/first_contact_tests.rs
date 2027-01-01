use super::*;
use airgraph_transport::{ContactLink, ContactStatus, KnockDisposition, WaitingContact};

fn state(id: Id, capability: ConversationCapability, role: ContactRole) -> ConversationState {
    ConversationState {
        conv_id: id,
        capability,
        local_author: (capability != ConversationCapability::WaitingForRoot).then_some([7; 32]),
        contact_origin: Some(ContactOriginInfo {
            thread_id: [8; 32],
            role,
        }),
        peer_proven: false,
        peer_genesis: false,
    }
}

fn chat(directory: &Path, rows: Vec<ConversationState>) -> Chat {
    Chat::new(rows, directory.join(FILE_NAME)).unwrap()
}

fn knock(thread_id: Id) -> KnockInfo {
    KnockInfo {
        thread_id,
        persona_fingerprint: [9; 32],
        intro: Some(b"hello".to_vec()),
        disposition: KnockDisposition::Normal,
    }
}

fn pending(request_id: Id, status: ContactStatus) -> WaitingContact {
    WaitingContact {
        request_id,
        persona_fingerprint: [9; 32],
        intro: Some("hi\tthere\r\n\u{1b}\u{202e}!".as_bytes().to_vec()),
        status,
    }
}

#[test]
fn pending_rows_escape_intros_and_only_unique_pending_requests_can_cancel() {
    assert_eq!(input(" /cancel AbC "), Ok(Input::Cancel("AbC")));
    for value in ["", "fg", "a b", &"a".repeat(65)] {
        assert!(input(&format!("/cancel {value}")).is_err());
    }
    let root = tempfile::tempdir().unwrap();
    let chat = chat(root.path(), vec![]);
    let rows = Knocks {
        waiting: vec![
            pending([0xab; 32], ContactStatus::Checking),
            pending([0xac; 32], ContactStatus::Unavailable),
            pending([0xbd; 32], ContactStatus::Conflict),
        ],
        links: vec![ContactLink {
            request_id: [0xbe; 32],
            thread_id: [1; 32],
        }],
        inbound: vec![],
        outbound: vec![knock([1; 32])],
    };
    let mut out = Vec::new();
    chat.knocks(&rows, Mode::Plain, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("knocks\t4"));
    for (row, status) in rows
        .waiting
        .iter()
        .zip(["checking", "pq-key-unavailable", "conflict"])
    {
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "Pending\t{}\t{}\t{status}\thi there\\r\\n  !",
                hex(&row.request_id),
                hex(&row.persona_fingerprint)
            )
        );
    }
    assert!(lines.next().unwrap().starts_with("Outbound\t"));
    assert_eq!(
        lines.next().unwrap(),
        format!("contact-link\t{}\t{}\t-", hex(&[0xbe; 32]), hex(&[1; 32]))
    );
    assert!(lines.next().is_none());
    let mut out = Vec::new();
    chat.knocks(&rows, Mode::Interactive, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.lines().count(), 4);
    assert!(!text.contains(['\r', '\t', '\u{1b}', '\u{202e}']));
    for detail in [
        "Checking",
        "unavailable",
        "Conflicting verified successions",
    ] {
        assert!(text.contains(detail));
    }
    assert!(chat.resolve_knock(&rows, "ab").is_err());
    for (selector, code) in [
        ("a", "ambiguous-request"),
        ("b", "ambiguous-request"),
        ("be", "unknown-request"),
        ("01", "unknown-request"),
        ("ff", "unknown-request"),
    ] {
        let mut out = Vec::new();
        cancel_contact(&rows, selector, Mode::Plain, &mut out, |_| {
            panic!("not pending or ambiguous")
        })
        .unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .starts_with(&format!("error: {code} "))
        );
    }
    let mut out = Vec::new();
    cancel_contact(&rows, "AC", Mode::Plain, &mut out, |id| {
        assert_eq!(id, [0xac; 32]);
        Err(BlockingError::CommandRejected(
            CommandRejection::KnockRejected,
        ))
    })
    .unwrap();
    assert!(out.starts_with(b"error: unknown-request "));
    out.clear();
    cancel_contact(&rows, "AC", Mode::Plain, &mut out, |id| {
        assert_eq!(id, [0xac; 32]);
        Ok(1)
    })
    .unwrap();
    assert_eq!(out, format!("cancelled\t{}\n", "ac".repeat(32)).as_bytes());
}

#[test]
fn knock_outcomes_keep_installed_links_and_disable_wrong_side_actions() {
    use KnockDisposition::{Conflict, Expired};
    let root = tempfile::tempdir().unwrap();
    let requester = state(
        [1; 32],
        ConversationCapability::Writable,
        ContactRole::Requester,
    );
    let mut accepter = state(
        [2; 32],
        ConversationCapability::Writable,
        ContactRole::Accepter,
    );
    accepter.contact_origin.as_mut().unwrap().thread_id = [7; 32];
    let chat = chat(root.path(), vec![requester, accepter]);
    let window = Expired { retired: false };
    let mut rows = Knocks {
        waiting: vec![],
        links: vec![ContactLink {
            request_id: [3; 32],
            thread_id: [8; 32],
        }],
        outbound: vec![knock([8; 32]), knock([4; 32])],
        inbound: vec![knock([7; 32]), knock([5; 32])],
    };
    for row in rows.outbound.iter_mut().chain(&mut rows.inbound) {
        row.disposition = window;
    }
    for (disposition, status) in [
        (window, "reply-received"),
        (Expired { retired: true }, "expired"),
        (Conflict, "conflict"),
    ] {
        rows.outbound[0].disposition = disposition;
        if disposition != window {
            rows.outbound[0].intro = None;
        }
        let mut out = Vec::new();
        chat.knocks(&rows, Mode::Plain, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("knocks\t4"));
        for (direction, id, expected, intro) in [
            (
                "Outbound",
                8,
                status,
                if disposition == window { "hello" } else { "" },
            ),
            ("Outbound", 4, "expired", "hello"),
            ("Inbound", 7, "accepted", "hello"),
            ("Inbound", 5, "expired", "hello"),
        ] {
            assert_eq!(
                lines.next().unwrap(),
                format!(
                    "{direction}\t{}\t{}\t{expected}\t{intro}",
                    hex(&[id; 32]),
                    hex(&[9; 32])
                )
            );
        }
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "contact-link\t{}\t{}\t{}",
                hex(&[3; 32]),
                hex(&[8; 32]),
                hex(&requester.conv_id)
            )
        );
        assert!(lines.next().is_none());
        let mut out = Vec::new();
        chat.knocks(&rows, Mode::Interactive, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 4);
        for (line, state) in text.lines().zip([status, "expired", "accepted", "expired"]) {
            assert!(line.ends_with(&format!("[{state}]")));
        }
        assert!(!text.contains("/accept") && !text.contains("/cancel"));
        assert!(chat.resolve_knock(&rows, "08").is_err());
        assert!(chat.resolve_knock(&rows, "03").is_err());
        for selector in ["03", "08", "05"] {
            let mut out = Vec::new();
            cancel_contact(&rows, selector, Mode::Plain, &mut out, |_| {
                panic!("not pending")
            })
            .unwrap();
            assert!(out.starts_with(b"error: unknown-request "));
        }
    }
}

#[test]
fn contact_links_require_unique_installed_requester_origins_after_reopen() {
    use ConversationCapability::*;
    let root = tempfile::tempdir().unwrap();
    let first = state([4; 32], Writable, ContactRole::Requester);
    let mut second = state([3; 32], Undesignated, ContactRole::Requester);
    second.contact_origin.as_mut().unwrap().thread_id = [7; 32];
    let wrong_role = state([5; 32], Writable, ContactRole::Accepter);
    let candidate = state(first.conv_id, WaitingForRoot, ContactRole::Requester);
    let duplicate = state([6; 32], Writable, ContactRole::Requester);
    let rows = Knocks {
        waiting: vec![],
        inbound: vec![],
        outbound: vec![],
        links: vec![
            ContactLink {
                request_id: [1; 32],
                thread_id: [8; 32],
            },
            ContactLink {
                request_id: [2; 32],
                thread_id: [7; 32],
            },
        ],
    };
    for (installed, expected) in [
        (vec![second, candidate, wrong_role], "-".to_owned()),
        (vec![second, first, wrong_role], hex(&first.conv_id)),
        (vec![second, first, duplicate], "-".to_owned()),
    ] {
        let chat = chat(root.path(), installed);
        let mut out = Vec::new();
        chat.knocks(&rows, Mode::Plain, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "knocks\t0\ncontact-link\t{}\t{}\t{expected}\ncontact-link\t{}\t{}\t{}\n",
                hex(&[1; 32]),
                hex(&[8; 32]),
                hex(&[2; 32]),
                hex(&[7; 32]),
                hex(&second.conv_id)
            )
        );
    }
}

#[test]
fn accept_command_is_available() {
    assert!(
        input("/accept ab12").is_ok(),
        "a valid /accept selector must parse"
    );
}

#[test]
fn accept_parser_requires_one_hex_selector() {
    assert_eq!(input(" /accept aBcD "), Ok(Input::Accept("aBcD")));
    assert!(input(&format!("/accept {}", "f".repeat(64))).is_ok());
    for selector in ["", "ab cd", "airgraph1:ab", "\u{e9}", &"0".repeat(65)] {
        assert!(input(&format!("/accept {selector}")).is_err(), "{selector}");
    }
}

#[test]
fn knock_selection_uses_exact_or_unique_inbound_threads() {
    let root = tempfile::tempdir().unwrap();
    let chat = chat(root.path(), vec![]);
    let first = [0xab; 32];
    let mut second = first;
    second[4] = 0xcd;
    let outbound = [0x20; 32];
    let rows = Knocks {
        waiting: vec![],
        links: vec![],
        inbound: vec![knock(first), knock(second), knock(first)],
        outbound: vec![knock(outbound)],
    };
    assert_eq!(chat.resolve_knock(&rows, "ABABABABCD").unwrap(), second);
    assert_eq!(chat.resolve_knock(&rows, &hex(&first)).unwrap(), first);
    for (selector, code) in [
        ("abababab", "ambiguous-knock"),
        ("2020", "unknown-knock"),
        ("9090", "unknown-knock"),
    ] {
        assert_eq!(chat.resolve_knock(&rows, selector).unwrap_err().code, code);
    }
    let mut out = Vec::new();
    chat.knocks(&rows, Mode::Interactive, &mut out).unwrap();
    let output = String::from_utf8(out).unwrap();
    assert!(output.contains("Inbound ababababa from"));
    assert!(output.contains("Inbound ababababc from"));
}

#[test]
fn accept_reports_expiry_and_only_confirms_a_durable_local_row() {
    let root = tempfile::tempdir().unwrap();
    let mut chat = chat(root.path(), vec![]);
    let accepted = state(
        [1; 32],
        ConversationCapability::GenesisPending,
        ContactRole::Accepter,
    );
    let thread = accepted.contact_origin.unwrap().thread_id;
    let knocks = Knocks {
        waiting: vec![],
        links: vec![],
        inbound: vec![knock(thread)],
        outbound: vec![],
    };
    let mut out = Vec::new();
    for (rejection, code) in [
        (CommandRejection::KnockLifetimeOver, "expired-knock"),
        (CommandRejection::AcceptanceRejected, "acceptance-rejected"),
        (CommandRejection::AcceptanceFull, "acceptance-full"),
    ] {
        chat.accept("0808", &knocks, Mode::Plain, &mut out, |_| {
            Err(BlockingError::CommandRejected(rejection))
        })
        .unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with(&format!("error: {code} ")));
        assert!(chat.conversations.is_empty());
        out.clear();
    }
    chat.accept("0808", &knocks, Mode::Plain, &mut out, |id| {
        assert_eq!(id, thread);
        Ok(vec![accepted])
    })
    .unwrap();
    let output = String::from_utf8(out).unwrap();
    let conv_id = hex(&accepted.conv_id);
    assert_eq!(
        output,
        format!(
            "accepted\t{}\t{conv_id}\nconversation-changed\t{conv_id}\topening\tawaiting-proof\n",
            hex(&thread),
        )
    );

    let mut reopened = Chat::new(vec![accepted], root.path().join(FILE_NAME)).unwrap();
    let empty = Knocks {
        waiting: vec![],
        links: vec![],
        inbound: vec![],
        outbound: vec![],
    };
    let mut out = Vec::new();
    reopened
        .accept("0808", &empty, Mode::Plain, &mut out, |_| {
            panic!("a repeated accept must use the existing row")
        })
        .unwrap();
    assert_eq!(
        out,
        format!(
            "already-accepted\t{}\t{}\n",
            hex(&thread),
            hex(&accepted.conv_id)
        )
        .as_bytes()
    );
    assert_eq!(reopened.active, Some(accepted.conv_id));
    out.clear();
    reopened.knocks(&knocks, Mode::Plain, &mut out).unwrap();
    assert_eq!(
        out,
        format!(
            "knocks\t1\nInbound\t{}\t{}\taccepted\thello\n",
            hex(&thread),
            hex(&[9; 32])
        )
        .as_bytes()
    );
}

#[test]
fn queued_status_is_a_refresh_trigger_and_preserves_the_session_row() {
    let root = tempfile::tempdir().unwrap();
    let candidate = state(
        [1; 32],
        ConversationCapability::WaitingForRoot,
        ContactRole::Requester,
    );
    let installed = state(
        candidate.conv_id,
        ConversationCapability::Undesignated,
        ContactRole::Requester,
    );
    let mut chat = chat(root.path(), vec![candidate]);
    assert_eq!(chat.active, None);
    let mut out = Vec::new();
    let reply = NodeEvent::AcceptanceCandidate {
        thread_id: candidate.contact_origin.unwrap().thread_id,
        e_b: [10; 32],
        conv_id: candidate.conv_id,
        found_epoch: 0,
    };
    chat.event(owned(reply), Instant::now(), Mode::Plain, &mut out, || {
        Ok(vec![installed])
    })
    .unwrap();
    assert_eq!(chat.active, Some(candidate.conv_id));
    let output = String::from_utf8(out).unwrap();
    let mut lines = output.lines();
    assert!(lines.next().unwrap().starts_with("acceptance-candidate\t"));
    assert!(lines.next().unwrap().contains("\tready-for-first-send\t"));
    assert!(lines.next().is_none());

    let row = chat.conversations.get_mut(&candidate.conv_id).unwrap();
    row.unread = 3;
    row.log
        .append(Record::new(0, Direction::In, [11; 32], "saved".into()))
        .unwrap();
    row.probe = Some(probe::Batch::new(2));
    let mut out = Vec::new();
    chat.event(
        owned(NodeEvent::ConversationChanged(candidate)),
        Instant::now(),
        Mode::Plain,
        &mut out,
        || Ok(vec![installed]),
    )
    .unwrap();
    assert!(out.is_empty());
    let row = &chat.conversations[&candidate.conv_id];
    assert_eq!(row.state, installed);
    assert_eq!(row.unread, 3);
    assert_eq!(row.log.tail(1)[0].text, "saved");
    assert!(row.probe.is_some());
    assert_eq!(chat.active, Some(candidate.conv_id));
}

fn owned(event: NodeEvent) -> OwnedEvent {
    OwnedEvent {
        command: None,
        event,
    }
}

#[test]
fn receipt_before_discovery_refreshes_author_and_writes_only_peer_content() {
    let root = tempfile::tempdir().unwrap();
    let installed = state(
        [1; 32],
        ConversationCapability::Writable,
        ContactRole::Accepter,
    );
    let mut chat = chat(root.path(), vec![]);
    let message = |author_cert, entry_id| {
        owned(NodeEvent::Message {
            conv_id: installed.conv_id,
            author_cert,
            entry_id,
            position: airgraph_core::stream::Position {
                epoch: 1,
                counter: 0,
            },
            payload: b"hello".to_vec(),
        })
    };
    let mut out = Vec::new();
    assert_eq!(
        chat.event(
            message(installed.local_author.unwrap(), [12; 32]),
            Instant::now(),
            Mode::Plain,
            &mut out,
            || Ok(vec![installed]),
        )
        .unwrap(),
        Some([12; 32])
    );
    assert!(
        chat.conversations[&installed.conv_id]
            .log
            .tail(1)
            .is_empty()
    );
    assert_eq!(
        chat.event(
            message([13; 32], [14; 32]),
            Instant::now(),
            Mode::Plain,
            &mut out,
            || { panic!("the installed row is already known") }
        )
        .unwrap(),
        Some([14; 32])
    );
    assert_eq!(
        chat.conversations[&installed.conv_id].log.tail(1)[0].text,
        "hello"
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .ends_with("01010101: hello")
    );
}

#[test]
fn send_admission_refreshes_unknown_and_held_targets_once() {
    use ConversationCapability::*;
    let root = tempfile::tempdir().unwrap();
    let id = [1; 32];
    let waiting = state(id, WaitingForRoot, ContactRole::Requester);
    let mut chat = chat(root.path(), vec![]);
    let mut out = Vec::new();
    let result = chat
        .admit_send(SendTarget::Selector("0101"), Mode::Plain, &mut out, || {
            Ok(vec![waiting])
        })
        .unwrap();
    assert!(result.is_none());
    assert!(
        String::from_utf8_lossy(&out)
            .lines()
            .last()
            .unwrap()
            .starts_with("error: awaiting-witness ")
    );
    for (capability, role, code) in [
        (GenesisPending, ContactRole::Accepter, "opening-pending"),
        (OpeningFailed, ContactRole::Requester, "opening-failed"),
        (Listener, ContactRole::Requester, "listener"),
    ] {
        out.clear();
        let latest = state(id, capability, role);
        let result = chat
            .admit_send(SendTarget::Id(id), Mode::Plain, &mut out, || {
                Ok(vec![latest])
            })
            .unwrap();
        assert!(result.is_none());
        assert!(
            String::from_utf8_lossy(&out)
                .lines()
                .last()
                .unwrap()
                .starts_with(&format!("error: {code} "))
        );
    }
    let latest = state(id, Undesignated, ContactRole::Requester);
    assert_eq!(
        chat.admit_send(SendTarget::Active, Mode::Interactive, &mut out, || Ok(
            vec![latest]
        ))
        .unwrap(),
        Some(latest)
    );
    assert!(chat.pending.items.is_empty());
    assert!(send_hold(state(id, GenesisPending, ContactRole::Requester)).is_none());
}

#[test]
fn failed_opening_retains_the_matched_text_and_never_creates_history() {
    let root = tempfile::tempdir().unwrap();
    let id = [1; 32];
    let mut chat = chat(
        root.path(),
        vec![state(
            id,
            ConversationCapability::GenesisPending,
            ContactRole::Requester,
        )],
    );
    let key = chat
        .pending
        .stage(&chat.history_directory, id, "queued".into())
        .unwrap();
    let command = CommandId(42);
    chat.pending.items.get_mut(&key).unwrap().command = Some(command);
    let mut out = Vec::new();
    chat.event(
        OwnedEvent {
            command: Some(command),
            event: NodeEvent::PublishRejected {
                conv_id: id,
                rejection: CommandRejection::OpeningFailed,
            },
        },
        Instant::now(),
        Mode::Plain,
        &mut out,
        || panic!("a correlated failure does not need a snapshot"),
    )
    .unwrap();
    let pending = &chat.pending.items[&key];
    assert_eq!(pending.text, "queued");
    assert_eq!(pending.command, None);
    let output = String::from_utf8(out).unwrap();
    assert!(output.starts_with("error: opening-failed "));
    assert!(output.contains(&hex(&id)));
    assert!(output.contains("retained locally"));
    assert!(chat.conversations[&id].log.tail(1).is_empty());
}

#[test]
fn local_first_send_gate_preserves_pending_keys_until_ring_ready() {
    let root = tempfile::tempdir().unwrap();
    let id = [1; 32];
    let writer = state(
        id,
        ConversationCapability::Undesignated,
        ContactRole::Requester,
    );
    let mut chat = chat(root.path(), vec![writer]);
    let key = chat
        .pending
        .stage(&chat.history_directory, id, "previous send".into())
        .unwrap();
    chat.local_first = true;
    let mut out = Vec::new();
    assert!(
        chat.admit_send(SendTarget::Id(id), Mode::Plain, &mut out, || {
            panic!("startup fence must precede writer lookup")
        })
        .unwrap()
        .is_none()
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .starts_with("error: network-starting ")
    );
    assert_eq!(chat.pending.items.len(), 1);
    assert_eq!(chat.pending.items[&key].text, "previous send");
    assert!(chat.pending.items[&key].command.is_none());
    chat.ready = true;
    assert_eq!(
        chat.admit_send(SendTarget::Id(id), Mode::Plain, &mut Vec::new(), || panic!(
            "cached writer"
        ))
        .unwrap(),
        Some(writer)
    );
    let reopened = PendingSends::load(&chat.history_directory).unwrap();
    assert_eq!(reopened.items.len(), 1);
    assert!(reopened.items.contains_key(&key));
}

#[test]
fn commit_waiting_for_root_refreshes_before_attaching_exact_history() {
    let root = tempfile::tempdir().unwrap();
    let id = [1; 32];
    let waiting = state(
        id,
        ConversationCapability::WaitingForRoot,
        ContactRole::Requester,
    );
    let mut chat = chat(root.path(), vec![waiting]);
    let key = chat
        .pending
        .stage(&chat.history_directory, id, "pending".into())
        .unwrap();
    let entry_id = [5; 32];
    let receipt = || {
        owned(NodeEvent::PublishCommitted {
            conv_id: id,
            key,
            entry_id,
            position: airgraph_core::stream::Position {
                epoch: 1,
                counter: 0,
            },
        })
    };
    let mut out = Vec::new();
    chat.event(receipt(), Instant::now(), Mode::Plain, &mut out, || {
        Ok(vec![waiting])
    })
    .unwrap();
    assert!(chat.pending.items.contains_key(&key));
    assert!(chat.conversations[&id].log.tail(1).is_empty());
    assert!(String::from_utf8_lossy(&out).starts_with("error: unattributed-commit "));
    let failed = state(
        id,
        ConversationCapability::OpeningFailed,
        ContactRole::Requester,
    );
    chat.event(receipt(), Instant::now(), Mode::Plain, &mut out, || {
        Ok(vec![failed])
    })
    .unwrap();
    assert!(chat.pending.items.is_empty());
    let [record] = chat.conversations[&id].log.tail(1) else {
        panic!("the original exact key should still reconcile");
    };
    assert_eq!(record.text, "pending");
    assert_eq!(record.entry_id, hex(&entry_id));
    assert_eq!(record.dir, Direction::Out);
}

#[test]
fn full_ids_win_over_nicknames_and_plain_incoming_targets_still_resolve() {
    let root = tempfile::tempdir().unwrap();
    let a = [0xab; 32];
    let mut b = a;
    b[4] = 0xcd;
    let mut chat = chat(
        root.path(),
        vec![
            state(a, ConversationCapability::Writable, ContactRole::Requester),
            state(b, ConversationCapability::Writable, ContactRole::Requester),
        ],
    );
    chat.rename(&hex(&a), &hex(&b)).unwrap();
    assert_eq!(chat.resolve(&hex(&b), true).unwrap(), b);
    assert_eq!(chat.incoming_label(&a, Mode::Plain).as_ref(), hex(&a));
    let mut output = Vec::new();
    chat.list(Mode::Plain, &mut output).unwrap();
    let list = String::from_utf8(output).unwrap();
    assert_eq!(list.lines().next(), Some("conversations\t2"));
    let lines: Vec<_> = list.lines().skip(1).collect();
    assert_eq!(lines.len(), 2);
    for (line, (id, origin)) in lines.into_iter().zip([(a, "named"), (b, "unnamed")]) {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields.len(), 8);
        assert_eq!(fields[6], hex(&id));
        assert_eq!(fields[7], origin);
    }
}
