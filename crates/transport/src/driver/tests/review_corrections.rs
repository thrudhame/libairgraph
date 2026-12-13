use super::*;
use crate::udp::SocketOperation;
use std::{future::Future, io, path::Path, sync::mpsc};

const WATCHDOG: Duration = Duration::from_secs(5);

fn open_node(path: &Path, wall: Arc<AtomicU64>) -> Node {
    let mut options = recognition_reopen::history_options(path, &[context(0).ring]);
    options.create = true;
    Node::open_with_wall_clock(options, STORE_MEASURING_LINE, wall).unwrap()
}

fn submit_start(node: &mut Node) {
    node.running = true;
    node.command(Command::Start).unwrap();
    assert!(node.store_busy());
}

fn warning() -> ReadyDatagram {
    (
        context(0).ring,
        Ok(DatagramRead::Warning(SocketError {
            operation: SocketOperation::Receive,
            error: io::ErrorKind::ConnectionReset.into(),
        })),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn r3_review_expiry_survives_wall_rollback_during_held_image() {
    let root = tempfile::tempdir().unwrap();
    let wall = Arc::new(AtomicU64::new(1000));
    let mut node = open_node(&root.path().join("node"), Arc::clone(&wall));
    let file = node.edit_store_fixture(|durable| {
        durable
            .store
            .write_box(
                BoxHeader {
                    own_commit: None,
                    role: BoxRole::Tenant,
                    protocol_id: [7; 32],
                    shelf: [8; 34],
                    placement: [9; 34],
                    expires: 1010,
                    conversation: None,
                    ring: [0; 9],
                },
                b"expiry decision fixture",
            )
            .unwrap()
    });
    assert_eq!(node.cut.expiry, Some(1010));
    let mut held = store_worker::HeldImage::on(&node);
    submit_start(&mut node);
    (&mut held.entered).await.unwrap();
    wall.store(1010, Ordering::Relaxed);
    node.advance_calendar().unwrap();
    assert!(node.cut.reader.read(file.body).is_ok());
    wall.store(1000, Ordering::Relaxed);
    held.observed.send(()).unwrap();
    assert!(held.join());
    node.wait_fixture().unwrap();
    assert_eq!(
        node.cut.expiry, None,
        "the observed decision was lost on rollback"
    );
    assert!(node.cut.reader.read(file.body).is_err());
    assert_eq!(
        node.store_fixture(|durable| durable.store.box_files().unwrap().count()),
        0
    );
}

#[tokio::test(flavor = "current_thread")]
async fn r3_review_expired_poll_settles_original_work_without_later_receive() {
    let root = tempfile::tempdir().unwrap();
    let mut node = open_node(&root.path().join("node"), Arc::new(AtomicU64::new(1000)));
    let mut held = store_worker::HeldImage::on(&node);
    submit_start(&mut node);
    (&mut held.entered).await.unwrap();
    let receives = Arc::new(AtomicUsize::new(0));
    let reads = Arc::clone(&receives);
    node.receive_fixture = Some(Box::new(move || {
        (reads.fetch_add(1, Ordering::Relaxed) == 1).then(warning)
    }));
    let output = {
        let mut poll = std::pin::pin!(node.poll_output(Duration::ZERO));
        poll_fn(|cx| {
            assert!(
                poll.as_mut().poll(cx).is_pending(),
                "empty before the original receipt"
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(
            receives.load(Ordering::Relaxed),
            1,
            "zero wait owes its initial receive turn"
        );
        held.observed.send(()).unwrap();
        assert!(held.join());
        poll.await.unwrap()
    };
    assert!(
        !matches!(output, Some(Output::PollWarning(_))),
        "later receive entered expired poll"
    );
    assert_eq!(
        receives.load(Ordering::Relaxed),
        1,
        "expired poll entered receive again"
    );
    assert!(!node.store_busy());
    assert!(
        node.network_permitted(),
        "the original receipt did not release Start"
    );
    assert!(matches!(
        node.poll_output(Duration::ZERO).await,
        Ok(Some(Output::PollWarning(_)))
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn r3_review_ready_foreground_is_reaped_before_receive_drains() {
    let root = tempfile::tempdir().unwrap();
    let mut node = open_node(&root.path().join("node"), Arc::new(AtomicU64::new(1000)));
    node.start().await.unwrap();
    while node.poll_output(Duration::ZERO).await.unwrap().is_some() {}
    let initial = node.last_receipt;
    let mut held = store_worker::HeldImage::on(&node);
    node.command(Command::Airplane(true)).unwrap();
    (&mut held.entered).await.unwrap();
    // A queued worker sentinel can only run after the prior reply was sent.
    let (published, receipt_ready) = mpsc::channel();
    let sentinel = node
        .worker
        .submit(true, move |_| published.send(()).unwrap());
    let release = held.observed.clone();
    // A finite backlog is enough to prove ordering and lets red finish.
    let reads = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reads);
    node.receive_fixture = Some(Box::new(move || {
        match count.fetch_add(1, Ordering::Relaxed) {
            0 => {
                release.send(()).unwrap();
                receipt_ready.recv_timeout(WATCHDOG).unwrap();
                Some(warning())
            }
            1..=8 => Some((context(0).ring, Err(MoverError::Limit))),
            _ => None,
        }
    }));
    node.service_turn_owed = true;
    let output = node.poll_output(Duration::ZERO).await.unwrap();
    sentinel.await.unwrap();
    assert!(held.join());
    assert!(
        matches!(
            output,
            Some(Output::Event(OwnedEvent {
                event: NodeEvent::Offline { airplane: true },
                ..
            }))
        ),
        "durable Offline waited for the socket drain: {output:?}"
    );
    assert_eq!(node.last_receipt.1, initial.1 + 1);
    assert_eq!(
        reads.load(Ordering::Relaxed),
        1,
        "the receive drain did not yield to the receipt"
    );
    assert!(
        node.service_turn_owed,
        "a partial receive phase paid the turn debt"
    );
}

async fn both_completions(fail_image: bool) {
    let root = tempfile::tempdir().unwrap();
    let mut node = open_node(&root.path().join("node"), Arc::new(AtomicU64::new(1000)));
    let initial = node.last_receipt;
    let (entered, at_image) = mpsc::channel();
    let (release, released) = mpsc::channel();
    node.store_fixture(move |durable| {
        let mut entered = Some(entered);
        durable.store.set_test_faults(Box::new(move |point| {
            if point
                == (CutPoint {
                    operation: Operation::FileSync,
                    boundary: Boundary::Before,
                })
                && let Some(entered) = entered.take()
            {
                entered.send(()).unwrap();
                released.recv_timeout(WATCHDOG).unwrap();
                if fail_image {
                    return Err(io::Error::other("foreground image failure"));
                }
            }
            Ok(())
        }));
    });
    submit_start(&mut node);
    at_image.recv_timeout(WATCHDOG).unwrap();
    node.cleanup_reply = Some(StoreReply::new(node.worker.submit(true, |_| {
        Err(io::Error::other("cleanup slice failure").into())
    })));
    release.send(()).unwrap();
    poll_fn(|cx| node.cleanup_reply.as_mut().unwrap().poll_ready(cx)).await;
    assert!(
        node.foreground.as_mut().unwrap().1.is_ready(),
        "both replies must be ready"
    );

    node.events.push_back(Output::PollWarning(SocketError {
        operation: SocketOperation::Receive,
        error: io::ErrorKind::ConnectionReset.into(),
    }));
    node.service_turn_owed = true;
    assert!(matches!(
        node.poll_output(Duration::ZERO).await,
        Ok(Some(Output::PollWarning(_)))
    ));
    let error = node.poll_output(Duration::ZERO).await.unwrap_err();
    assert!(matches!(
        node.poll_output(Duration::ZERO).await,
        Err(DriverError::PollStopped)
    ));
    if fail_image {
        assert!(
            error.to_string().contains("foreground image failure"),
            "masked error: {error:?}"
        );
        assert_eq!(node.last_receipt, initial);
        assert!(node.fenced && !node.network_permitted());
        assert!(
            node.core
                .step(
                    Input::ClockAdvanced,
                    node.clock.sample().unwrap(),
                    &mut OsEntropy
                )
                .is_err(),
            "core did not receive the exact PersistenceFailed transaction"
        );
    } else {
        assert!(
            error.to_string().contains("cleanup slice failure"),
            "wrong error: {error:?}"
        );
        assert_eq!(node.last_receipt.1, initial.1 + 1);
        assert!(
            node.network_permitted(),
            "cleanup error bypassed durable Start release"
        );
        assert!(
            node.movers
                .values()
                .any(|mover| mover.local_addr().is_some())
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn r3_review_cleanup_failure_does_not_mask_ready_success() {
    both_completions(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn r3_review_cleanup_failure_does_not_mask_ready_failure() {
    both_completions(true).await;
}
