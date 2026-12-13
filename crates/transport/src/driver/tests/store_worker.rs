use super::*;
use std::{sync::mpsc, thread};
use tokio::sync::oneshot;

const WATCHDOG: Duration = Duration::from_secs(5);

/// Hold the next real image sync, not a synthetic receipt notification. The
/// controller releases it on observation, or on watchdog expiry to let a red
/// baseline finish. The assertion is on the ordering of those two messages.
pub(super) struct HeldImage {
    pub entered: oneshot::Receiver<()>,
    pub observed: mpsc::Sender<()>,
    verifier: thread::JoinHandle<bool>,
}

impl HeldImage {
    pub fn on(node: &Node) -> Self {
        node.store_fixture(|durable| Self::new(&mut durable.store))
    }

    fn new(store: &mut FileStore) -> Self {
        let (reached, enter) = mpsc::channel();
        let (announce, entered) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let (observed, observation) = mpsc::channel();
        let mut cut = Some((reached, announce));
        store.set_test_faults(Box::new(move |point| {
            if point
                == (CutPoint {
                    operation: Operation::FileSync,
                    boundary: Boundary::Before,
                })
                && let Some((reached, announce)) = cut.take()
            {
                reached.send(()).unwrap();
                announce.send(()).unwrap();
                released.recv_timeout(WATCHDOG * 3).unwrap();
            }
            Ok(())
        }));
        let verifier = thread::spawn(move || {
            enter
                .recv_timeout(WATCHDOG)
                .expect("later image never entered the sync cut");
            let before_release = observation.recv_timeout(WATCHDOG).is_ok();
            release.send(()).unwrap();
            before_release
        });
        Self {
            entered,
            observed,
            verifier,
        }
    }

    pub fn join(self) -> bool {
        self.verifier.join().unwrap()
    }
}
