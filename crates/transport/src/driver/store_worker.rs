//! The store thread is the sole owner of its state. The queue, not the store,
//! is shared; no queue lock spans a job. Submissions outlive canceled polls.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use tokio::sync::oneshot;

type Work<T> = Box<dyn FnOnce(&mut T) + Send>;

struct Queue<T> {
    foreground: VecDeque<Work<T>>,
    cleanup: VecDeque<Work<T>>,
    closed: bool,
}

type Mailbox<T> = (Mutex<Queue<T>>, Condvar);

pub(super) struct StoreWorker<T> {
    mailbox: Arc<Mailbox<T>>,
    thread: Option<JoinHandle<()>>,
}

impl<T: Send + 'static> StoreWorker<T> {
    pub(super) fn open<B: Send + 'static, E: From<io::Error> + Send + 'static>(
        initialize: impl FnOnce() -> Result<(T, B), E> + Send + 'static,
    ) -> Result<(Self, B), E> {
        let mailbox = Arc::new((
            Mutex::new(Queue {
                foreground: VecDeque::new(),
                cleanup: VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        let owned = Arc::clone(&mailbox);
        let (announce, ready) = std::sync::mpsc::sync_channel(0);
        let thread = thread::Builder::new()
            .name("airgraph-store".into())
            .spawn(move || match initialize() {
                Ok((mut state, boot)) => {
                    if announce.send(Ok(boot)).is_ok() {
                        Self::drive(&owned, &mut state);
                    }
                }
                Err(error) => {
                    let _ = announce.send(Err(error));
                }
            })?;
        let worker = Self {
            mailbox,
            thread: Some(thread),
        };
        let boot = ready.recv().map_err(io::Error::other)??;
        Ok((worker, boot))
    }

    fn drive(mailbox: &Mailbox<T>, state: &mut T) {
        // If a job panics, disconnect every outstanding receipt rather than
        // leaving the owner blocked on a job the worker can no longer run.
        struct Close<'a, T>(&'a Mailbox<T>);
        impl<T> Drop for Close<'_, T> {
            fn drop(&mut self) {
                let mut queue = self.0.0.lock().unwrap_or_else(|err| err.into_inner());
                queue.closed = true;
                queue.foreground.clear();
                queue.cleanup.clear();
            }
        }
        let _close = Close(mailbox);
        let mut cleanup_turn = false;
        while let Some(job) = Self::take_work(mailbox, &mut cleanup_turn) {
            job(state);
        }
    }

    fn take_work(mailbox: &Mailbox<T>, cleanup_turn: &mut bool) -> Option<Work<T>> {
        let (queue, wake) = mailbox;
        let mut queue = queue.lock().expect("store queue");
        loop {
            if *cleanup_turn && let Some(job) = queue.cleanup.pop_front() {
                *cleanup_turn = false;
                return Some(job);
            }
            if let Some(job) = queue.foreground.pop_front() {
                *cleanup_turn = true;
                return Some(job);
            }
            if let Some(job) = queue.cleanup.pop_front() {
                *cleanup_turn = false;
                return Some(job);
            }
            if queue.closed {
                return None;
            }
            queue = wake.wait(queue).expect("store queue");
        }
    }

    pub(super) fn submit<R: Send + 'static>(
        &self,
        cleanup: bool,
        work: impl FnOnce(&mut T) -> R + Send + 'static,
    ) -> oneshot::Receiver<R> {
        let (reply, result) = oneshot::channel();
        let (queue, wake) = &*self.mailbox;
        let mut queue = queue.lock().expect("store queue");
        if !queue.closed {
            let waiting = if cleanup {
                &mut queue.cleanup
            } else {
                &mut queue.foreground
            };
            waiting.push_back(Box::new(move |state| {
                let _ = reply.send(work(state));
            }));
            wake.notify_one();
        }
        result
    }
}

impl<T> Drop for StoreWorker<T> {
    fn drop(&mut self) {
        let (queue, wake) = &*self.mailbox;
        queue.lock().unwrap_or_else(|err| err.into_inner()).closed = true;
        wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use airgraph_store::{
        ArchiveCheckpoint, Boundary, BoxBody, BoxHeader, BoxRole, BoxWrite, CutPoint, DurableBytes,
        ErrorKind, FactUpdate, FileStore, OpenMode, Operation, StoreLimits, box_body_hash,
    };
    use std::sync::mpsc;
    use std::time::Duration;

    fn image(n: u8) -> DurableBytes {
        DurableBytes::new(1, vec![n])
    }

    fn limits() -> StoreLimits {
        StoreLimits {
            max_state_bytes: 64,
        }
    }

    fn header(expires: u64) -> BoxHeader {
        BoxHeader {
            own_commit: None,
            role: BoxRole::Tenant,
            protocol_id: [7; 32],
            shelf: [8; 34],
            placement: [9; 34],
            expires,
            conversation: None,
            ring: [0; 9],
        }
    }

    const OLD: &[u8] = b"committed archive bytes";
    const NEW: &[u8] = b"later archive bytes";

    #[test]
    fn r3_store_worker_body_reader_rejects_new_objects_and_pins_removed_ones() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        let open_path = path.clone();
        let (worker, old) = StoreWorker::open(move || -> io::Result<_> {
            let mut store =
                FileStore::open_exclusive(open_path, OpenMode::Create(image(0)), limits())
                    .map_err(io::Error::other)?;
            store.write_box(header(10), OLD).unwrap();
            let reader = store.committed_box_reader().unwrap();
            Ok((store, reader))
        })
        .unwrap();
        let current = worker
            .submit(false, |store| {
                store.write_box(header(100), NEW).unwrap();
                store.decide_box_expiry(10).unwrap();
                store.committed_box_reader().unwrap()
            })
            .blocking_recv()
            .unwrap();
        worker
            .submit(true, |store| store.service_cleanup().unwrap())
            .blocking_recv()
            .unwrap();
        assert_eq!(old.read(box_body_hash(OLD)).unwrap(), OLD);
        assert!(old.read(box_body_hash(NEW)).is_err());
        assert!(current.read(box_body_hash(OLD)).is_err());
        assert_eq!(current.read(box_body_hash(NEW)).unwrap(), NEW);
        drop(old);
        assert!(
            !worker
                .submit(true, |store| {
                    store.service_cleanup().unwrap();
                    store.has_cleanup()
                })
                .blocking_recv()
                .unwrap()
        );
        drop(worker);
        assert_eq!(
            FileStore::open_exclusive(&path, OpenMode::Existing, limits())
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Locked
        );
        drop(current);
        assert!(FileStore::open_exclusive(path, OpenMode::Existing, limits()).is_ok());
    }

    const CRASH_CUTS: [CutPoint; 6] = [
        CutPoint {
            operation: Operation::BoxBodyBarrier,
            boundary: Boundary::Before,
        },
        CutPoint {
            operation: Operation::BoxBodyBarrier,
            boundary: Boundary::After,
        },
        CutPoint {
            operation: Operation::BoxReferenceBarrier,
            boundary: Boundary::After,
        },
        CutPoint {
            operation: Operation::Replace,
            boundary: Boundary::Before,
        },
        CutPoint {
            operation: Operation::Replace,
            boundary: Boundary::After,
        },
        CutPoint {
            operation: Operation::Ack,
            boundary: Boundary::Before,
        },
    ];

    #[test]
    fn grouped_crash_child() {
        let Some(path) = std::env::var_os("AIRGRAPH_R3_WORKER_TEST_ROOT") else {
            return;
        };
        let index: usize = std::env::var("AIRGRAPH_R3_WORKER_TEST_CUT")
            .unwrap()
            .parse()
            .unwrap();
        let cut = CRASH_CUTS[index];
        let (worker, ()) = StoreWorker::open(move || -> io::Result<_> {
            let mut store = FileStore::open_exclusive(path, OpenMode::Existing, limits())
                .map_err(io::Error::other)?;
            store.set_test_faults(Box::new(move |point| {
                if point == cut {
                    std::process::exit(86);
                }
                Ok(())
            }));
            Ok((store, ()))
        })
        .unwrap();
        worker
            .submit(false, |store| {
                store.replace_checkpoint(ArchiveCheckpoint {
                    state: image(1),
                    facts: FactUpdate::Unchanged,
                    writes: &[BoxWrite {
                        header: header(100),
                        body: BoxBody::New(NEW),
                    }],
                    removals: &[],
                })
            })
            .blocking_recv()
            .unwrap()
            .unwrap();
        panic!("worker never reached {cut:?}");
    }

    #[test]
    fn r3_store_worker_process_exit_body_reference_image_cuts() {
        for (index, cut) in CRASH_CUTS.iter().enumerate() {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("store");
            drop(
                FileStore::open_exclusive(
                    &path,
                    OpenMode::CreateWithOrdinalProof(image(0)),
                    limits(),
                )
                .unwrap(),
            );
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(module_path!(), "::grouped_crash_child")
                        .split_once("::")
                        .unwrap()
                        .1,
                    "--nocapture",
                ])
                .env("AIRGRAPH_R3_WORKER_TEST_ROOT", &path)
                .env("AIRGRAPH_R3_WORKER_TEST_CUT", index.to_string())
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(86), "{cut:?}: {:?}", child);
            let store = FileStore::open_exclusive(path, OpenMode::Existing, limits()).unwrap();
            let installed = index >= 4;
            assert_eq!(
                store.recover_metadata().unwrap().state.as_slice(),
                &[u8::from(installed)],
                "{cut:?}"
            );
            assert_eq!(
                store.box_files().unwrap().count(),
                usize::from(installed),
                "{cut:?}"
            );
            if installed {
                assert_eq!(store.read_box_body(box_body_hash(NEW)).unwrap(), NEW);
            }
        }
    }

    #[test]
    fn f1_compaction_interleaves_cleanup_with_ordered_foreground() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        let limits = limits();
        let open_path = path.clone();
        let (worker, ()) = StoreWorker::open(move || -> io::Result<_> {
            let store = FileStore::open_exclusive(open_path, OpenMode::Create(image(0)), limits)
                .map_err(io::Error::other)?;
            Ok((store, ()))
        })
        .unwrap();
        let (syncing, at_cut) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let first = worker.submit(false, |store| {
            store.set_test_faults(Box::new(move |point: airgraph_store::CutPoint| {
                if point
                    == (airgraph_store::CutPoint {
                        operation: airgraph_store::Operation::FileSync,
                        boundary: airgraph_store::Boundary::Before,
                    })
                    && syncing.send(()).is_ok()
                {
                    held.recv_timeout(Duration::from_secs(5)).unwrap();
                }
                Ok(())
            }));
            let receipt = store.replace_durable(image(1)).unwrap();
            store.set_test_faults(Box::new(|_| Ok(())));
            receipt.transaction
        });
        at_cut.recv_timeout(Duration::from_secs(5)).unwrap();
        let cleanup = worker.submit(true, |store| {
            let before = store.recover_metadata().unwrap();
            store.service_cleanup().unwrap();
            before.state.as_slice()[0]
        });
        let second = worker.submit(false, |store| {
            assert_eq!(store.recover_metadata().unwrap().state.as_slice(), &[1]);
            store.replace_durable(image(2)).unwrap().transaction
        });
        let third = worker.submit(false, |store| {
            assert_eq!(store.recover_metadata().unwrap().state.as_slice(), &[2]);
            store.replace_durable(image(3)).unwrap().transaction
        });
        release.send(()).unwrap();
        drop(at_cut);
        drop(worker); // hand back the exclusive lock only after the jobs finish
        let [one, two, three] = [first, second, third].map(|x| x.blocking_recv().unwrap());
        assert!(one < two && two < three);
        assert_eq!(cleanup.blocking_recv().unwrap(), 1);
        let reopened = FileStore::open_exclusive(path, OpenMode::Existing, limits).unwrap();
        assert_eq!(reopened.recover_metadata().unwrap().state.as_slice(), &[3]);
    }
}
