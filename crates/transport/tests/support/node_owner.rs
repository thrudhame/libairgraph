//! Test-only owner loop. A node, its runtime and any thread-local observers
//! live on one thread. The controller merges reports, not poll completions.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, oneshot};

type Job<T> = Box<dyn FnOnce(&Runtime, &mut T) + Send>;
type Continuation<T> = Option<Job<T>>;

enum Command<T> {
    Call(Job<T>),
    EnablePolling,
    Drain(Option<Job<T>>),
}

pub enum Report<T, E> {
    Output(Delivery<T, E>),
    Closed(usize),
    Failed(usize),
}

pub struct Delivery<T, E> {
    pub owner: usize,
    pub ordinal: u64,
    pub at: Duration,
    pub output: E,
    pub next: NextPoll<T>,
}

/// Per-owner credit: inspect an exact output before deciding what happens on
/// that owner before its next poll. Never makes other owners wait for an ACK.
pub struct NextPoll<T>(oneshot::Sender<Continuation<T>>);

impl<T> NextPoll<T> {
    pub fn resume(self) {
        self.complete(None);
    }

    pub fn then(self, run: impl FnOnce(&Runtime, &mut T) + Send + 'static) {
        self.complete(Some(Box::new(run)));
    }

    pub fn call<R: Send + 'static>(
        self,
        run: impl FnOnce(&Runtime, &mut T) -> R + Send + 'static,
    ) -> oneshot::Receiver<R> {
        let (job, reply) = reply_to(run);
        self.complete(Some(job));
        reply
    }

    fn complete(self, action: Continuation<T>) {
        assert!(
            self.0.send(action).is_ok(),
            "owner lost output credit or action"
        );
    }
}

fn reply_to<T, R: Send + 'static>(
    run: impl FnOnce(&Runtime, &mut T) -> R + Send + 'static,
) -> (Job<T>, oneshot::Receiver<R>) {
    let (reply, result) = oneshot::channel();
    let job = Box::new(move |runtime: &Runtime, node: &mut T| {
        assert!(
            reply.send(run(runtime, node)).is_ok(),
            "owner reply abandoned"
        );
    });
    (job, result)
}

pub struct Owner<T> {
    commands: mpsc::UnboundedSender<Command<T>>,
    abort: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl<T: 'static> Owner<T> {
    /// Open and poll on the new thread. Polling is disabled until explicitly
    /// enabled so the controller can preserve startup/wall-clock ordering.
    pub fn spawn<E: Send + 'static>(
        owner: usize,
        name: String,
        origin: Instant,
        reports: mpsc::UnboundedSender<Report<T, E>>,
        open: impl FnOnce(&Runtime) -> T + Send + 'static,
        poll: impl FnMut(&Runtime, &mut T) -> Option<E> + Send + 'static,
    ) -> Self {
        let (commands, inbox) = mpsc::unbounded_channel();
        let (abort, cancelled) = oneshot::channel();
        let worker = thread::Builder::new()
            .name(name)
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
                    let mut node = open(&runtime);
                    let drained = service(
                        &runtime,
                        &mut node,
                        poll,
                        inbox,
                        cancelled,
                        |ordinal, output| {
                            let at = origin.elapsed();
                            let (send, receive) = oneshot::channel();
                            let message = Report::Output(Delivery {
                                owner,
                                ordinal,
                                at,
                                output,
                                next: NextPoll(send),
                            });
                            assert!(
                                reports.send(message).is_ok(),
                                "controller lost owner output"
                            );
                            receive
                        },
                    );
                    drop(node);
                    if drained {
                        assert!(
                            reports.send(Report::Closed(owner)).is_ok(),
                            "controller lost owner close"
                        );
                    }
                }));
                if let Err(cause) = result {
                    // A different owner can keep the merged channel open, so
                    // a failed worker must actively wake the controller.
                    let _ = reports.send(Report::Failed(owner));
                    resume_unwind(cause);
                }
            })
            .unwrap();
        Self {
            commands,
            abort: Some(abort),
            worker: Some(worker),
        }
    }

    pub fn call<R: Send + 'static>(
        &self,
        run: impl FnOnce(&Runtime, &mut T) -> R + Send + 'static,
    ) -> oneshot::Receiver<R> {
        let (job, reply) = reply_to(run);
        self.submit(Command::Call(job));
        reply
    }

    pub fn enable_polling(&self) {
        self.submit(Command::EnablePolling);
    }

    /// Last command: forward every output through the first empty poll (with
    /// normal per-output actions), then drop the node. No Node::stop that
    /// would change the workload's existing drop/reopen semantics.
    pub fn drain(&self) {
        self.submit(Command::Drain(None));
    }

    /// Sample the drained owner's state immediately before drop.
    pub fn drain_with<R: Send + 'static>(
        &self,
        run: impl FnOnce(&Runtime, &mut T) -> R + Send + 'static,
    ) -> oneshot::Receiver<R> {
        let (job, reply) = reply_to(run);
        self.submit(Command::Drain(Some(job)));
        reply
    }

    fn submit(&self, command: Command<T>) {
        assert!(
            self.commands.send(command).is_ok(),
            "owner command lane closed"
        );
    }

    /// Call after receiving this owner's Closed, which follows all its output.
    pub fn join(mut self) {
        self.worker.take().unwrap().join().unwrap();
    }
}

impl<T> Drop for Owner<T> {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            // Failure cleanup only. Explicit drain/join is the success path.
            let _ = self.abort.take().unwrap().send(());
            let result = worker.join();
            if !thread::panicking() {
                result.unwrap();
                panic!("node owner dropped without drain/join");
            }
        }
    }
}

fn service<T, E>(
    runtime: &Runtime,
    node: &mut T,
    mut poll: impl FnMut(&Runtime, &mut T) -> Option<E>,
    mut inbox: mpsc::UnboundedReceiver<Command<T>>,
    mut abort: oneshot::Receiver<()>,
    mut deliver: impl FnMut(u64, E) -> oneshot::Receiver<Continuation<T>>,
) -> bool {
    let mut polling = false;
    let mut draining = None;
    let mut command = None;
    let mut ordinal = 0;
    loop {
        if !matches!(abort.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return false;
        }
        if draining.is_none() {
            match command.take().or_else(|| inbox.try_recv().ok()) {
                Some(Command::Call(job)) => {
                    job(runtime, node);
                    continue;
                }
                Some(Command::EnablePolling) => polling = true,
                Some(Command::Drain(job)) => draining = Some(job),
                None => (),
            }
        }
        // Do not cancel an in-flight Node poll to service a command.
        if polling || draining.is_some() {
            if let Some(output) = poll(runtime, node) {
                let next = deliver(ordinal, output);
                ordinal += 1;
                let action = runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = &mut abort => None,
                        action = next => Some(action.expect("controller abandoned an owner output")),
                    }
                });
                match action {
                    Some(Some(job)) => job(runtime, node),
                    Some(None) => (),
                    None => return false,
                }
                continue;
            }
            if let Some(job) = draining {
                if let Some(finish) = job {
                    finish(runtime, node);
                }
                return true;
            }
        }
        command = runtime.block_on(async {
            tokio::select! {
                biased;
                _ = &mut abort => None,
                command = inbox.recv() => command,
                _ = tokio::time::sleep(Duration::from_millis(1)), if polling => None,
            }
        });
    }
}
