//! White-box setup/inspection through the real store owner. The fixture may
//! wait explicitly at an old assertion boundary; normal poll never uses it.
use super::*;

impl Node {
    pub(super) fn store_fixture<T: Send + 'static>(
        &self,
        run: impl FnOnce(&mut Durability) -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        // This receiver is synchronous because many preexisting fixtures are
        // plain #[test] or synchronous setup helpers inside a Tokio test.
        drop(self.worker.submit(false, move |durable| {
            let _ = tx.send(run(durable));
        }));
        rx.recv().expect("fixture store owner")
    }

    pub(super) fn edit_store_fixture<T: Send + 'static>(
        &mut self,
        run: impl FnOnce(&mut Durability) -> T + Send + 'static,
    ) -> T {
        let before = Arc::clone(&self.cut);
        let verified = self.recognition_verified;
        let (value, update, position) = self.store_fixture(move |durable| {
            let value = run(durable);
            let update = StoreUpdate::capture(durable, &before, verified);
            (value, update, (durable.last_store, durable.serial))
        });
        self.install_cut(update.unwrap()).unwrap();
        self.last_receipt = position;
        value
    }

    pub(super) fn wait_fixture(&mut self) -> Result<(), DriverError> {
        loop {
            self.reap_store()?;
            self.replay_deferred()?;
            if !self.store_busy() {
                return Ok(());
            }
            self.store_fixture(|_| ());
        }
    }

    pub(super) fn input_fixture(&mut self, input: Input) -> Result<(), DriverError> {
        self.input(input)?;
        self.wait_fixture()
    }

    pub(super) fn drive_fixture(&mut self, effects: ProducedEffects) -> Result<(), DriverError> {
        self.drive_effects(effects)?;
        self.wait_fixture()
    }

    pub(super) fn execute_fixture_operation(
        &mut self,
        transaction: TransactionId,
        operation: PersistOperation,
        fence: u64,
    ) -> Result<DurableCompletion, DriverError> {
        self.store_fixture(move |durable| durable.execute_operation(transaction, operation, fence))
    }

    pub(super) fn execute_fixture_archive(
        &mut self,
        transaction: TransactionId,
        check: impl FnOnce(&PreparedArchive),
    ) -> Result<ArchiveExecution, DriverError> {
        let before = &self.cut;
        let archive = self.core.take_archive_checkpoint(transaction)?;
        if let Ok(prepared) = &archive.prepared {
            check(prepared);
        }
        let work = ArchiveWork::capture(archive, &before.journal, |hash| {
            before.reader.read(hash).ok()
        })?;
        let fence = self.fence;
        self.store_fixture(move |durable| durable.execute_archive_work(work, fence))
    }

    pub(super) fn accept_fixture_receipt(&mut self, receipt: &DurableCompletion) -> bool {
        let receipt = DurableCompletion { ..*receipt };
        self.edit_store_fixture(move |durable| durable.finish_durable(&receipt))
    }

    pub(super) fn finish_fixture_receipt(
        &mut self,
        receipt: DurableCompletion,
    ) -> Result<Option<ProducedEffects>, DriverError> {
        if self.accept_fixture_receipt(&receipt) {
            self.finish_durable(receipt).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn measuring_line_fixture(&mut self, line: u64) {
        self.measuring_line.0 = line;
        self.store_fixture(move |durable| durable.measuring_line.0 = line);
    }

    pub(super) async fn wait_cleanup_fixture(&mut self) {
        while let Some(reply) = &mut self.cleanup_reply {
            poll_fn(|cx| reply.poll_ready(cx)).await;
            self.reap_store().unwrap();
        }
    }

    pub(super) fn cleanup_fixture(&mut self) {
        self.reap_store().unwrap();
        while self.cleanup_needed || self.cleanup_reply.is_some() || self.removal_proof.is_some() {
            self.schedule_cleanup();
            while self
                .cleanup_reply
                .as_mut()
                .is_some_and(|reply| !reply.is_ready())
            {
                std::thread::yield_now();
            }
            self.reap_store().unwrap();
        }
    }
}
