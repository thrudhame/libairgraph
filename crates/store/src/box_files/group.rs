//! A transaction's files are durable before its image is installed. Only
//! the owner of that image can activate the resulting in-memory holdings.

use super::*;

#[derive(Clone, Copy)]
/// Exact new bytes or the digest of an already-held body (or a new source in this group).
pub enum BoxBody<'a> {
    New(&'a [u8]),
    Existing([u8; 32]),
}

#[derive(Clone, Copy)]
/// One requested reference in an image-owned archive group.
pub struct BoxWrite<'a> {
    pub header: BoxHeader,
    pub body: BoxBody<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GroupPhase {
    Removals,
    Bodies,
    References,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GroupCut<'a> {
    Operation(CutPoint),
    BeforeBarrier(GroupPhase),
    DataSynced(GroupPhase),
    Replaced(GroupPhase, &'a Path),
    #[cfg(unix)]
    DirectorySynced(GroupPhase, &'a Path),
    #[cfg(windows)]
    InstalledFileSynced(GroupPhase, &'a Path),
    AfterBarrier(GroupPhase),
}

/// Private, unpublished projection. A failed image install must drop it and
/// retire the store handle, not run another transaction on that handle.
#[must_use]
pub(crate) struct PublishedGroup {
    owner: Transaction,
    new_bodies: Vec<([u8; 32], u64)>,
    references: Vec<BoxFile>,
    removals: Vec<(BoxFile, BoxSequence)>,
    journal: Option<[u8; 32]>,
}

struct BodyInput<'a> {
    hash: [u8; 32],
    bytes: Option<&'a [u8]>,
}

struct PreparedGroup<'a> {
    new_bodies: Vec<([u8; 32], &'a [u8])>,
    references: Vec<BoxFile>,
    journal: Option<[u8; 32]>,
}

impl PreparedGroup<'_> {
    fn staging_bytes(&self) -> i128 {
        let references = self
            .references
            .iter()
            .map(|file| Record::group_width(file.header) as i128)
            .sum::<i128>();
        let bodies = self
            .new_bodies
            .iter()
            .map(|(_, body)| body.len() as i128)
            .sum::<i128>();
        references + bodies
    }
}

impl BoxFiles {
    fn shelf_additions(&self, prepared: &PreparedGroup<'_>) -> i128 {
        let mut bodies = BTreeMap::new();
        let mut references = 0;
        for file in &prepared.references {
            if file.header.role != BoxRole::Acceptance {
                let width = Record::group_width(file.header);
                references += width as i128;
                bodies.insert(file.body, file.file_bytes - width as u64);
            }
        }
        if let Some(hash) = prepared.journal {
            let len = self
                .bodies_live
                .get(&hash)
                .map(|body| body.len)
                .unwrap_or_else(|| {
                    prepared
                        .new_bodies
                        .iter()
                        .find(|(key, _)| *key == hash)
                        .expect("new journal body")
                        .1
                        .len() as u64
                });
            bodies.insert(hash, len);
        }
        references
            + bodies
                .into_iter()
                .filter_map(|(hash, len)| {
                    self.bodies_live
                        .get(&hash)
                        .is_none_or(|body| body.acceptance_only_bytes() != 0)
                        .then_some(i128::from(len))
                })
                .sum::<i128>()
    }

    /// Price the same prepared unique bodies and references as publication,
    /// then test oldest-first prefixes against the shelf limit.
    pub(crate) fn fitting_prefix(
        &self,
        writes: &[BoxWrite<'_>],
        exact: Option<&[u8]>,
        candidates: &[BoxKey],
        other_bytes: u64,
        limit: crate::CheckpointLimit,
    ) -> Result<Option<Vec<BoxKey>>, StoreError> {
        let prepared = self.prepare_group(writes, exact, self.high_water, &[])?;
        let staged = prepared.staging_bytes();
        let line = match limit {
            crate::CheckpointLimit::Logical(line) => line,
            crate::CheckpointLimit::Staging(available) => {
                return Ok(
                    (i128::from(other_bytes) + staged <= i128::from(available)).then(Vec::new)
                );
            }
        };
        let mut bytes = i128::from(self.shelf_bytes()?) + self.shelf_additions(&prepared);
        let threshold = i128::from(line);
        if bytes <= threshold {
            return Ok(Some(Vec::new()));
        }
        if prepared.references.is_empty() && prepared.journal.is_none() {
            return Ok(None);
        }
        let mut new_pins: BTreeSet<_> = prepared
            .references
            .iter()
            .map(|reference| reference.body)
            .collect();
        new_pins.extend(prepared.journal);
        let mut removed = BTreeMap::<_, usize>::new();
        let mut previous = BoxSequence::default();
        for (index, &key) in candidates.iter().enumerate() {
            let file = self
                .index
                .get(&key)
                .ok_or_else(|| corrupt("eviction candidate not held"))?;
            if file.admission <= previous {
                return Err(corrupt("eviction candidates not in admission order"));
            }
            previous = file.admission;
            if new_pins.contains(&file.body) {
                return Err(corrupt("eviction candidate has a new custody dependency"));
            }
            let body = &self.bodies_live[&file.body];
            bytes += REMOVAL_BYTES as i128 - i128::from(file.file_bytes - body.len);
            let count = removed.entry(file.body).or_default();
            *count += 1;
            if !body.journal && *count == body.refs - body.acceptance_refs {
                bytes -= i128::from(body.len);
            }
            if bytes <= threshold {
                return Ok(Some(candidates[..=index].to_vec()));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    pub(crate) fn publish_group(
        &self,
        owner: Transaction,
        writes: &[BoxWrite<'_>],
        exact_journal_body: Option<&[u8]>,
        cut: impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<PublishedGroup, StoreError> {
        self.publish_group_with_removals(owner, writes, &[], exact_journal_body, cut)
    }

    /// The exclusive store owner supplies the exact transaction of the image
    /// it has prepared, not the core transaction or old physical image + 1.
    /// Compact receipts may have advanced the effective store high-water.
    pub(crate) fn publish_group_with_removals(
        &self,
        owner: Transaction,
        writes: &[BoxWrite<'_>],
        removal_keys: &[BoxKey],
        exact_journal_body: Option<&[u8]>,
        mut cut: impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<PublishedGroup, StoreError> {
        if owner.0 == 0 {
            return Err(StoreError::new(
                ErrorKind::InvalidOperation,
                "zero grouped image owner",
            ));
        }
        let mut sequence = self.high_water;
        let mut previous = BoxSequence::default();
        let removals = removal_keys
            .iter()
            .map(|key| {
                let file = self
                    .index
                    .get(key)
                    .copied()
                    .ok_or_else(|| corrupt("eviction reference not held"))?;
                if file.admission <= previous {
                    return Err(corrupt("evictions not in admission order"));
                }
                previous = file.admission;
                sequence = increment_sequence(sequence)?;
                Ok((file, sequence))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let PreparedGroup {
            new_bodies,
            references,
            journal,
        } = self.prepare_group(writes, exact_journal_body, sequence, removal_keys)?;
        if !removals.is_empty() {
            if references.is_empty() && journal.is_none() {
                return Err(corrupt("eviction without admission"));
            }
            operation(&mut cut, Operation::BoxEvictionStage, Boundary::Before)?;
            let mut phase = Phase::new(GroupPhase::Removals);
            for &(file, removed) in &removals {
                phase.publish(
                    &self.bucket(file.key.expires),
                    &eviction::path_name(file.key),
                    &eviction::encode(file, removed, owner),
                    Operation::BoxEvictionStage,
                    &mut cut,
                )?;
            }
            phase.finish(&self.refs, &mut cut)?;
            operation(&mut cut, Operation::BoxEvictionStage, Boundary::After)?;
        }
        for _ in &references {
            operation(&mut cut, Operation::BoxWrite, Boundary::Before)?;
        }
        if journal.is_some() {
            operation(&mut cut, Operation::JournalBody, Boundary::Before)?;
        }
        let mut body_phase = Phase::new(GroupPhase::Bodies);
        for &(hash, bytes) in &new_bodies {
            let (dir, name) = self.body_location(hash);
            let operation = if journal == Some(hash) {
                Operation::JournalBody
            } else {
                Operation::BoxBody
            };
            body_phase.publish(&dir, &name, bytes, operation, &mut cut)?;
        }
        body_phase.finish(&self.bodies, &mut cut)?;
        if journal.is_some() {
            operation(&mut cut, Operation::JournalBody, Boundary::After)?;
        }
        for _ in &references {
            operation(&mut cut, Operation::BoxBody, Boundary::After)?;
        }

        let mut ref_phase = Phase::new(GroupPhase::References);
        for &file in &references {
            ref_phase.publish(
                &self.bucket(file.key.expires),
                &hex_digest(file.key.digest),
                &Record::group_bytes(file, owner),
                Operation::BoxWrite,
                &mut cut,
            )?;
        }
        ref_phase.finish(&self.refs, &mut cut)?;
        for _ in &references {
            operation(&mut cut, Operation::BoxWrite, Boundary::After)?;
        }
        Ok(PublishedGroup {
            owner,
            new_bodies: new_bodies
                .into_iter()
                .map(|(hash, bytes)| (hash, bytes.len() as u64))
                .collect(),
            references,
            removals,
            journal,
        })
    }

    /// Call only after the one intended image has been installed durably.
    /// Pins the exact journal body without creating a holding for it.
    #[cfg(test)]
    pub(crate) fn install_group(
        &mut self,
        owner: Transaction,
        group: PublishedGroup,
    ) -> Result<(), StoreError> {
        self.install_group_with_removals(owner, group, &mut |_| Ok(()))
    }

    pub(crate) fn install_group_with_removals(
        &mut self,
        owner: Transaction,
        group: PublishedGroup,
        cut: &mut impl FnMut(CutPoint) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if owner != group.owner {
            return Err(corrupt("grouped archive image owner mismatch"));
        }
        for (hash, len) in group.new_bodies {
            self.track_body(hash, len)?;
        }
        if let Some(hash) = group.journal {
            self.pin_journal(hash);
        }
        let mut affected = BTreeSet::new();
        for (file, removal) in group.removals {
            let removed = BoxReference {
                removal: Some(removal),
                ..file.into()
            };
            self.finalize_eviction(removed, cut)?;
            self.detach_reference(file, removed);
            affected.insert(file.body);
        }
        for file in group.references {
            self.add_reference(file, Record::group_width(file.header))?;
            self.high_water = file.admission;
        }
        for hash in affected {
            self.queue_unused_body(hash, true);
        }
        Ok(())
    }

    fn prepare_group<'a>(
        &self,
        writes: &[BoxWrite<'a>],
        exact: Option<&'a [u8]>,
        mut admission: BoxSequence,
        removals: &[BoxKey],
    ) -> Result<PreparedGroup<'a>, StoreError> {
        // Record sources in encounter order, then verify each digest once.
        // An Existing request can address a New source in the same group.
        let mut body_index = BTreeMap::new();
        let mut bodies = Vec::<BodyInput<'a>>::new();
        let mut source = |input| {
            let (hash, bytes) = match input {
                BoxBody::New(bytes) => (box_body_hash(bytes), Some(bytes)),
                BoxBody::Existing(hash) => (hash, None),
            };
            let i = *body_index.entry(hash).or_insert_with(|| {
                bodies.push(BodyInput { hash, bytes });
                bodies.len() - 1
            });
            if let Some(bytes) = bytes {
                if bodies[i].bytes.is_some_and(|old| old != bytes) {
                    return Err(corrupt("grouped body identity collision"));
                }
                bodies[i].bytes = Some(bytes);
            }
            Ok(hash)
        };
        let journal = exact.map(|bytes| source(BoxBody::New(bytes))).transpose()?;
        let hashes: Vec<_> = writes
            .iter()
            .map(|write| source(write.body))
            .collect::<Result<_, _>>()?;
        let mut lengths = BTreeMap::new();
        let mut new_bodies = Vec::new();
        for BodyInput { hash, bytes } in bodies {
            let len = if let Some(held) = self.bodies_live.get(&hash) {
                let disk = self.read_body(hash)?;
                if disk.len() as u64 != held.len || bytes.is_some_and(|bytes| disk != bytes) {
                    return Err(corrupt("grouped body identity collision"));
                }
                held.len
            } else {
                let bytes = bytes.ok_or_else(|| corrupt("required grouped body not held"))?;
                new_bodies.push((hash, bytes));
                bytes.len() as u64
            };
            lengths.insert(hash, len);
        }

        let mut references = Vec::new();
        let mut planned = BTreeMap::new();
        for (write, body) in writes.iter().zip(hashes) {
            let header = write.header;
            let semantic = box_body_hash(&header.encode(body));
            if self
                .semantic
                .get(&semantic)
                .is_some_and(|key| removals.contains(key))
            {
                return Err(corrupt("same reference admitted and evicted"));
            }
            if let Some((old_header, old_body)) = self
                .semantic
                .get(&semantic)
                .map(|key| (self.index[key].header, self.index[key].body))
                .or_else(|| planned.get(&semantic).copied())
            {
                // The original reference wins, including legacy lack of proof.
                // Only a newly published reference can acquire an extension.
                if (
                    BoxHeader {
                        own_commit: None,
                        ..old_header
                    },
                    old_body,
                ) != (
                    BoxHeader {
                        own_commit: None,
                        ..header
                    },
                    body,
                ) {
                    return Err(corrupt("reference identity collision"));
                }
                continue;
            }
            planned.insert(semantic, (header, body));
            admission = increment_sequence(admission)?;
            let prefix = Record::live_prefix(header, body, admission);
            let key = BoxKey {
                expires: header.expires,
                digest: box_body_hash(&prefix),
            };
            references.push(BoxFile {
                key,
                header,
                file_bytes: Record::group_width(header) as u64 + lengths[&body],
                body,
                admission,
            });
        }
        Ok(PreparedGroup {
            new_bodies,
            references,
            journal,
        })
    }
}

fn operation(
    cut: &mut impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    operation: Operation,
    boundary: Boundary,
) -> Result<(), StoreError> {
    cut(GroupCut::Operation(CutPoint {
        operation,
        boundary,
    }))
}

pub(super) struct Phase {
    kind: GroupPhase,
    directories: BTreeSet<PathBuf>,
    #[cfg(unix)]
    created: bool,
    #[cfg(windows)]
    installed: Vec<PathBuf>,
}

impl Phase {
    pub(super) fn new(kind: GroupPhase) -> Self {
        Self {
            kind,
            directories: BTreeSet::new(),
            #[cfg(unix)]
            created: false,
            #[cfg(windows)]
            installed: Vec::new(),
        }
    }

    pub(super) fn publish(
        &mut self,
        dir: &Path,
        name: &str,
        bytes: &[u8],
        op: Operation,
        cut: &mut impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if !self.directories.contains(dir) {
            match platform::create_directory(dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        self.created = true;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
                Err(err) => return Err(io_error("create grouped box directory", err)),
            }
            drop(open_directory(dir)?);
            self.directories.insert(dir.to_owned());
        }
        let _installed = stage_and_replace(dir, name, bytes, |step, final_path| match step {
            StagedWrite::Half => operation(cut, op, Boundary::During),
            StagedWrite::DataSynced => cut(GroupCut::DataSynced(self.kind)),
            StagedWrite::Replaced => cut(GroupCut::Replaced(self.kind, final_path)),
        })?;
        #[cfg(windows)]
        self.installed.push(_installed);
        Ok(())
    }

    pub(super) fn finish(
        self,
        _parent: &Path,
        cut: &mut impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if self.directories.is_empty() {
            return Ok(());
        }
        cut(GroupCut::BeforeBarrier(self.kind))?;
        #[cfg(unix)]
        {
            for path in self.directories {
                sync_directory_path(&path, "open box directory", "sync grouped box directory")?;
                cut(GroupCut::DirectorySynced(self.kind, &path))?;
            }
            if self.created {
                sync_archive_directory(_parent, "publish new grouped box directories")?;
                cut(GroupCut::DirectorySynced(self.kind, _parent))?;
            }
        }
        #[cfg(windows)]
        for path in self.installed {
            let directory = open_directory(path.parent().expect("publication directory"))?;
            // The same-directory move used WRITE_THROUGH. Preserve the
            // installed-file flush without inventing directory fsync.
            platform::sync_publication(&directory, &path)
                .map_err(|err| io_error("sync grouped installed file", err))?;
            drop(directory);
            cut(GroupCut::InstalledFileSynced(self.kind, &path))?;
        }
        cut(GroupCut::AfterBarrier(self.kind))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod fd_tests {
    use super::*;
    use crate::fd_tests::{isolated, owned_fds, sample_peak};

    #[test]
    fn publication_directory_fds_are_bounded() {
        isolated(
            "box_files::group::fd_tests::publication_directory_fds_are_bounded",
            exercise_publication,
        );
    }

    fn exercise_publication() {
        let scratch = tempfile::tempdir().unwrap();
        for (kind, count) in [
            (GroupPhase::Bodies, 256),
            (GroupPhase::References, 320),
            (GroupPhase::Removals, 320),
        ] {
            let parent = scratch.path().join(format!("{kind:?}"));
            platform::create_directory(&parent).unwrap();
            let mut phase = Phase::new(kind);
            let mut peak = 0;
            let mut replaced = 0;
            let mut cut = |step: GroupCut<'_>| {
                sample_peak(&parent, &mut peak);
                if matches!(step, GroupCut::Replaced(_, _)) {
                    replaced += 1;
                }
                Ok(())
            };
            // Drive the common phase owner directly to cover every body shard
            // deterministically, and more than 256 reference/removal buckets.
            let paths: Vec<_> = (0..count)
                .map(|i| {
                    if kind == GroupPhase::Bodies {
                        body_location(&parent, [i as u8; 32])
                    } else {
                        (parent.join(i.to_string()), "record".to_owned())
                    }
                })
                .collect();
            for (dir, name) in &paths {
                phase
                    .publish(dir, name, b"exact bytes", Operation::BoxBody, &mut cut)
                    .unwrap();
            }
            phase.finish(&parent, &mut cut).unwrap();
            assert_eq!(replaced, count);
            assert_eq!(owned_fds(&parent), 0);
            for (dir, name) in paths {
                assert_eq!(fs::read(dir.join(name)).unwrap(), b"exact bytes");
            }
            println!("{kind:?}: {count} directories, sampled peak {peak} owned FDs");
            assert!(peak <= 1, "publication retained {peak} descriptors");
        }
    }
}
