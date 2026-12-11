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

impl BoxFiles {
    /// The exclusive store owner supplies the exact transaction of the image
    /// it has prepared, not the core transaction or old physical image + 1.
    /// Compact receipts may have advanced the effective store high-water.
    pub(crate) fn publish_group(
        &self,
        owner: Transaction,
        writes: &[BoxWrite<'_>],
        exact_journal_body: Option<&[u8]>,
        mut cut: impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<PublishedGroup, StoreError> {
        if owner.0 == 0 {
            return Err(StoreError::new(
                ErrorKind::InvalidOperation,
                "zero grouped image owner",
            ));
        }
        let PreparedGroup {
            new_bodies,
            references,
            journal,
        } = self.prepare_group(writes, exact_journal_body)?;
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
            journal,
        })
    }

    /// Call only after the one intended image has been installed durably.
    /// Pins the exact journal body without creating a holding for it.
    pub(crate) fn install_group(
        &mut self,
        owner: Transaction,
        group: PublishedGroup,
    ) -> Result<(), StoreError> {
        if owner != group.owner {
            return Err(corrupt("grouped archive image owner mismatch"));
        }
        for (hash, len) in group.new_bodies {
            self.track_body(hash, len)?;
        }
        for file in group.references {
            self.add_reference(file, GROUP_BYTES)?;
            self.high_water = file.admission;
        }
        if let Some(hash) = group.journal {
            self.pin_journal(hash);
        }
        Ok(())
    }

    fn prepare_group<'a>(
        &self,
        writes: &[BoxWrite<'a>],
        exact: Option<&'a [u8]>,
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
        let mut admission = self.high_water;
        for (write, body) in writes.iter().zip(hashes) {
            let header = write.header;
            let semantic = box_body_hash(&header.encode(body));
            if let Some((old_header, old_body)) = self
                .semantic
                .get(&semantic)
                .map(|key| (self.index[key].header, self.index[key].body))
                .or_else(|| planned.get(&semantic).copied())
            {
                if (old_header, old_body) != (header, body) {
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
                file_bytes: GROUP_BYTES as u64 + lengths[&body],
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

struct Phase {
    kind: GroupPhase,
    directories: BTreeMap<PathBuf, File>,
    #[cfg(unix)]
    created: bool,
    #[cfg(windows)]
    installed: Vec<PathBuf>,
}

impl Phase {
    fn new(kind: GroupPhase) -> Self {
        Self {
            kind,
            directories: BTreeMap::new(),
            #[cfg(unix)]
            created: false,
            #[cfg(windows)]
            installed: Vec::new(),
        }
    }

    fn publish(
        &mut self,
        dir: &Path,
        name: &str,
        bytes: &[u8],
        op: Operation,
        cut: &mut impl FnMut(GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if !self.directories.contains_key(dir) {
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
            self.directories
                .insert(dir.to_owned(), open_directory(dir)?);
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

    fn finish(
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
            for (path, directory) in self.directories {
                platform::sync_directory(&directory)
                    .map_err(|err| io_error("sync grouped box directory", err))?;
                cut(GroupCut::DirectorySynced(self.kind, &path))?;
            }
            if self.created {
                sync_archive_directory(_parent, "publish new grouped box directories")?;
                cut(GroupCut::DirectorySynced(self.kind, _parent))?;
            }
        }
        #[cfg(windows)]
        for path in self.installed {
            let directory = &self.directories[path.parent().expect("publication directory")];
            // The same-directory move used WRITE_THROUGH. Preserve the
            // installed-file flush without inventing directory fsync.
            platform::sync_publication(directory, &path)
                .map_err(|err| io_error("sync grouped installed file", err))?;
            cut(GroupCut::InstalledFileSynced(self.kind, &path))?;
        }
        cut(GroupCut::AfterBarrier(self.kind))
    }
}
