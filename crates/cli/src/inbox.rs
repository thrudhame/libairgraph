//! The CLI's app-owned inbox. The node lock serializes writers to this inbox.
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub entry_id: String,
    pub conv_id: String,
    pub author_cert: String,
    pub epoch: u64,
    pub counter: u64,
    pub payload: Vec<u8>,
}

pub struct Inbox {
    directory: PathBuf,
}

impl Inbox {
    pub fn open(state: &Path) -> io::Result<Self> {
        // The library store owns its entire directory and rejects other files.
        let directory = inbox_path(state)?;
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(windows)]
        let builder = fs::DirBuilder::new();
        match builder.create(&directory) {
            Ok(()) => sync_directory(
                directory
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(&directory)?.file_type().is_dir() {
                    return Err(io::Error::other("inbox is not a directory"));
                }
            }
            Err(err) => return Err(err),
        }
        Ok(Self { directory })
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn show(&self) -> io::Result<Vec<Item>> {
        let mut items = Vec::new();
        for file in fs::read_dir(&self.directory)? {
            let file = file?;
            if file
                .path()
                .extension()
                .is_some_and(|suffix| suffix == "json")
            {
                let item: Item = serde_json::from_reader(File::open(file.path())?)?;
                if file.file_name() != format!("{}.json", item.entry_id).as_str()
                    || !valid_id(&item.entry_id)
                {
                    return Err(io::Error::other("inbox entry id mismatch"));
                }
                items.push(item);
            }
        }
        items.sort_by(|a, b| {
            (&a.conv_id, &a.author_cert, a.epoch, a.counter, &a.entry_id).cmp(&(
                &b.conv_id,
                &b.author_cert,
                b.epoch,
                b.counter,
                &b.entry_id,
            ))
        });
        Ok(items)
    }
}

fn inbox_path(state: &Path) -> io::Result<PathBuf> {
    let mut name = state
        .file_name()
        .ok_or_else(|| io::Error::other("state directory needs a name"))?
        .to_os_string();
    name.push(".cli-inbox");
    Ok(state.with_file_name(name))
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn save_inbox_once(inbox: &Inbox, item: &Item) -> io::Result<bool> {
    if !valid_id(&item.entry_id) || !valid_id(&item.conv_id) || !valid_id(&item.author_cert) {
        return Err(io::Error::other("invalid inbox entry id"));
    }
    let current = inbox.directory.join(format!("{}.json", item.entry_id));
    match File::open(&current) {
        Ok(file) => {
            let stored: Item = serde_json::from_reader(file)?;
            if stored != *item {
                return Err(io::Error::other(
                    "inbox entry conflicts with committed bytes",
                ));
            }
            // Complete publication sync if an earlier process stopped just after rename.
            sync_directory(&inbox.directory)?;
            return Ok(false);
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let stage = inbox.directory.join(format!("{}.stage", item.entry_id));
    write_atomic(&stage, &current, item)?;
    Ok(true)
}

pub(crate) fn write_atomic(stage: &Path, current: &Path, item: &impl Serialize) -> io::Result<()> {
    match fs::remove_file(stage) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(stage)?;
    serde_json::to_writer(&mut file, item)?;
    file.flush()?;
    sync_file(&file)?;
    drop(file);
    publish_file(stage, current)?;
    sync_directory(
        current
            .parent()
            .expect("current is inside the CLI directory"),
    )
}

fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // The open File owns this live fd; F_FULLFSYNC takes no argument.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn publish_file(stage: &Path, current: &Path) -> io::Result<()> {
    fs::rename(stage, current)
}

#[cfg(windows)]
fn publish_file(stage: &Path, current: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut path: Vec<_> = path.as_os_str().encode_wide().collect();
        if path.contains(&0) {
            return Err(io::Error::other("NUL in inbox path"));
        }
        path.push(0);
        Ok(path)
    }
    let stage = wide(stage)?;
    let current = wide(current)?;
    // Same volume, both paths are NUL-terminated and live for the call.
    if unsafe {
        MoveFileExW(
            stage.as_ptr(),
            current.as_ptr(),
            MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(windows)]
pub(crate) fn sync_directory(_: &Path) -> io::Result<()> {
    Ok(())
} // MoveFileExW owns publication; no POSIX directory fsync.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_is_not_authority_and_reopen_deduplicates_committed_bytes() {
        let state = tempfile::tempdir().unwrap();
        let item = Item {
            conv_id: "b2".repeat(32),
            author_cert: "c3".repeat(32),
            entry_id: "01".repeat(32),
            epoch: 1,
            counter: 2,
            payload: b"demo".to_vec(),
        };
        let inbox = Inbox::open(&state.path().join("node")).unwrap();
        fs::write(
            inbox.directory.join(format!("{}.stage", item.entry_id)),
            b"interrupted",
        )
        .unwrap();
        assert!(inbox.show().unwrap().is_empty());
        assert!(save_inbox_once(&inbox, &item).unwrap());
        let inbox = Inbox::open(&state.path().join("node")).unwrap();
        assert!(!save_inbox_once(&inbox, &item).unwrap());
        let mut conflict = item.clone();
        conflict.payload.push(0);
        assert!(save_inbox_once(&inbox, &conflict).is_err());
        assert_eq!(inbox.show().unwrap(), vec![item]);
    }

    #[test]
    fn inbox_directory_is_a_sibling_of_its_node() {
        assert_eq!(
            inbox_path(Path::new("records/node")).unwrap(),
            Path::new("records/node.cli-inbox")
        );
        assert_eq!(
            inbox_path(Path::new("node")).unwrap(),
            Path::new("node.cli-inbox")
        );
        assert!(inbox_path(Path::new(".")).is_err());
    }
}
