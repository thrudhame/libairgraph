use std::path::{Path, PathBuf};

/// Enumerate every durable or staging file in the test store, including bodies
/// and reference files. Used only after the exclusive owner releases its lock.
pub fn files(root: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            result.extend(files(&entry.path()));
        } else {
            result.push(entry.path());
        }
    }
    result
}
