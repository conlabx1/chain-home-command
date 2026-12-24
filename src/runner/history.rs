use std::{
    fs, io,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

pub(super) const MAX_FILES: usize = 50;

pub(super) fn validate_run_id(id: &str, error: &'static str) -> io::Result<()> {
    if matches!(id, "" | "." | "..")
        || id.len() > 200
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
    }
    Ok(())
}

pub(super) fn oldest_first(dir: &Path, extension: &str) -> io::Result<Vec<PathBuf>> {
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut entries = Vec::new();
    for entry in read {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != extension) || !entry.file_type()?.is_file() {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        entries.push((modified, path));
    }
    entries.sort_unstable();
    Ok(entries.into_iter().map(|(_, path)| path).collect())
}

// The caller holds the corresponding history lock across publication and pruning.
pub(super) fn prune(dir: &Path, extension: &str) -> io::Result<()> {
    let entries = oldest_first(dir, extension)?;
    let excess = entries.len().saturating_sub(MAX_FILES);
    for path in entries.into_iter().take(excess) {
        if let Err(e) = fs::remove_file(path) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}
