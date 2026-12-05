//! Shared monitor configuration excludes the case, checkpoint and metadata cache.
use crate::core::scan::*;
use std::{
    io,
    path::{Path, PathBuf},
};

pub fn start(
    source: PathBuf,
    case_path: &Path,
    include_hidden: bool,
    control: &ScanControl,
) -> io::Result<DirectoryMonitor> {
    let root = ScanRoot::open(&source, SymlinkPolicy::Skip)?;
    let case = case_path.canonicalize()?;
    let mut journal = case.as_os_str().to_owned();
    journal.push(".scan.sqlite");
    let cache = crate::workflows::cache_path(&case);
    let mut monitor_journal = case.as_os_str().to_owned();
    monitor_journal.push(".monitor.sqlite");
    let monitor_journal = PathBuf::from(monitor_journal);
    let mut inventory = case.as_os_str().to_owned();
    inventory.push(".inventory.sqlite");
    let mut options = MonitorOptions::default();
    options.walk.include_hidden = include_hidden;
    for path in [
        case,
        PathBuf::from(journal),
        cache,
        monitor_journal.clone(),
        PathBuf::from(inventory),
    ] {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            if let Some(relative) = root.relative_to_root(Path::new(&name)) {
                options.walk.excluded.push(relative);
            }
        }
    }
    let mut monitor = DirectoryMonitor::new_persistent(source, options, monitor_journal, control)?;
    // A new app watch is an explicit request to run, even if the previous app
    // session closed while paused. Core callers can still retain paused state.
    if monitor.progress().phase == "paused" {
        monitor.resume();
    }
    Ok(monitor)
}
