//! Standalone I/O benchmark driver used by conformance/scale.py.
use metaxtract_core::scan::{
    ChangeBatch, DirectoryMonitor, FileTask, MonitorOptions, ScanControl, ScanInventory,
    ScanOptions, ScanRoot, ScannedFile, SymlinkPolicy, WalkEntry, engine_fingerprint,
    hash_evidence,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io, path::Path, time::Instant};

fn counters() -> BTreeMap<String, u64> {
    std::fs::read_to_string("/proc/self/io")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.into(), value.trim().parse().ok()?))
        })
        .collect()
}
fn peak_rss() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
        })
}
fn create_inventory(source: &Path, journal: &Path) -> io::Result<(ScanInventory, u64, u64)> {
    let root = ScanRoot::open(source, SymlinkPolicy::Skip)?;
    let mut options = ScanOptions::default();
    options.hash.sha256 = true;
    options.hash.buffer_bytes = 4096;
    options.hash.blake3 = false;
    options.walk.include_hidden = true;
    let mut inventory = ScanInventory::new_disk(&root, &options, "scale-driver-v1", journal)?;
    let mut bytes = 0u64;
    let mut notices = 0u64;
    for entry in root.walk(options.walk.clone())? {
        match entry {
            WalkEntry::File(mut file) => {
                let task = FileTask {
                    id: inventory.file_count() + 1,
                    relative: file.relative.clone(),
                    evidence_path: file.evidence_path.clone(),
                    stamp: file.stamp.clone(),
                };
                match hash_evidence(&mut file, &options.hash, || Ok(())) {
                    Ok(hashes) => {
                        bytes += hashes.bytes_read;
                        inventory.record(&ScannedFile {
                            task,
                            hashes: Some(hashes),
                            records: Vec::new(),
                            error: None,
                            unstable: false,
                            cache_hit: false,
                        })?;
                    }
                    Err(_) => {
                        inventory.complete = false;
                        inventory.unverified_files += 1;
                    }
                }
            }
            WalkEntry::Notice { code, .. } => {
                inventory.complete = false;
                notices += 1;
                if !inventory.coverage_reasons.contains(&code) {
                    inventory.coverage_reasons.push(code);
                }
            }
        }
    }
    inventory.seal()?;
    Ok((inventory, bytes, notices))
}
fn run() -> io::Result<Value> {
    let run_start = Instant::now();
    let run_before = counters();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        return Err(io::Error::other(
            "usage: scale ACTION SOURCE JOURNAL [RECEIPT]",
        ));
    }
    let action = &args[0];
    let source = Path::new(&args[1]);
    let journal = Path::new(&args[2]);
    if action.starts_with("inventory-") {
        let receipt = Path::new(
            args.get(3)
                .ok_or_else(|| io::Error::other("receipt required"))?,
        );
        let (current, bytes, notices) = create_inventory(source, journal)?;
        if action == "inventory-create" {
            std::fs::write(
                receipt,
                serde_json::to_vec(&current).map_err(io::Error::other)?,
            )?;
            return Ok(
                json!({"files":current.file_count(),"bytes_hashed":bytes,"notices":notices,"complete":current.complete}),
            );
        }
        let mut old: ScanInventory =
            serde_json::from_slice(&std::fs::read(receipt)?).map_err(io::Error::other)?;
        old.attach_disk(journal)?;
        return Ok(
            json!({"comparison":old.compare(&current,"scale-baseline")?,"bytes_hashed":bytes,"notices":notices}),
        );
    }
    let control = ScanControl::new();
    let options = MonitorOptions::default();
    let mut monitor = DirectoryMonitor::new_persistent(source.into(), options, journal, &control)?;
    let mut polls = 0u64;
    let mut max_offset = monitor.progress().file_bytes_hashed;
    if action == "monitor-pause" {
        monitor.pause();
        return Ok(json!({"batch":monitor.drain(),"polls":polls}));
    }
    if action == "monitor-resume" {
        monitor.resume();
    }
    if action == "monitor-interrupt"
        || action == "monitor-mutate-active"
        || action == "monitor-crash"
    {
        if monitor.progress().phase == "idle" {
            monitor.poll(&control)?;
            polls += 1;
        }
        while monitor.progress().file_bytes_hashed == 0
            || monitor.progress().file_size_bytes <= 32 * 1024 * 1024
        {
            monitor.poll(&control)?;
            polls += 1;
            if polls > 200_000 {
                return Err(io::Error::other("no active large file"));
            }
        }
        if action == "monitor-crash" {
            let offset = monitor.progress().file_bytes_hashed;
            let after = counters();
            let deltas: BTreeMap<_, _> = after
                .into_iter()
                .map(|(k, v)| {
                    let value = v.saturating_sub(run_before.get(&k).copied().unwrap_or(0));
                    (k, value)
                })
                .collect();
            println!(
                "{}",
                json!({"result":{"offset_at_interruption":offset,"progress":monitor.progress()},"engine_fingerprint":engine_fingerprint(),"metrics":{"wall_ms":run_start.elapsed().as_secs_f64()*1000.,"peak_rss_kib":peak_rss(),"io":deltas}})
            );
            use std::io::Write;
            std::io::stdout().flush()?;
            // Abrupt process termination deliberately bypasses connection and
            // monitor destructors, after a committed polling checkpoint.
            std::process::exit(86);
        }
        if action == "monitor-interrupt" {
            let offset = monitor.progress().file_bytes_hashed;
            control.cancel();
            let interrupted = monitor.poll(&control).is_err();
            return Ok(
                json!({"batch":monitor.drain(),"polls":polls,"interrupted":interrupted,"offset_at_interruption":offset}),
            );
        }
        let large = source.join("large.wav");
        let modified = std::fs::metadata(&large)?.modified()?;
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new().write(true).open(&large)?;
        // Change already-hashed PCM samples while retaining the valid WAV header.
        file.seek(SeekFrom::Start(44))?;
        file.write_all(b"changed sample!!")?;
        file.set_times(std::fs::FileTimes::new().set_modified(modified))?;
    }
    if monitor.progress().phase == "idle" {
        monitor.poll(&control)?;
        polls += 1;
    }
    while monitor.progress().phase != "idle" {
        monitor.poll(&control)?;
        polls += 1;
        max_offset = max_offset.max(monitor.progress().file_bytes_hashed);
        if polls > 200_000 {
            return Err(io::Error::other("monitor cycle did not finish"));
        }
    }
    let batch: ChangeBatch = monitor.drain();
    Ok(json!({"batch":batch,"polls":polls,"max_file_offset":max_offset}))
}
fn main() {
    let start = Instant::now();
    let before = counters();
    match run() {
        Ok(result) => {
            let after = counters();
            let deltas: BTreeMap<_, _> = after
                .into_iter()
                .map(|(k, v)| {
                    let value = v.saturating_sub(before.get(&k).copied().unwrap_or(0));
                    (k, value)
                })
                .collect();
            println!(
                "{}",
                json!({"result":result,"engine_fingerprint":engine_fingerprint(),"metrics":{"wall_ms":start.elapsed().as_secs_f64()*1000.,"peak_rss_kib":peak_rss(),"io":deltas}})
            );
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
