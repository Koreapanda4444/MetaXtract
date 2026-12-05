//! Isolated test driver for batch orchestration. Uses the real bundled-worker protocol.
//! Build alongside a bundled metaxtract-worker, or copy this executable to that name.
use metaxtract_app::{core, read_bytes, sanitize, schema, storage};
#[path = "../crates/metaxtract-app/src/batch_sanitize.rs"]
mod batch_sanitize;
use batch_sanitize::*;
use std::{
    io,
    path::{Path, PathBuf},
};
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|s| s == "--protocol=1") {
        return core::scan::run_bundled_worker_stdio(Path::new(&args[1]));
    }
    let value: serde_json::Value =
        serde_json::from_reader(std::io::stdin()).map_err(io::Error::other)?;
    let path = |key: &str| -> io::Result<PathBuf> {
        value[key]
            .as_str()
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::other("missing path"))
    };
    let directory = path("job")?;
    let mut job = if value["action"] == "create" {
        let mut request = BatchRequest::new(directory.clone(), path("output")?);
        request.allow_signature_invalidation = value["allow"].as_bool().unwrap_or(false);
        if value["collision"] == "skip" {
            request.collision = CollisionPolicy::Skip;
        }
        if let Some(folder) = value["folder"].as_str() {
            request.sources.extend(collect_folder(
                Path::new(folder),
                MAX_FILES,
                core::scan::ScanControl::new(),
            )?);
        }
        if let Some(sources) = value["sources"].as_array() {
            for source in sources {
                request.sources.push(BatchSource::file(
                    source
                        .as_str()
                        .ok_or_else(|| io::Error::other("invalid input"))?,
                ));
            }
        }
        BatchJob::create(request)?
    } else {
        BatchJob::open(&directory)?
    };
    if value["action"] == "run" || value["action"] == "resume" {
        let control = core::scan::ScanControl::new();
        let pause = control.clone();
        let limit = value["stop_after"].as_u64().unwrap_or(u64::MAX);
        let mut count = 0;
        job.run(
            control,
            value["retry"].as_bool().unwrap_or(false),
            |event| {
                if event.kind == "file_finished" {
                    count += 1;
                    if count >= limit {
                        pause.pause();
                    }
                }
            },
        )?;
    }
    serde_json::to_writer(std::io::stdout(), &serde_json::json!({"directory":directory,"manifest":job.manifest(),"summary":job.manifest().summary()})).map_err(io::Error::other)
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
