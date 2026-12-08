//! Public CLI adapter for durable batch metadata-removal jobs.
use crate::args::Args;
use metaxtract_app::{self as app, batch_sanitize as batch, core::scan::ScanControl};
use serde_json::{Value, json};
use std::io;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
pub fn run(args: &Args) -> io::Result<Value> {
    let action = args.word(1)?;
    let directory = args.path(2)?;
    let control = ScanControl::new();
    let mut job = match action.as_str() {
        "create" => {
            let mut request = batch::BatchRequest::new(directory.clone(), args.path(3)?);
            for path in args.words.iter().skip(4) {
                request
                    .sources
                    .push(batch::BatchSource::file(std::path::PathBuf::from(path)));
            }
            if let Some(folder) = args.flag_path("folder") {
                request.sources.extend(batch::collect_folder(
                    &folder,
                    batch::MAX_FILES,
                    control.clone(),
                )?);
            }
            let search_parts = [
                args.flags.contains_key("case"),
                args.flags.contains_key("scan"),
                args.flags.contains_key("source-root"),
            ];
            if search_parts.iter().any(|v| *v) {
                if !search_parts.iter().all(|v| *v) {
                    return Err(invalid(
                        "batch search selection requires --case, --scan and --source-root together",
                    ));
                }
                let case = app::open_case(&args.flag_path("case").expect("checked"), false)?;
                let query = crate::workflows::query(
                    args,
                    &args
                        .flag("scan")
                        .ok_or_else(|| invalid("missing batch scan ID"))?,
                )?;
                request.sources.extend(batch::collect_search(
                    &case,
                    &query,
                    &args.flag_path("source-root").expect("checked"),
                    batch::MAX_FILES,
                    control.clone(),
                )?);
            } else if args.flags.contains_key("query") || args.flags.contains_key("order") {
                return Err(invalid(
                    "batch --query/--order require a search case, scan and source root",
                ));
            }
            if let Some(suffix) = args.flag("suffix") {
                request.suffix = suffix;
            }
            request.collision = match args.flag("collision").as_deref().unwrap_or("number") {
                "number" => batch::CollisionPolicy::Number,
                "skip" => batch::CollisionPolicy::Skip,
                _ => return Err(invalid("batch collision policy must be number or skip")),
            };
            request.allow_signature_invalidation =
                args.flags.contains_key("allow-signature-invalidation");
            if let Some(groups) = args.flag("remove") {
                request.options.sanitize_property_mask = app::sanitize::property_mask(&groups)?;
            }
            if let Some(groups) = args.flag("image-remove") {
                app::sanitize::image_policy(&groups)?.apply(&mut request.options)?;
            }
            batch::BatchJob::create(request)?
        }
        "run" | "resume" | "status" => {
            batch::BatchJob::open_with_control(&directory, control.clone())?
        }
        _ => {
            return Err(invalid(
                "batch action must be create, run, resume or status",
            ));
        }
    };
    if action == "run" || action == "resume" {
        let stop_after = args
            .flag("stop-after-files")
            .map(|s| {
                s.parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| invalid("--stop-after-files requires a positive count"))
            })
            .transpose()?;
        let progress = args.flags.contains_key("progress");
        let mut finished = 0u64;
        let pause = control.clone();
        job.run(control, args.flags.contains_key("retry-failed"), |event| {
            if event.kind == "file_finished" {
                finished += 1;
                if stop_after.is_some_and(|n| finished >= n) {
                    pause.pause();
                }
            }
            if progress {
                eprintln!("{}", json!({"event":"batch_sanitize", "data":event}));
            }
        })?;
    }
    Ok(
        json!({"manifest":job.manifest(), "summary":job.manifest().summary(), "directory":job.directory()}),
    )
}
