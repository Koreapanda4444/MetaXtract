#![forbid(unsafe_code)]
mod analysis_cli;
mod args;
mod batch_cli;
mod output;
mod workflows;
use args::Args;
use metaxtract_app::{self as app, analysis, core::scan::ScanControl, storage};
use serde_json::{Value, json};
use std::io;

const HELP: &str = "MetaXtract Rust CLI\n  scan ROOT --case CASE [--workers N] [--journal PATH] [--resume RUN --scan ID]\n    [--max-member-bytes N --max-decoded-bytes N --max-tree-bytes N --max-expansion-ratio N]\n    [--include-hidden --decode-previews --max-files N --cache on|off --input-password-stdin]\n    [--pdf-trust-roots PEM --pdf-verification-time UNIX_SECONDS]\n  c2pa verify MANIFEST_OR_CARRIER --case CASE [--original FILE] [--trust-roots PEM --policy-id ID --verification-time UNIX]\n  sanitize-batch create JOB OUTPUT [INPUT...] [--folder ROOT | --case CASE --scan SCAN --source-root ROOT]\n    [--suffix TEXT --collision number|skip --remove GROUPS --image-remove location,identity,dates|all --allow-signature-invalidation]\n  sanitize-batch run|resume JOB [--retry-failed --stop-after-files N --progress]\n  sanitize-batch status JOB\n  sanitize INPUT OUTPUT [--allow-signature-invalidation] [--remove author,title,description,dates,custom,application] [--image-remove location,identity,dates|all] [--preview]\n  rescan ROOT --case CASE --baseline SCAN_ID [--cache on|off]\n  watch ROOT --case CASE [--interval-ms N --polls N --include-hidden --progress]\n  doctor [--case CASE]\n  cache purge CACHE_SQLITE\n  verify-originals CASE SCAN ROOT [--query TEXT]\n  export-evidence CASE SCAN ROOT OUTPUT [--query TEXT]\n  verify-evidence ZIP\n  inspect FILE [--max-member-bytes N --max-decoded-bytes N --max-tree-bytes N --max-expansion-ratio N]\n  compare CASE OLD_SCAN NEW_SCAN [--section changed|added|removed|relocations --offset N --limit N]\n  preview CASE RECORD_ID FILE [--page ONE_BASED_PAGE]\n  verify CASE\n  case create CASE [TITLE]\n  case info|history CASE\n  case notes CASE TEXT\n  search CASE SCAN [--query TEXT --limit N --cursor JSON --save NAME]\n  export|redact CASE SCAN OUTPUT [--format csv|jsonl --profile JSON --columns JSON]\n  redact CASE SCAN --preview RECORD_ID\n  report CASE SCAN OUTPUT [--format html|json --language en|ko|bilingual --title TEXT --analyst NAME]\n  analyze CASE SCAN [--view dashboard|timeline|locations|duplicates|similar|content|findings|relationships|signatures|revisions|c2pa|verification]\n    [--threshold N (similar/content)] [--source-root FILE_OR_FOLDER (content)] [--section NAME --offset N --limit 1..256 --progress] [--format geojson|kml --output PATH (locations)]\n    [--focus-record ID | --focus-group ID] [--offset N --limit 3..200] (relationships)\n  import CASE INPUT [--kind jsonl|python|python-bundle]\n  keygen PRIVATE_PEM PUBLIC_PEM --name NAME --password-stdin\n  sign INPUT SIGNATURE --key PRIVATE_PEM --password-stdin\n  verify-signature INPUT SIGNATURE PUBLIC_PEM\n  verify-report REPORT RECEIPT PUBLIC_PEM\n  bundle export CASE OUTPUT [--key PRIVATE_PEM --password-stdin]\n  bundle verify INPUT [--public-key PEM]\n  bundle open INPUT CASE [--public-key PEM]\n\n본 제품은 한글과컴퓨터의 한글 문서 파일(.hwp) 공개 문서를 참고하여 개발하였습니다.\n\nBuild the bundled metaxtract-worker beside this executable. / 전용 파서 실행 파일을 함께 빌드하세요.";
fn run(a: &Args) -> io::Result<Value> {
    match a.word(0)?.as_str() {
        "scan" | "rescan" => {
            let case = a.flag_path("case").ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "scan requires --case PATH")
            })?;
            let mut request = app::scan::ScanRequest::new(a.path(1)?, case);
            request.baseline = a.flag("baseline");
            if a.word(0)? == "rescan" && request.baseline.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rescan requires --baseline ID",
                ));
            }
            resource_policy(a, &mut request)?;
            pdf_credential(a, &mut request)?;
            request.options.walk.include_hidden = a.flags.contains_key("include-hidden");
            request.options.recursive.preview = a.flags.contains_key("decode-previews");
            if let Some(value) = a.flag("max-files") {
                request.options.walk.max_files = value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--max-files requires a positive count",
                        )
                    })?;
            }
            if let Some(mode) = a.flag("cache") {
                request.cache_enabled = match mode.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--cache must be on or off",
                        ));
                    }
                };
            }
            if let Some(p) = a.flag_path("journal") {
                request.journal_path = p;
            }
            if let Some(n) = a.flag("workers") {
                request.workers = n.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid worker count")
                })?;
            }
            if let Some(n) = a.flag("resume") {
                request.resume = Some((
                    n.parse()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid run"))?,
                    a.flag("scan").ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "resume requires --scan ID")
                    })?,
                ));
            }
            let control = ScanControl::new();
            let pause_after = a
                .flag("pause-after")
                .map(|s| {
                    s.parse::<u64>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid pause count")
                    })
                })
                .transpose()?;
            if pause_after == Some(0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pause count must be positive",
                ));
            }
            let result = app::scan::run(&request, control.clone(), |event| {
                if pause_after.is_some_and(|n| event.summary.completed >= n) {
                    control.pause();
                }
                if a.flags.contains_key("progress") {
                    eprintln!(
                        "{}",
                        serde_json::to_string(&json!({"event":"scan","data":event}))
                            .map_err(io::Error::other)?
                    );
                }
                Ok(())
            })?;
            serde_json::to_value(result).map_err(io::Error::other)
        }
        "inspect" => {
            let temp = tempfile::tempdir()?;
            let path = temp.path().join("inspect.mxcase");
            let mut request = app::scan::ScanRequest::new(a.path(1)?, path.clone());
            resource_policy(a, &mut request)?;
            pdf_credential(a, &mut request)?;
            let result = app::scan::run(&request, ScanControl::new(), |_| Ok(()))?;
            let case = app::open_case(&path, false)?;
            let q = analysis::search::parse(&result.scan_id, "")?;
            Ok(json!({"summary":result,"records":app::collect(&case,&q)?}))
        }
        "verify" => {
            serde_json::to_value(app::open_case(&a.path(1)?, false)?.verify_integrity(None)?)
                .map_err(io::Error::other)
        }
        "compare" => analysis_cli::compare(a),
        "case" => match a.word(1)?.as_str() {
            "create" => serde_json::to_value(
                storage::CaseWorkspace::create(
                    a.path(2)?,
                    &a.word(3).unwrap_or_else(|_| "MetaXtract case".into()),
                )?
                .info()?,
            )
            .map_err(io::Error::other),
            "info" => serde_json::to_value(app::open_case(&a.path(2)?, false)?.info()?)
                .map_err(io::Error::other),
            "history" => {
                let cursor = a
                    .flag("cursor")
                    .map(|c| {
                        serde_json::from_str::<storage::ScanCursor>(&c).map_err(io::Error::other)
                    })
                    .transpose()?;
                let limit = a
                    .flag("limit")
                    .map(|c| {
                        c.parse::<usize>().map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "invalid page limit")
                        })
                    })
                    .transpose()?
                    .unwrap_or(128);
                let page =
                    app::open_case(&a.path(2)?, false)?.scan_history(cursor.as_ref(), limit)?;
                Ok(json!({"items":page.items,"next":page.next}))
            }
            "notes" => {
                let case = app::open_case(&a.path(2)?, true)?;
                case.set_notes(&a.word(3)?)?;
                Ok(json!({"saved":true}))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown case command",
            )),
        },
        _ => workflows::run(a),
    }
}

fn resource_policy(args: &Args, request: &mut app::scan::ScanRequest) -> io::Result<()> {
    let limits = &mut request.options.recursive;
    for (flag, target) in [
        ("max-member-bytes", &mut limits.max_member_bytes),
        ("max-tree-bytes", &mut limits.max_total_input_bytes),
        ("max-decoded-bytes", &mut limits.parser.max_decoded_bytes),
    ] {
        if let Some(value) = args.flag(flag) {
            *target = value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("--{flag} requires positive bytes"),
                    )
                })?;
        }
    }
    limits.parser.max_member_bytes = limits.max_member_bytes;
    if let Some(value) = args.flag("max-expansion-ratio") {
        limits.parser.max_expansion_ratio = value
            .parse::<u32>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid expansion ratio"))?;
    }
    Ok(())
}
fn main() {
    let mut command = None;
    let result = Args::parse(std::env::args_os().skip(1)).and_then(|a| {
        if a.flags.contains_key("help") || a.words.is_empty() {
            println!("{HELP}");
            return Ok(0);
        }
        command = Some(a.word(0)?);
        a.validate()?;
        let value = run(&a)?;
        let code = output::result_code(&value);
        output::write(
            &json!({"ok":true,"command":command,"result":value}),
            a.flags.contains_key("pretty"),
        )?;
        Ok(code)
    });
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        Err(error) => {
            let code = output::error_code(&error);
            eprintln!(
                "{}",
                json!({"ok":false,"command":command,"error":{"kind":output::error_kind(&error),"message":error.to_string(),"exit_code":code}})
            );
            std::process::exit(code);
        }
    }
}

fn pdf_credential(a: &Args, request: &mut app::scan::ScanRequest) -> io::Result<()> {
    use std::io::Read;
    if let Some(path) = a.flag_path("pdf-trust-roots") {
        request.options.pdf_trust.anchors_pem = app::read_bytes(&path, 128 * 1024)?;
    }
    if let Some(value) = a.flag("pdf-verification-time") {
        request.options.pdf_trust.evaluation_unix_seconds = Some(value.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid PDF verification Unix time",
            )
        })?);
    }
    request.options.pdf_trust.validate()?;
    if a.flags.contains_key("pdf-password-stdin") || a.flags.contains_key("input-password-stdin") {
        if a.flags.contains_key("pdf-password-stdin")
            && a.flags.contains_key("input-password-stdin")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "select one password stdin option",
            ));
        }
        let mut bytes = app::Zeroizing::new(Vec::new());
        io::stdin().take(16387).read_to_end(&mut bytes)?;
        if bytes.ends_with(b"\n") {
            bytes.pop();
            if bytes.ends_with(b"\r") {
                bytes.pop();
            }
        }
        request.pdf_password = Some(std::sync::Arc::new(app::core::scan::SessionSecret::new(
            bytes,
        )?));
    }
    Ok(())
}
