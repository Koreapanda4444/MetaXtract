use crate::args::Args;
use metaxtract_app::{self as app, analysis as a, storage as s, workflows as w};
use serde_json::{Value, json};
use std::io::{self, Read};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn value(v: impl serde::Serialize) -> io::Result<Value> {
    serde_json::to_value(v).map_err(io::Error::other)
}
pub(crate) fn query(args: &Args, scan: &str) -> io::Result<s::SearchQuery> {
    let mut q = a::search::parse(scan, &args.flag("query").unwrap_or_default())?;
    q.records.order = match args.flag("order").as_deref().unwrap_or("path") {
        "path" => s::RecordOrder::Path,
        "size" => s::RecordOrder::Size,
        "insertion" => s::RecordOrder::Insertion,
        _ => return Err(invalid("order must be path, size or insertion")),
    };
    Ok(q)
}
fn password(args: &Args) -> io::Result<app::Zeroizing<String>> {
    let password = if args.flags.contains_key("password-stdin") {
        let mut input = app::Zeroizing::new(String::new());
        io::stdin().take(16 * 1024 + 1).read_to_string(&mut input)?;
        if input.len() > 16 * 1024 {
            return Err(invalid("password input exceeds 16 KiB"));
        }
        while input.ends_with(['\n', '\r']) {
            input.pop();
        }
        input
    } else {
        app::Zeroizing::new(
            std::env::var("METAXTRACT_KEY_PASSWORD")
                .map_err(|_| invalid("use --password-stdin or METAXTRACT_KEY_PASSWORD"))?,
        )
    };
    if password.is_empty() || password.len() > 16 * 1024 {
        return Err(invalid("empty or oversized password"));
    }
    Ok(password)
}
fn signer(args: &Args) -> io::Result<Option<s::SigningIdentity>> {
    args.flag_path("key")
        .map(|path| {
            w::identity(
                &path,
                &args.flag("name").unwrap_or_else(|| "analyst".into()),
                &password(args)?,
            )
        })
        .transpose()
}
fn trust(args: &Args) -> io::Result<Option<String>> {
    args.flag_path("public-key")
        .map(|p| w::read_text(&p, 16 * 1024))
        .transpose()
}
pub fn run(args: &Args) -> io::Result<Value> {
    match args.word(0)?.as_str() {
        "sanitize-batch" => crate::batch_cli::run(args),
        "c2pa" => {
            let case_path = args
                .flag_path("case")
                .ok_or_else(|| invalid("c2pa verify requires --case PATH"))?;
            let case = app::open_case(&case_path, true)?;
            let mut request = app::c2pa::C2paRequest::new(args.path(2)?);
            request.original = args.flag_path("original");
            request.trust_pem = args.flag_path("trust-roots");
            request.policy_id = args.flag("policy-id");
            request.evaluation_time_unix = args
                .flag("verification-time")
                .map(|v| {
                    v.parse::<i64>()
                        .map_err(|_| invalid("invalid C2PA verification time"))
                })
                .transpose()?;
            value(app::c2pa::assess_and_store(
                &case,
                &request,
                app::core::scan::ScanControl::new(),
            )?)
        }
        "watch" => {
            let case_path = args
                .flag_path("case")
                .ok_or_else(|| invalid("watch requires --case PATH"))?;
            if !case_path.exists() {
                s::CaseWorkspace::create(&case_path, "Monitored directory")?;
            }
            let source = args.path(1)?;
            let include_hidden = args.flags.contains_key("include-hidden");
            let control = app::core::scan::ScanControl::new();
            let mut monitor =
                app::monitor::start(source.clone(), &case_path, include_hidden, &control)?;
            let interval = args
                .flag("interval-ms")
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| invalid("invalid monitor interval"))
                })
                .transpose()?
                .unwrap_or(5000);
            if !(1000..=3_600_000).contains(&interval) {
                return Err(invalid("monitor interval must be 1000..3600000 ms"));
            }
            let polls = args
                .flag("polls")
                .map(|v| v.parse::<u64>().map_err(|_| invalid("invalid poll count")))
                .transpose()?;
            if polls == Some(0) {
                return Err(invalid("poll count must be positive"));
            }
            let mut request = app::scan::ScanRequest::new(source, case_path);
            request.options.walk.include_hidden = include_hidden;
            let mut outcome =
                app::scan::run(&request, app::core::scan::ScanControl::new(), |_| Ok(()))?;
            let mut scanned = 1u64;
            let mut count = 0u64;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(interval));
                monitor.poll(&control)?;
                let batch = monitor.drain();
                if args.flags.contains_key("progress") {
                    eprintln!(
                        "{}",
                        json!({"monitor_progress":batch.progress,"coverage_complete":batch.coverage_complete,"coverage_reasons":batch.coverage_reasons})
                    );
                }
                count += 1;
                if batch.full_rescan_required || !batch.changes.is_empty() {
                    request.baseline = Some(outcome.scan_id.clone());
                    outcome =
                        app::scan::run(&request, app::core::scan::ScanControl::new(), |_| Ok(()))?;
                    scanned += 1;
                    let reason = if batch.changes.is_empty() {
                        "Monitoring coverage reconciled"
                    } else {
                        "Directory changes verified"
                    };
                    eprintln!("{reason}; scan {} completed", outcome.scan_id);
                }
                if polls.is_some_and(|limit| count >= limit) {
                    break;
                }
            }
            let final_batch = monitor.drain();
            Ok(
                json!({"polls":count,"scans":scanned,"coverage_complete":final_batch.coverage_complete,"coverage_reasons":final_batch.coverage_reasons,"progress":final_batch.progress,"last_scan":outcome.scan_id}),
            )
        }
        "sanitize" => {
            let mut request = app::sanitize::SanitizeRequest::new(args.path(1)?, args.path(2)?);
            request.allow_signature_invalidation =
                args.flag("allow-signature-invalidation").as_deref() == Some("true");
            if let Some(selection) = args.flag("remove") {
                request.options.sanitize_property_mask = app::sanitize::property_mask(&selection)?;
            }
            if let Some(selection) = args.flag("image-remove") {
                app::sanitize::image_policy(&selection)?.apply(&mut request.options)?;
            }
            if args.flag("preview").as_deref() == Some("true") {
                value(app::sanitize::preview_copy(
                    &request,
                    app::core::scan::ScanControl::new(),
                )?)
            } else {
                value(app::sanitize::create_copy(
                    &request,
                    app::core::scan::ScanControl::new(),
                )?)
            }
        }
        "doctor" | "diagnostics" => {
            let case = args
                .flag_path("case")
                .map(|p| app::open_case(&p, false))
                .transpose()?;
            w::diagnostics(case.as_ref(), None)
        }
        "cache" => Ok(
            json!({"purged_entries":app::core::scan::RecordCache::purge_existing(args.path(2)?)?}),
        ),
        "verify-originals" => {
            let case = app::open_case(&args.path(1)?, false)?;
            value(w::verify_originals(
                &case,
                &query(args, &args.word(2)?)?,
                &args.path(3)?,
            )?)
        }
        "export-evidence" => {
            let case = app::open_case(&args.path(1)?, false)?;
            value(w::export_evidence(
                &case,
                &query(args, &args.word(2)?)?,
                &args.path(3)?,
                &args.path(4)?,
            )?)
        }
        "verify-evidence" => value(a::export::verify_original_evidence(
            args.path(1)?,
            Default::default(),
        )?),
        "preview" => {
            let case = app::open_case(&args.path(1)?, false)?;
            let id = args
                .word(2)?
                .parse()
                .map_err(|_| invalid("invalid record id"))?;
            let record = case
                .record(id)?
                .ok_or_else(|| invalid("record not found"))?;
            let page = args
                .flag("page")
                .map(|value| {
                    value
                        .parse::<u32>()
                        .map_err(|_| invalid("invalid one-based page"))
                })
                .transpose()?
                .unwrap_or(1);
            value(app::preview::load_page(
                &record,
                &args.path(3)?,
                page,
                app::core::scan::ScanControl::new(),
            )?)
        }
        "search" => {
            let case = app::open_case(&args.path(1)?, args.flags.contains_key("save"))?;
            let q = query(args, &args.word(2)?)?;
            if let Some(name) = args.flag("save") {
                case.save_filter(&name, &s::FilterQuery::Structured(q.clone()))?;
            }
            let cursor = args
                .flag("cursor")
                .map(|c| serde_json::from_str::<s::PageCursor>(&c).map_err(io::Error::other))
                .transpose()?;
            let limit = args
                .flag("limit")
                .map(|n| {
                    n.parse::<usize>()
                        .map_err(|_| invalid("invalid page limit"))
                })
                .transpose()?
                .unwrap_or(128);
            let page = case.search_records(&q, cursor.as_ref(), limit)?;
            Ok(json!({"items":page.items,"next":page.next,"total":case.count_search(&q)?}))
        }
        "export" | "redact" => {
            let redact = args.word(0)? == "redact";
            let case = app::open_case(&args.path(1)?, false)?;
            let q = query(args, &args.word(2)?)?;
            let profile = w::profile(args.flag_path("profile").as_deref(), redact)?;
            if let Some(id) = args.flag("preview") {
                let id = id.parse().map_err(|_| invalid("invalid record id"))?;
                let record = case.record(id)?.ok_or_else(|| invalid("unknown record"))?;
                let alias = app::schema::EvidencePath::root(
                    app::schema::RelativePath::parse("evidence.bin").map_err(io::Error::other)?,
                );
                return value(a::redaction::preview(
                    &record,
                    profile
                        .as_ref()
                        .ok_or_else(|| invalid("preview requires a profile"))?,
                    Some(alias),
                    Default::default(),
                )?);
            }
            let format = match args.flag("format").as_deref().unwrap_or("jsonl") {
                "csv" => a::export::ExportFormat::Csv,
                "jsonl" => a::export::ExportFormat::Jsonl,
                _ => return Err(invalid("export format must be csv or jsonl")),
            };
            if let Some(path) = args.flag_path("columns") {
                if !matches!(format, a::export::ExportFormat::Csv) {
                    return Err(invalid("--columns requires --format csv"));
                }
                let columns = app::csv_export::read_columns(&path)?;
                let mut request = app::csv_export::CsvExportRequest::new(&case, q, columns)?;
                request.redaction = profile;
                return value(app::csv_export::create(&case, &request, &args.path(3)?)?);
            }
            value(a::export::export_records(
                &case,
                &q,
                args.path(3)?,
                format,
                profile.as_ref(),
                Default::default(),
            )?)
        }
        "report" => {
            let case = app::open_case(&args.path(1)?, false)?;
            let q = query(args, &args.word(2)?)?;
            let mut options = w::report_options(
                &args
                    .flag("title")
                    .unwrap_or_else(|| "Metadata investigation / 메타데이터 조사".into()),
                &args.flag("analyst").unwrap_or_default(),
            )?;
            options.redaction = w::profile(args.flag_path("profile").as_deref(), false)?;
            options.language = match args.flag("language").as_deref().unwrap_or("bilingual") {
                "en" => a::reporting::ReportLanguage::English,
                "ko" => a::reporting::ReportLanguage::Korean,
                "bilingual" => a::reporting::ReportLanguage::Bilingual,
                _ => return Err(invalid("report language must be en, ko or bilingual")),
            };
            options.expected_anchor = args
                .flag_path("trusted-anchor")
                .map(|p| w::read_json(&p))
                .transpose()?;
            let baseline = args
                .flag("baseline")
                .map(|id| a::search::parse(&id, ""))
                .transpose()?;
            let format = match args.flag("format").as_deref().unwrap_or("html") {
                "html" => a::reporting::ReportFormat::Html,
                "json" => a::reporting::ReportFormat::Json,
                _ => return Err(invalid("report format must be html or json")),
            };
            let identity = signer(args)?;
            let receipt = args.flag_path("receipt");
            if identity.is_some() && receipt.is_none() {
                return Err(invalid(
                    "signed reports require --receipt PATH to retain the signed manifest",
                ));
            }
            if receipt.as_ref().is_some_and(|p| p.exists()) {
                return Err(invalid("receipt destination exists"));
            }
            let mut request = app::report::ReportRequest::new(&case, q, options)?;
            request.baseline = baseline;
            request.content_source = args.flag_path("source-root");
            request.limits.job = crate::analysis_cli::limits(args)?;
            request.limits.max_total_input_bytes = request.limits.job.max_input_bytes;
            request.limits.max_total_disk_bytes = request.limits.job.max_disk_bytes;
            request.limits.max_output_bytes = request.limits.job.max_result_bytes;
            if args.flag("timeout-ms").is_some() {
                request.limits.max_wall_time_ms = request.limits.job.max_wall_time_ms;
            }
            let (control, _progress) = crate::analysis_cli::report_control(args)?;
            let out = app::report::create(
                &case,
                &request,
                &args.path(3)?,
                format,
                identity.as_ref(),
                control,
            )?;
            if let Some(path) = receipt {
                w::write_json(&path, &out)?;
            }
            value(out)
        }
        "keygen" => {
            let public = args.path(2)?;
            if public.exists() {
                return Err(invalid("public key destination exists"));
            }
            let identity = s::SigningIdentity::generate(
                &args.flag("name").unwrap_or_else(|| "analyst".into()),
            )?;
            identity.save_encrypted(args.path(1)?, &password(args)?)?;
            w::write_bytes(&public, identity.public_pem()?.as_bytes())?;
            Ok(
                json!({"name":identity.name(),"fingerprint":identity.fingerprint(),"public_key":public}),
            )
        }
        "sign" => {
            let bytes = app::read_bytes(&args.path(1)?, 256 * 1024 * 1024)?;
            let signature = signer(args)?
                .ok_or_else(|| invalid("sign requires --key PATH"))?
                .sign_manifest(&bytes);
            w::write_json(&args.path(2)?, &signature)?;
            value(signature)
        }
        "verify-report" => {
            let receipt: a::reporting::ReportOutput = w::read_json(&args.path(2)?)?;
            let public = w::read_text(&args.path(3)?, 16384)?;
            let input = std::fs::File::open(args.path(1)?)?;
            Ok(
                json!({"verified":true,"fingerprint":a::reporting::verify_report(input,&receipt,&public,Default::default())?}),
            )
        }
        "verify-signature" => {
            let bytes = app::read_bytes(&args.path(1)?, 256 * 1024 * 1024)?;
            let signature = w::read_json(&args.path(2)?)?;
            let public = w::read_text(&args.path(3)?, 16 * 1024)?;
            Ok(
                json!({"verified":true,"fingerprint":s::verify_manifest(&bytes,&signature,&public)?}),
            )
        }
        "bundle" => {
            let public = trust(args)?;
            match args.word(1)?.as_str() {
                "export" => value(app::open_case(&args.path(2)?, false)?.export_snapshot(
                    args.path(3)?,
                    signer(args)?.as_ref(),
                    &Default::default(),
                )?),
                "verify" => value(s::verify_snapshot(
                    args.path(2)?,
                    public.as_deref(),
                    &Default::default(),
                )?),
                "open" => value(
                    s::CaseWorkspace::open_snapshot(
                        args.path(2)?,
                        args.path(3)?,
                        s::AccessMode::ReadWrite,
                        public.as_deref(),
                        &Default::default(),
                    )?
                    .info()?,
                ),
                _ => Err(invalid("bundle expects export, verify or open")),
            }
        }
        "import" => {
            let case = app::open_case(&args.path(1)?, true)?;
            let input = args.path(2)?;
            let limits = s::ImportLimits::default();
            value(match args.flag("kind").as_deref().unwrap_or("jsonl") {
                "jsonl" => case.import_jsonl(input, &limits)?,
                "python" => case.import_python_case(input, &limits)?,
                "python-bundle" => {
                    case.import_python_bundle(input, trust(args)?.as_deref(), &limits)?
                }
                _ => {
                    return Err(invalid(
                        "import kind must be jsonl, python or python-bundle",
                    ));
                }
            })
        }
        "analyze" => {
            if let Some(result) = crate::analysis_cli::analyze(args) {
                return result;
            }
            let case = app::open_case(&args.path(1)?, false)?;
            let q = query(args, &args.word(2)?)?;
            if args.flag("view").as_deref() == Some("relationships") {
                use a::disk_relationships::{Focus, IndexControl, IndexLimits, build_index};
                if args.flags.contains_key("focus-record") && args.flags.contains_key("focus-group")
                {
                    return Err(invalid("choose a record or group focus"));
                }
                let focus = if let Some(value) = args.flag("focus-record") {
                    Focus::Record(
                        value
                            .parse()
                            .map_err(|_| invalid("invalid relationship record id"))?,
                    )
                } else if let Some(value) = args.flag("focus-group") {
                    Focus::Group(
                        value
                            .parse()
                            .map_err(|_| invalid("invalid relationship group id"))?,
                    )
                } else {
                    Focus::All
                };
                let offset = args
                    .flag("offset")
                    .map(|v| {
                        v.parse::<u64>()
                            .map_err(|_| invalid("invalid relationship offset"))
                    })
                    .transpose()?
                    .unwrap_or(0);
                let limit = args
                    .flag("limit")
                    .map(|v| {
                        v.parse::<usize>()
                            .map_err(|_| invalid("invalid relationship display limit"))
                    })
                    .transpose()?
                    .unwrap_or(200);
                let index = build_index(&case, &q, &IndexControl::new(), IndexLimits::default())?;
                return value(index.neighborhood(focus, offset, limit)?);
            }
            let records = app::collect(&case, &q)?;
            let limits = a::AnalysisLimits::default();
            match args.flag("view").as_deref().unwrap_or("dashboard") {
                "relationships" => value(a::relationships::build(&records, limits)?),
                "c2pa" => value(a::c2pa::extract(&records, limits)?),
                "signatures" => value(a::pdf_signatures::assess(&records, limits)?),
                "revisions" => value(a::pdf_revisions::assess(&records, limits)?),
                "verification" => value(
                    records
                        .iter()
                        .enumerate()
                        .map(|(index, record)| {
                            a::advanced_verification::assess(record, index as u64 + 1, None, limits)
                        })
                        .collect::<io::Result<Vec<_>>>()?,
                ),
                "timeline" => value(a::provenance::timeline(&records, limits)?),
                "locations" => {
                    let result = a::geo::location_analysis(&records, limits)?;
                    if let Some(format) = args.flag("format") {
                        if !result.issues.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "review invalid location claims before geographic export",
                            ));
                        }
                        let path = args
                            .flag_path("output")
                            .ok_or_else(|| invalid("geographic export requires --output PATH"))?;
                        match format.as_str() {
                            "geojson" => {
                                w::write_json(&path, &a::geo::geojson(&result.samples, limits)?)?
                            }
                            "kml" => w::write_bytes(
                                &path,
                                a::geo::kml(&result.samples, limits)?.as_bytes(),
                            )?,
                            _ => return Err(invalid("location format must be geojson or kml")),
                        }
                    } else if args.flag_path("output").is_some() {
                        return Err(invalid("--output requires --format"));
                    }
                    value(result)
                }
                "duplicates" => value(a::duplicates::exact(&records, limits)?),
                "similar" => {
                    let threshold = args
                        .flag("threshold")
                        .map(|v| {
                            v.parse::<u8>()
                                .map_err(|_| invalid("invalid visual threshold"))
                        })
                        .transpose()?
                        .unwrap_or(8);
                    if threshold > 64 {
                        return Err(invalid("visual threshold must be 0..64"));
                    }
                    let mut fingerprints = Vec::new();
                    let mut missing = Vec::new();
                    for record in &records {
                        let values = a::duplicates::record_visual_fingerprints(record, limits)?;
                        if values.is_empty() {
                            missing.push(record.source.path.clone());
                        }
                        fingerprints.extend(values);
                    }
                    Ok(
                        json!({"matches":a::duplicates::visually_similar(&fingerprints,threshold,limits)?,"missing_previews":missing}),
                    )
                }
                "findings" => value(
                    records
                        .iter()
                        .map(|r| a::findings::classify(r, limits))
                        .collect::<io::Result<Vec<_>>>()?,
                ),
                "dashboard" => value(
                    a::reporting::build_report(
                        &case,
                        &q,
                        &w::report_options("Case summary / 케이스 요약", "")?,
                        None,
                        None,
                        limits,
                    )?
                    .coverage,
                ),
                _ => Err(invalid("unknown analysis view")),
            }
        }
        _ => Err(invalid("unknown command; use --help")),
    }
}
