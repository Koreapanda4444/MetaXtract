use crate::{args::Args, workflows};
use metaxtract_app::{
    self as app,
    analysis::{
        disk_diff::DetailSection,
        jobs::{JobControl, JobLimits, JobStatus},
        scoped::AnalysisKind,
    },
    analysis_jobs::{AnalysisRequest, ScopePin},
};
use serde_json::{Value, json};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
fn number<T: std::str::FromStr>(a: &Args, flag: &str, default: T) -> io::Result<T> {
    a.flag(flag)
        .map(|v| v.parse().map_err(|_| invalid(&format!("invalid --{flag}"))))
        .transpose()
        .map(|v| v.unwrap_or(default))
}
pub(crate) fn limits(a: &Args) -> io::Result<JobLimits> {
    let mut l = JobLimits::default();
    l.max_records = number(a, "max-records", l.max_records)?;
    l.max_input_bytes = number(a, "max-input-bytes", l.max_input_bytes)?;
    l.max_working_bytes = number(a, "max-working-bytes", l.max_working_bytes)?;
    l.max_disk_bytes = number(a, "max-temp-bytes", l.max_disk_bytes)?;
    l.max_results = number(a, "max-results", l.max_results)?;
    l.max_result_bytes = number(a, "max-result-bytes", l.max_result_bytes)?;
    l.max_comparisons = number(a, "max-comparisons", l.max_comparisons)?;
    l.max_wall_time_ms = number(a, "timeout-ms", l.max_wall_time_ms)?;
    Ok(l)
}
pub(crate) struct Progress {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
pub(crate) fn report_control(
    a: &Args,
) -> io::Result<(
    app::analysis::streamed_report::ReportControl,
    Option<Progress>,
)> {
    let control = app::analysis::streamed_report::ReportControl::new();
    let signal = control.clone();
    ctrlc::set_handler(move || signal.cancel()).map_err(io::Error::other)?;
    let progress = if a.flags.contains_key("progress") {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let view = control.clone();
        let thread = std::thread::Builder::new()
            .name("metaxtract-report-progress".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    eprintln!("{}", json!({"event":"report","progress":view.progress()}));
                    std::thread::sleep(Duration::from_millis(100));
                }
            })?;
        Some(Progress {
            stop,
            thread: Some(thread),
        })
    } else {
        None
    };
    Ok((control, progress))
}
impl Drop for Progress {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
fn control(a: &Args) -> io::Result<(JobControl, Option<Progress>)> {
    let control = JobControl::new();
    let signal = control.clone();
    ctrlc::set_handler(move || signal.cancel()).map_err(io::Error::other)?;
    let progress = if a.flags.contains_key("progress") {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let view = control.clone();
        let thread = std::thread::Builder::new()
            .name("metaxtract-analysis-progress".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    eprintln!("{}", json!({"event":"analysis","progress":view.progress()}));
                    std::thread::sleep(Duration::from_millis(100));
                }
            })?;
        Some(Progress {
            stop,
            thread: Some(thread),
        })
    } else {
        None
    };
    Ok((control, progress))
}
fn page_parameters(a: &Args) -> io::Result<(u64, usize)> {
    let offset = number(a, "offset", 0u64)?;
    let limit = number(a, "limit", 64usize)?;
    if limit == 0 || limit > 256 {
        return Err(invalid("analysis --limit must be 1..256"));
    }
    Ok((offset, limit))
}
pub fn analyze(a: &Args) -> Option<io::Result<Value>> {
    let view = a.flag("view").unwrap_or_else(|| "dashboard".into());
    let kind = match view.as_str() {
        "timeline" => AnalysisKind::Timeline,
        "findings" | "dashboard" => AnalysisKind::Findings,
        "duplicates" => AnalysisKind::ExactDuplicates,
        "similar" => AnalysisKind::VisualSimilarity,
        "locations" => AnalysisKind::Geographic,
        "content" => AnalysisKind::ContentSimilarity,
        _ => return None,
    };
    Some((|| {
        let case = app::open_case(&a.path(1)?, false)?;
        let query = workflows::query(a, &a.word(2)?)?;
        let mut request = AnalysisRequest::new(&case, query, kind)?;
        request.limits = limits(a)?;
        request.content_source = a.flag_path("source-root");
        request.options.redaction =
            app::workflows::profile(a.flag_path("profile").as_deref(), false)?;
        request.options.cluster_radius_meters = number(a, "radius", 100.0)?;
        if kind == AnalysisKind::VisualSimilarity {
            request.options.visual_hamming_distance = number(a, "threshold", 8)?;
        }
        if kind == AnalysisKind::ContentSimilarity {
            request.options.content_threshold_millis = number(a, "threshold", 800)?;
        }
        let (control, _progress) = control(a)?;
        let job = app::analysis_jobs::run(&case, &request, control.clone())?;
        let section = a.flag("section").unwrap_or_else(|| {
            if kind == AnalysisKind::Geographic {
                "locations".into()
            } else {
                kind.name().into()
            }
        });
        let allowed: &[&str] = match kind {
            AnalysisKind::Timeline => &["timeline"],
            AnalysisKind::Findings => &["findings"],
            AnalysisKind::ExactDuplicates => &["exact_duplicates", "exact_members"],
            AnalysisKind::VisualSimilarity => &["visually_similar"],
            AnalysisKind::ContentSimilarity => &["content_similar"],
            AnalysisKind::Geographic => &[
                "locations",
                "geo_issues",
                "clusters",
                "cluster_members",
                "tracks",
                "track_members",
                "track_outliers",
                "track_unresolved",
            ],
        };
        if !allowed.contains(&section.as_str()) {
            return Err(invalid("section does not belong to the selected analysis"));
        }
        let (offset, limit) = page_parameters(a)?;
        let page = if matches!(
            job.summary().status,
            JobStatus::Complete | JobStatus::LimitReached | JobStatus::Cancelled
        ) && view != "dashboard"
        {
            Some(job.page_group(&section, a.flag("group").as_deref(), offset, limit)?)
        } else {
            None
        };
        let exported = if let Some(format) = a.flag("format") {
            if kind != AnalysisKind::Geographic || !["kml", "geojson"].contains(&format.as_str()) {
                return Err(invalid("geographic format must be geojson or kml"));
            }
            let path = a
                .flag_path("output")
                .ok_or_else(|| invalid("geographic export requires --output PATH"))?;
            Some(
                json!({"path":path,"bytes":app::analysis_jobs::export_geography(&job,&path,format=="kml",control)?}),
            )
        } else {
            None
        };
        Ok(
            json!({"format":"metaxtract.analysis-page.v1","summary":job.public_summary(),"page":page,"export":exported}),
        )
    })())
}
pub fn compare(a: &Args) -> io::Result<Value> {
    let case = app::open_case(&a.path(1)?, false)?;
    let before = workflows::query(a, &a.word(2)?)?;
    let after = workflows::query(a, &a.word(3)?)?;
    let pin = ScopePin::capture(&case)?;
    let options = app::analysis::disk_diff::ComparisonOptions {
        redaction: app::workflows::profile(a.flag_path("profile").as_deref(), false)?,
    };
    let (control, _progress) = control(a)?;
    let job = app::analysis_jobs::compare(
        &case,
        &pin,
        &before,
        &after,
        &options,
        limits(a)?,
        control.clone(),
    )?;
    let (offset, limit) = page_parameters(a)?;
    let page = if matches!(
        job.summary().status,
        JobStatus::Complete | JobStatus::Cancelled | JobStatus::LimitReached
    ) {
        if let (Some(before), Some(after)) = (a.flag("detail-before"), a.flag("detail-after")) {
            let section = match a.flag("detail-section").as_deref().unwrap_or("fields") {
                "fields" => DetailSection::Fields,
                "claims" => DetailSection::Claims,
                _ => return Err(invalid("detail section must be fields or claims")),
            };
            serde_json::to_value(
                job.detail(
                    before
                        .parse()
                        .map_err(|_| invalid("invalid before record ID"))?,
                    after
                        .parse()
                        .map_err(|_| invalid("invalid after record ID"))?,
                    section,
                    offset,
                    limit.min(128),
                    control,
                )?,
            )
            .map_err(io::Error::other)?
        } else {
            if a.flag("detail-before").is_some() || a.flag("detail-after").is_some() {
                return Err(invalid("both detail record IDs are required"));
            }
            let section = a.flag("section").unwrap_or_else(|| "changed".into());
            if !["changed", "added", "removed", "relocations"].contains(&section.as_str()) {
                return Err(invalid(
                    "comparison section must be changed, added, removed or relocations",
                ));
            }
            serde_json::to_value(job.page(&section, offset, limit)?).map_err(io::Error::other)?
        }
    } else {
        Value::Null
    };
    Ok(json!({"format":"metaxtract.comparison-page.v1","summary":job.public_summary(),"page":page}))
}
