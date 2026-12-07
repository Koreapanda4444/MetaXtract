use crate::{desktop::Desktop, inspectors::json_view};
use eframe::egui;
use metaxtract_app::{
    self as app,
    analysis::{
        disk_diff::{Comparison, DetailSection},
        jobs::{JobControl, JobLimits, JobStatus, JobSummary, ResultPage, ScopedJob},
        scoped::{AnalysisKind as Kind, AnalysisOptions},
    },
    analysis_jobs::{AnalysisRequest, ScopePin},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver},
    },
    time::{Duration, Instant},
};

const KINDS: [Kind; 6] = [
    Kind::Timeline,
    Kind::Findings,
    Kind::ExactDuplicates,
    Kind::VisualSimilarity,
    Kind::Geographic,
    Kind::ContentSimilarity,
];
fn label(k: Kind) -> &'static str {
    crate::i18n::tr(match k {
        Kind::Timeline => "Timeline",
        Kind::Findings => "Findings",
        Kind::ExactDuplicates => "Exact duplicates",
        Kind::VisualSimilarity => "Visual similarity",
        Kind::Geographic => "Locations",
        Kind::ContentSimilarity => "Content similarity",
    })
}
fn sections(k: Kind) -> &'static [&'static str] {
    match k {
        Kind::Timeline => &["timeline"],
        Kind::Findings => &["findings"],
        Kind::ExactDuplicates => &["exact_duplicates", "exact_members"],
        Kind::VisualSimilarity => &["visually_similar"],
        Kind::ContentSimilarity => &["content_similar"],
        Kind::Geographic => &[
            "locations",
            "geo_issues",
            "clusters",
            "cluster_members",
            "tracks",
            "track_members",
            "track_outliers",
            "track_unresolved",
        ],
    }
}
pub(crate) enum ViewJob {
    Analysis(ScopedJob),
    Comparison(Comparison),
}
impl ViewJob {
    fn summary(&self) -> JobSummary {
        match self {
            Self::Analysis(j) => j.public_summary(),
            Self::Comparison(j) => j.public_summary(),
        }
    }
    fn current(&self) -> io::Result<()> {
        match self {
            Self::Analysis(j) => j.current(),
            Self::Comparison(j) => j.current(),
        }
    }
    fn page(&self, section: &str, group: Option<&str>, offset: u64) -> io::Result<ResultPage> {
        match self {
            Self::Analysis(j) => j.page_group(section, group, offset, 64),
            Self::Comparison(j) => j.page(section, offset, 64),
        }
    }
}
type SharedJob = Arc<Mutex<ViewJob>>;
#[derive(Default)]
pub(crate) struct Slot {
    pub summary: Option<JobSummary>,
    request_key: String,
    control: Option<JobControl>,
    completion: Option<Receiver<Result<ViewJob, String>>>,
    job: Option<SharedJob>,
    page_work: Option<Receiver<Result<ResultPage, String>>>,
    validation: Option<Receiver<Result<(), String>>>,
    detail_work: Option<Receiver<Result<Value, String>>>,
    detail_control: Option<JobControl>,
    page: Option<ResultPage>,
    detail: Option<Value>,
    error: Option<String>,
    section: String,
    group: Option<String>,
    offset: u64,
    history: Vec<(String, Option<String>, u64)>,
    validated: Option<Instant>,
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl Slot {
    pub fn running(&self) -> bool {
        self.completion.is_some()
            || self.page_work.is_some()
            || self.detail_work.is_some()
            || self.validation.is_some()
    }
    pub fn cancel(&self) {
        if let Some(c) = &self.detail_control {
            c.cancel();
        }
        if let Some(c) = &self.control {
            c.cancel();
        }
    }
    fn start(
        &mut self,
        ctx: &egui::Context,
        key: String,
        section: &str,
        control: JobControl,
        work: impl FnOnce() -> io::Result<ViewJob> + Send + 'static,
    ) -> io::Result<()> {
        self.cancel();
        self.completion = None;
        self.detail_control = None;
        self.control = Some(control);
        self.request_key = key;
        self.section = section.into();
        self.group = None;
        self.offset = 0;
        self.history.clear();
        self.error = None;
        self.page = None;
        self.detail = None;
        self.job = None;
        self.summary = None;
        self.page_work = None;
        self.validation = None;
        self.detail_work = None;
        let (tx, rx) = mpsc::sync_channel(1);
        let context = ctx.clone();
        std::thread::Builder::new()
            .name("metaxtract-analysis".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                    .unwrap_or_else(|_| Err(io::Error::other("analysis task panicked")))
                    .map_err(|e| e.to_string());
                let _ = tx.send(result);
                context.request_repaint();
            })?;
        self.completion = Some(rx);
        Ok(())
    }
    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(result) = self.completion.as_ref().and_then(|r| match r.try_recv() {
            Ok(v) => Some(v),
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("analysis task disconnected".into())),
            Err(_) => None,
        }) {
            self.completion = None;
            match result {
                Ok(job) => {
                    self.summary = Some(job.summary());
                    self.job = Some(Arc::new(Mutex::new(job)));
                    self.validated = Some(Instant::now());
                    if self.summary.as_ref().is_some_and(|s| {
                        matches!(
                            s.status,
                            JobStatus::Complete | JobStatus::LimitReached | JobStatus::Cancelled
                        )
                    }) {
                        self.request_page(ctx);
                    }
                }
                Err(e) => self.error = Some(e),
            }
        }
        if let Some(result) = self.page_work.as_ref().and_then(|r| match r.try_recv() {
            Ok(v) => Some(v),
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("analysis page task disconnected".into()))
            }
            Err(_) => None,
        }) {
            self.page_work = None;
            match result {
                Ok(p) => {
                    self.page = Some(p);
                    self.validated = Some(Instant::now());
                    self.error = None;
                }
                Err(e) => {
                    self.error = Some(e);
                    self.page = None;
                }
            }
        }
        if let Some(result) = self.validation.as_ref().and_then(|r| match r.try_recv() {
            Ok(v) => Some(v),
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("analysis validation task disconnected".into()))
            }
            Err(_) => None,
        }) {
            self.validation = None;
            self.validated = Some(Instant::now());
            if let Err(e) = result {
                self.error = Some(e);
                self.page = None;
                self.detail = None;
            }
        }
        if let Some(result) = self.detail_work.as_ref().and_then(|r| match r.try_recv() {
            Ok(v) => Some(v),
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("comparison detail task disconnected".into()))
            }
            Err(_) => None,
        }) {
            self.detail_work = None;
            match result {
                Ok(v) => self.detail = Some(v),
                Err(e) => self.error = Some(e),
            }
        }
        if self.running() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
    }
    fn request_page(&mut self, ctx: &egui::Context) {
        let Some(job) = self.job.clone() else {
            return;
        };
        let (section, group, offset) = (self.section.clone(), self.group.clone(), self.offset);
        let (tx, rx) = mpsc::sync_channel(1);
        let context = ctx.clone();
        match std::thread::Builder::new()
            .name("metaxtract-analysis-page".into())
            .spawn(move || {
                let result = job
                    .lock()
                    .map_err(|_| io::Error::other("analysis result lock poisoned"))
                    .and_then(|j| j.page(&section, group.as_deref(), offset))
                    .map_err(|e| e.to_string());
                let _ = tx.send(result);
                context.request_repaint();
            }) {
            Ok(_) => self.page_work = Some(rx),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    fn validate(&mut self, ctx: &egui::Context) {
        if self.validation.is_some()
            || self.page_work.is_some()
            || self.error.is_some()
            || self
                .validated
                .is_some_and(|t| t.elapsed() < Duration::from_millis(750))
        {
            return;
        }
        let Some(job) = self.job.clone() else {
            return;
        };
        if self
            .summary
            .as_ref()
            .is_none_or(|s| matches!(s.status, JobStatus::Failed | JobStatus::NotRun))
        {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let context = ctx.clone();
        match std::thread::Builder::new()
            .name("metaxtract-analysis-current".into())
            .spawn(move || {
                let result = job
                    .lock()
                    .map_err(|_| io::Error::other("analysis result lock poisoned"))
                    .and_then(|j| j.current())
                    .map_err(|e| e.to_string());
                let _ = tx.send(result);
                context.request_repaint();
            }) {
            Ok(_) => self.validation = Some(rx),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    fn move_page(
        &mut self,
        ctx: &egui::Context,
        section: String,
        group: Option<String>,
        offset: u64,
    ) {
        if self.history.len() == 128 {
            self.history.remove(0);
        }
        self.history
            .push((self.section.clone(), self.group.clone(), self.offset));
        self.section = section;
        self.group = group;
        self.offset = offset;
        self.page = None;
        self.detail = None;
        self.request_page(ctx);
    }
    fn detail(&mut self, ctx: &egui::Context, value: &Value, section: DetailSection, offset: u64) {
        let Some(job) = self.job.clone() else {
            return;
        };
        let ids = (
            value.get("before_record_id").and_then(Value::as_i64),
            value.get("after_record_id").and_then(Value::as_i64),
        );
        let (Some(a), Some(b)) = ids else {
            return;
        };
        let control = JobControl::new();
        self.detail_control = Some(control.clone());
        let (tx, rx) = mpsc::sync_channel(1);
        let context = ctx.clone();
        match std::thread::Builder::new()
            .name("metaxtract-comparison-detail".into())
            .spawn(move || {
                let result = (|| {
                    let j = job
                        .lock()
                        .map_err(|_| io::Error::other("comparison result lock poisoned"))?;
                    let ViewJob::Comparison(j) = &*j else {
                        return Err(io::Error::other("not a comparison"));
                    };
                    serde_json::to_value(j.detail(a, b, section, offset, 64, control)?)
                        .map_err(io::Error::other)
                })();
                let _ = tx.send(result.map_err(|e| e.to_string()));
                context.request_repaint();
            }) {
            Ok(_) => self.detail_work = Some(rx),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    fn draw(
        &mut self,
        ui: &mut egui::Ui,
        key: &str,
        choices: &[&str],
        current_revision: Option<u64>,
    ) -> Option<Action> {
        if let Some(c) = &self.control
            && self.completion.is_some()
        {
            let p = c.progress();
            ui.label(crate::textf!(
                "Processed {} / {} · {} results",
                "처리 {} / {} · 결과 {}개",
                p.processed_records,
                if p.total_records_known {
                    p.total_records.to_string()
                } else {
                    "?".into()
                },
                p.results
            ));
            if ui.button(crate::i18n::tr("Cancel")).clicked() {
                c.cancel();
            }
        }
        if let Some(e) = &self.error {
            ui.colored_label(egui::Color32::YELLOW, e);
        }
        if let Some(s) = &self.summary {
            ui.label(crate::textf!(
                "{:?} · revision {} · {} / {} records · {} results",
                "{:?} · 수정 {} · 레코드 {} / {} · 결과 {}개",
                s.status,
                s.scope.revision,
                s.processed_records,
                if s.total_records_known {
                    s.total_records.to_string()
                } else {
                    "?".into()
                },
                s.results
            ));
            if let Some(reason) = &s.reason {
                ui.label(crate::i18n::bilingual(reason));
            }
            ui.collapsing(crate::i18n::tr("Coverage and resource use"), |ui| {
                json_view(ui, s)
            });
        }
        if (self.request_key != key && !self.request_key.is_empty())
            || self
                .summary
                .as_ref()
                .is_some_and(|s| current_revision.is_some_and(|r| r != s.scope.revision))
        {
            ui.colored_label(
                egui::Color32::YELLOW,
                crate::i18n::tr("Older snapshot; run analysis again for the current selection"),
            );
            return None;
        }
        if self.page_work.is_some() {
            ui.spinner();
        }
        let mut section = self.section.clone();
        ui.horizontal_wrapped(|ui| {
            for name in choices {
                if ui
                    .selectable_value(&mut section, (*name).into(), section_label(name))
                    .clicked()
                {
                    self.group = None;
                }
            }
        });
        if section != self.section {
            self.move_page(ui.ctx(), section, None, 0);
        }
        let mut action = None;
        let mut move_to = None;
        let mut show_detail = None;
        let mut back = false;
        if let Some(page) = &self.page {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.history.is_empty() && self.page_work.is_none(),
                        egui::Button::new(crate::i18n::tr("Back")),
                    )
                    .clicked()
                {
                    back = true;
                }
                if ui
                    .add_enabled(
                        page.offset > 0 && self.page_work.is_none(),
                        egui::Button::new(crate::i18n::tr("First page")),
                    )
                    .clicked()
                {
                    move_to = Some((self.section.clone(), self.group.clone(), 0));
                }
                ui.label(format!(
                    "{}–{} / {}",
                    page.offset + u64::from(!page.items.is_empty()),
                    page.offset + page.items.len() as u64,
                    page.total
                ));
                if ui
                    .add_enabled(
                        page.next_offset.is_some() && self.page_work.is_none(),
                        egui::Button::new(crate::i18n::tr("Next")),
                    )
                    .clicked()
                {
                    move_to = page
                        .next_offset
                        .map(|n| (self.section.clone(), self.group.clone(), n));
                }
            });
            if self.section == "locations" {
                map_page(ui, page);
            }
            egui::ScrollArea::vertical()
                .id_salt("scoped-results")
                .max_height(440.0)
                .show(ui, |ui| {
                    for (i, value) in page.items.iter().enumerate() {
                        ui.push_id(i, |ui| {
                            ui.group(|ui| {
                                ui.label(brief(value));
                                ui.horizontal_wrapped(|ui| {
                                    if let Some(id) = page.record_ids.get(i).copied().flatten()
                                        && ui
                                            .button(crate::i18n::tr("Open file inspector"))
                                            .clicked()
                                    {
                                        action = Some(Action::Open(id));
                                    }
                                    for (field, name) in [
                                        ("first_record_id", "Open first file"),
                                        ("before_record_id", "Open before file"),
                                        ("after_record_id", "Open after file"),
                                    ] {
                                        if let Some(id) = value.get(field).and_then(Value::as_i64)
                                            && ui.small_button(crate::i18n::tr(name)).clicked()
                                        {
                                            action = Some(Action::Open(id));
                                        }
                                    }
                                    if let (Some(a), Some(b)) =
                                        (value.get("first"), value.get("second"))
                                        && ui
                                            .small_button(crate::i18n::tr("Compare pair"))
                                            .clicked()
                                        && let (Ok(a), Ok(b)) = (
                                            serde_json::from_value(a.clone()),
                                            serde_json::from_value(b.clone()),
                                        )
                                    {
                                        action = Some(Action::Pair(a, b));
                                    }
                                    let members = match self.section.as_str() {
                                        "exact_duplicates" => Some("exact_members"),
                                        "clusters" => Some("cluster_members"),
                                        "tracks" => Some("track_members"),
                                        _ => None,
                                    };
                                    if let (Some(section), Some(group)) =
                                        (members, value.get("group").and_then(Value::as_str))
                                        && ui
                                            .small_button(crate::i18n::tr("View members"))
                                            .clicked()
                                    {
                                        move_to = Some((section.into(), Some(group.into()), 0));
                                    }
                                    if self.section == "changed" {
                                        if ui
                                            .small_button(crate::i18n::tr("Field changes"))
                                            .clicked()
                                        {
                                            show_detail =
                                                Some((value.clone(), DetailSection::Fields, 0));
                                        }
                                        if ui
                                            .small_button(crate::i18n::tr("Claim changes"))
                                            .clicked()
                                        {
                                            show_detail =
                                                Some((value.clone(), DetailSection::Claims, 0));
                                        }
                                    }
                                });
                                ui.collapsing(crate::i18n::tr("Evidence and details"), |ui| {
                                    json_view(ui, value)
                                });
                            });
                        });
                    }
                });
        }
        if let Some(detail) = &self.detail {
            ui.separator();
            json_view(ui, detail);
            if let Some(next) = detail.get("next_offset").and_then(Value::as_u64)
                && ui.button(crate::i18n::tr("Next detail page")).clicked()
                && let (Some(change), Some(section)) = (detail.get("change"), detail.get("section"))
                && let Ok(section) = serde_json::from_value(section.clone())
            {
                show_detail = Some((change.clone(), section, next));
            }
        }
        if back {
            if let Some((section, group, offset)) = self.history.pop() {
                self.section = section;
                self.group = group;
                self.offset = offset;
                self.page = None;
                self.detail = None;
                self.request_page(ui.ctx());
            }
        } else if let Some((section, group, offset)) = move_to {
            self.move_page(ui.ctx(), section, group, offset);
        }
        if let Some((value, section, offset)) = show_detail {
            self.detail(ui.ctx(), &value, section, offset);
        }
        self.validate(ui.ctx());
        ui.ctx().request_repaint_after(Duration::from_millis(750));
        action
    }
}
fn section_label(name: &str) -> &str {
    crate::i18n::tr(match name {
        "exact_members" | "cluster_members" | "track_members" => "Members",
        "exact_duplicates" => "Exact duplicates",
        "visually_similar" => "Visual similarity",
        "content_similar" => "Content similarity",
        "timeline" => "Timeline",
        "findings" => "Findings",
        "locations" => "Locations",
        "clusters" => "Clusters",
        "tracks" => "Tracks",
        "geo_issues" => "Invalid locations",
        "track_outliers" => "Speed outliers",
        "track_unresolved" => "Unresolved times",
        "added" => "Added",
        "removed" => "Removed",
        "changed" => "Changed",
        "relocations" => "Moved",
        s => s,
    })
}
fn brief(value: &Value) -> String {
    let text = |k: &str| {
        value
            .get(k)
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            })
            .unwrap_or_default()
    };
    let mut s = [
        "path",
        "first",
        "second",
        "before_path",
        "after_path",
        "group",
        "event",
        "message",
        "score_millis",
        "member_count",
    ]
    .iter()
    .map(|k| text(k))
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(" · ");
    if s.is_empty() {
        s = value.to_string();
    }
    s.chars().take(600).collect()
}
fn map_page(ui: &mut egui::Ui, page: &ResultPage) {
    ui.weak(crate::i18n::tr(
        "Map shows this result page; every selected record was included in analysis.",
    ));
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().min(640.0), 220.0),
        egui::Sense::hover(),
    );
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, egui::Color32::from_rgb(20, 31, 45));
    for v in &page.items {
        if let (Some(lat), Some(lon)) = (
            v.pointer("/point/latitude").and_then(Value::as_f64),
            v.pointer("/point/longitude").and_then(Value::as_f64),
        ) {
            painter.circle_filled(
                egui::pos2(
                    rect.left() + ((lon + 180.0) / 360.0) as f32 * rect.width(),
                    rect.top() + ((90.0 - lat) / 180.0) as f32 * rect.height(),
                ),
                3.0,
                egui::Color32::LIGHT_BLUE,
            );
        }
    }
}
enum Action {
    Open(i64),
    Pair(app::schema::EvidencePath, app::schema::EvidencePath),
}
pub(crate) struct ScopedUi {
    slots: BTreeMap<Kind, Slot>,
    kind: Kind,
    pub content_source: Option<PathBuf>,
    pub limits: JobLimits,
    visual_threshold: u8,
    content_threshold: u16,
    pair_request_key: String,
}
impl Default for ScopedUi {
    fn default() -> Self {
        Self {
            slots: Default::default(),
            kind: Kind::Timeline,
            content_source: None,
            limits: Default::default(),
            visual_threshold: 8,
            content_threshold: 800,
            pair_request_key: String::new(),
        }
    }
}
impl ScopedUi {
    pub fn running(&self) -> bool {
        self.slots.values().any(Slot::running)
    }
    pub fn cancel(&self) {
        for slot in self.slots.values() {
            slot.cancel();
        }
    }
    pub fn complete_count(&self) -> Option<u64> {
        self.slots.values().find_map(|s| {
            s.summary
                .as_ref()
                .filter(|s| s.status == JobStatus::Complete)
                .map(|s| s.processed_records)
        })
    }
}
#[derive(Default)]
pub(crate) struct ComparisonUi {
    pub slot: Slot,
}
fn key(query: &app::storage::SearchQuery, operation: &str, options: &Value) -> String {
    serde_json::to_string(&(query, operation, options)).unwrap_or_default()
}
fn analysis_key(
    query: &app::storage::SearchQuery,
    kind: Kind,
    options: &AnalysisOptions,
    source: Option<&std::path::Path>,
    limits: JobLimits,
) -> String {
    let source = if kind == Kind::ContentSimilarity {
        source.map(app::core::scan::NativePath::from_path)
    } else {
        None
    };
    key(
        query,
        kind.name(),
        &serde_json::json!({"options":options.scope(kind),"source":source,"limits":limits}),
    )
}
impl Desktop {
    fn scoped_options(&self) -> AnalysisOptions {
        AnalysisOptions {
            visual_hamming_distance: self.analysis.scoped.visual_threshold,
            content_threshold_millis: self.analysis.scoped.content_threshold,
            cluster_radius_meters: self.analysis.radius,
            track_groups: self.analysis.groups.clone(),
            ..Default::default()
        }
    }
    pub(crate) fn request_analysis(&mut self, ctx: &egui::Context) {
        let kind = match self.analysis.view {
            1 => Kind::Timeline,
            2 => Kind::Geographic,
            4 => Kind::Findings,
            _ => self.analysis.scoped.kind,
        };
        self.start_scoped_analysis(ctx, kind);
    }
    fn start_scoped_analysis(&mut self, ctx: &egui::Context, kind: Kind) {
        let result = (|| -> io::Result<()> {
            let case = self
                .case
                .clone()
                .ok_or_else(|| io::Error::other("Open a case first"))?;
            let query = self.active_query(self.analysis.selected)?;
            let mut request = AnalysisRequest::new(&case, query, kind)?;
            request.options = self.scoped_options();
            request.limits = self.analysis.scoped.limits;
            request.content_source = self.analysis.scoped.content_source.clone();
            if let Some(info) = self.info.as_mut() {
                info.revision = request.pin.revision;
            }
            let request_key = analysis_key(
                &request.query,
                kind,
                &request.options,
                request.content_source.as_deref(),
                request.limits,
            );
            let control = JobControl::new();
            let worker_control = control.clone();
            self.analysis.scoped.slots.entry(kind).or_default().start(
                ctx,
                request_key,
                sections(kind)[0],
                control,
                move || {
                    app::analysis_jobs::run(&case, &request, worker_control).map(ViewJob::Analysis)
                },
            )
        })();
        if let Err(e) = result {
            self.report_error(e);
        }
    }
    pub(crate) fn poll_scoped_jobs(&mut self, ctx: &egui::Context) {
        for slot in self.analysis.scoped.slots.values_mut() {
            slot.poll(ctx);
        }
        self.search.disk_comparison.slot.poll(ctx);
    }
    pub(crate) fn scoped_analysis_view(&mut self, ui: &mut egui::Ui) {
        match self.analysis.view {
            1 => self.analysis.scoped.kind = Kind::Timeline,
            2 => self.analysis.scoped.kind = Kind::Geographic,
            4 => self.analysis.scoped.kind = Kind::Findings,
            3 if !matches!(
                self.analysis.scoped.kind,
                Kind::ExactDuplicates | Kind::VisualSimilarity | Kind::ContentSimilarity
            ) =>
            {
                self.analysis.scoped.kind = Kind::ExactDuplicates
            }
            _ => {}
        }
        let mut start = None;
        for kind in KINDS {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_value(&mut self.analysis.scoped.kind, kind, label(kind))
                    .clicked()
                {
                    self.analysis.view = match kind {
                        Kind::Timeline => 1,
                        Kind::Geographic => 2,
                        Kind::Findings => 4,
                        _ => 3,
                    };
                }
                let slot = self.analysis.scoped.slots.get(&kind);
                let running = slot.is_some_and(|s| s.completion.is_some());
                if ui
                    .add_enabled(
                        !running && !self.scan.running(),
                        egui::Button::new(crate::i18n::tr("Run")),
                    )
                    .clicked()
                {
                    start = Some(kind);
                }
                if let Some(slot) = slot {
                    if running {
                        ui.spinner();
                        if ui.small_button(crate::i18n::tr("Cancel")).clicked() {
                            slot.cancel();
                        }
                    } else if let Some(s) = &slot.summary {
                        ui.label(format!("{:?} · {}", s.status, s.results));
                    }
                }
            });
        }
        if let Some(kind) = start {
            self.start_scoped_analysis(ui.ctx(), kind);
        }
        let kind = self.analysis.scoped.kind;
        if kind == Kind::VisualSimilarity {
            ui.add(
                egui::Slider::new(&mut self.analysis.scoped.visual_threshold, 0..=64)
                    .text(crate::i18n::tr("Maximum Hamming distance")),
            );
        }
        if kind == Kind::ContentSimilarity {
            ui.add(
                egui::Slider::new(&mut self.analysis.scoped.content_threshold, 0..=1000)
                    .text(crate::i18n::tr("Minimum similarity (‰)")),
            );
        }
        if kind == Kind::Geographic {
            ui.horizontal(|ui| {
                if ui.button(crate::i18n::tr("Export GeoJSON")).clicked() {
                    self.picker = Some(crate::files::Picker::new(crate::files::Purpose::GeoJson));
                }
                if ui.button(crate::i18n::tr("Export KML")).clicked() {
                    self.picker = Some(crate::files::Picker::new(crate::files::Purpose::Kml));
                }
            });
        }
        ui.collapsing(crate::i18n::tr("Analysis resource budgets"), |ui| {
            let l = &mut self.analysis.scoped.limits;
            for (label, value) in [
                ("Input records", &mut l.max_records),
                ("Input bytes", &mut l.max_input_bytes),
                ("Temporary disk bytes", &mut l.max_disk_bytes),
                ("Result rows", &mut l.max_results),
                ("Result bytes", &mut l.max_result_bytes),
                ("Comparisons", &mut l.max_comparisons),
                ("Time limit (ms)", &mut l.max_wall_time_ms),
            ] {
                ui.horizontal(|ui| {
                    ui.label(crate::i18n::tr(label));
                    ui.add(egui::DragValue::new(value).range(1..=i64::MAX as u64));
                });
            }
            ui.horizontal(|ui| {
                ui.label(crate::i18n::tr("Working buffer bytes"));
                ui.add(
                    egui::DragValue::new(&mut l.max_working_bytes)
                        .range(256 * 1024..=1024 * 1024 * 1024),
                );
            });
        });
        if kind == Kind::ContentSimilarity {
            ui.label(crate::i18n::tr("Content similarity reads only an explicitly chosen source and verifies its recorded hash."));
            ui.horizontal(|ui| {
                if ui
                    .button(crate::i18n::tr("Choose source file or folder"))
                    .clicked()
                {
                    self.picker = Some(crate::files::Picker::new(
                        crate::files::Purpose::AnalysisContent,
                    ));
                }
                if ui.button(crate::i18n::tr("Clear")).clicked() {
                    self.analysis.scoped.content_source = None;
                }
            });
            if let Some(path) = &self.analysis.scoped.content_source {
                ui.label(path.display().to_string());
            }
        }
        ui.separator();
        let query = match self.active_query(self.analysis.selected) {
            Ok(q) => q,
            Err(e) => {
                ui.label(e.to_string());
                return;
            }
        };
        let request_key = analysis_key(
            &query,
            kind,
            &self.scoped_options(),
            self.analysis.scoped.content_source.as_deref(),
            self.analysis.scoped.limits,
        );
        let action = self.analysis.scoped.slots.entry(kind).or_default().draw(
            ui,
            &request_key,
            sections(kind),
            self.info.as_ref().map(|i| i.revision),
        );
        match action {
            Some(Action::Open(id)) => {
                self.focus_record(ui.ctx(), id);
                self.tab = crate::state::Tab::Records;
            }
            Some(Action::Pair(a, b)) => {
                self.analysis.scoped.pair_request_key = request_key.clone();
                if let Some(scan) = self.active_scan.clone() {
                    self.load_pair(ui.ctx(), scan, (a, b));
                }
            }
            None => {}
        }
        if self.analysis.scoped.pair_request_key == request_key {
            self.scoped_pair_previews(ui);
        }
    }
    pub(crate) fn export_scoped_geo(&mut self, ctx: &egui::Context, path: PathBuf, kml: bool) {
        let Some(slot) = self.analysis.scoped.slots.get(&Kind::Geographic) else {
            self.report_error(crate::i18n::tr("Run location analysis first"));
            return;
        };
        let Some(job) = slot.job.clone() else {
            return;
        };
        let current = self.active_query(self.analysis.selected).map(|q| {
            analysis_key(
                &q,
                Kind::Geographic,
                &self.scoped_options(),
                None,
                self.analysis.scoped.limits,
            )
        });
        if current.as_ref().ok() != Some(&slot.request_key) {
            self.report_error(crate::i18n::tr(
                "Older snapshot; run analysis again for the current selection",
            ));
            return;
        }
        self.task(
            ctx,
            crate::i18n::tr("Exporting locations"),
            move || {
                let j = job
                    .lock()
                    .map_err(|_| io::Error::other("analysis result lock poisoned"))?;
                let ViewJob::Analysis(j) = &*j else {
                    return Err(io::Error::other("not a location analysis"));
                };
                app::analysis_jobs::export_geography(j, &path, kml, JobControl::new()).map(|_| ())
            },
            |_, ()| {},
        );
    }
    pub(crate) fn scoped_comparison_view(&mut self, ui: &mut egui::Ui) {
        if self.search.before.is_empty() {
            self.search.before = self
                .scans
                .get(1)
                .or(self.scans.first())
                .map(|s| s.id.clone())
                .unwrap_or_default();
        }
        if self.search.after.is_empty() {
            self.search.after = self.active_scan.clone().unwrap_or_default();
        }
        ui.horizontal_wrapped(|ui| {
            crate::search::scan_picker(
                ui,
                "disk-before",
                "Before",
                &mut self.search.before,
                &self.scans,
            );
            crate::search::scan_picker(
                ui,
                "disk-after",
                "After",
                &mut self.search.after,
                &self.scans,
            );
        });
        ui.text_edit_singleline(&mut self.search.text);
        ui.collapsing(crate::i18n::tr("Shared metadata conditions"), |ui| {
            self.search.visual.ui(ui)
        });
        let scopes = (|| -> io::Result<_> {
            let mut before = self.search_query()?;
            before.records.scan_id = self.search.before.clone();
            let mut after = before.clone();
            after.records.scan_id = self.search.after.clone();
            Ok((before, after))
        })();
        let request_key = scopes
            .as_ref()
            .map(|(before, after)| {
                key(
                    after,
                    "scan_comparison",
                    &serde_json::json!({"before":before,"redaction":null}),
                )
            })
            .unwrap_or_default();
        if ui
            .add_enabled(
                !self.scan.running()
                    && self.search.before != self.search.after
                    && self.search.disk_comparison.slot.completion.is_none(),
                egui::Button::new(crate::i18n::tr("Compare")),
            )
            .clicked()
        {
            let result = (|| -> io::Result<()> {
                let case = self
                    .case
                    .clone()
                    .ok_or_else(|| io::Error::other("Open a case first"))?;
                let (before, after) = scopes.map_err(|e| io::Error::other(e.to_string()))?;
                let pin = ScopePin::capture(&case)?;
                if let Some(info) = self.info.as_mut() {
                    info.revision = pin.revision;
                }
                let control = JobControl::new();
                let worker = control.clone();
                self.search.disk_comparison.slot.start(
                    ui.ctx(),
                    request_key.clone(),
                    "changed",
                    control,
                    move || {
                        app::analysis_jobs::compare(
                            &case,
                            &pin,
                            &before,
                            &after,
                            &Default::default(),
                            Default::default(),
                            worker,
                        )
                        .map(ViewJob::Comparison)
                    },
                )
            })();
            if let Err(e) = result {
                self.report_error(e);
            }
        }
        if let Some(Action::Open(id)) = self.search.disk_comparison.slot.draw(
            ui,
            &request_key,
            &["changed", "added", "removed", "relocations"],
            self.info.as_ref().map(|i| i.revision),
        ) {
            self.focus_record(ui.ctx(), id);
            self.tab = crate::state::Tab::Records;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use app::{
        schema::*,
        storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery},
    };
    fn source() -> (tempfile::TempDir, Arc<CaseWorkspace>, SearchQuery) {
        let temp = tempfile::tempdir().unwrap();
        let case = Arc::new(
            CaseWorkspace::create(temp.path().join("ui.mxcase"), "Independent UI regression")
                .unwrap(),
        );
        let scan = case.begin_scan("synthetic API fixture", "test").unwrap();
        let record = ExtractionRecord::new(SourceDescriptor {
            path: EvidencePath::root(RelativePath::parse("visible-evidence.bin").unwrap()),
            kind: SourceKind::File,
            identity: FileIdentity {
                size_bytes: 1,
                created_ns: None,
                modified_ns: Some(1_700_000_000_000_000_000),
                stable_id: None,
            },
            declared_media_type: None,
            detected_media_type: None,
        });
        case.append_record(&scan, &record).unwrap();
        case.finish_scan(&scan, ScanStatus::Completed).unwrap();
        (
            temp,
            case,
            SearchQuery::new(scan, SearchExpression::All(vec![])),
        )
    }
    fn wait(slot: &mut Slot, ctx: &egui::Context) {
        let started = Instant::now();
        while slot.running() {
            slot.poll(ctx);
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "UI job did not finish"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    fn paint(slot: &mut Slot, ctx: &egui::Context, key: &str) -> String {
        fn text(shape: &egui::Shape, labels: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => labels.push(t.galley.text().into()),
                egui::Shape::Vec(shapes) => {
                    for s in shapes {
                        text(s, labels)
                    }
                }
                _ => {}
            }
        }
        let output = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                slot.draw(ui, key, &["timeline"], None);
            });
        });
        let mut labels = vec![];
        for shape in output.shapes {
            text(&shape.shape, &mut labels);
        }
        labels.join("\n")
    }
    #[test]
    fn independent_ui_jobs_keep_completed_pages_and_do_not_paint_stale_scope_rows() {
        let (_temp, case, query) = source();
        let ctx = egui::Context::default();
        let request = AnalysisRequest::new(&case, query.clone(), Kind::Timeline).unwrap();
        let control = JobControl::new();
        let worker = control.clone();
        let source = case.clone();
        let mut first = Slot::default();
        first
            .start(
                &ctx,
                "timeline-current".into(),
                "timeline",
                control,
                move || app::analysis_jobs::run(&source, &request, worker).map(ViewJob::Analysis),
            )
            .unwrap();
        wait(&mut first, &ctx);
        assert_eq!(first.summary.as_ref().unwrap().status, JobStatus::Complete);
        assert_eq!(first.page.as_ref().unwrap().total, 1);
        let request = AnalysisRequest::new(&case, query, Kind::Findings).unwrap();
        let control = JobControl::new();
        control.cancel();
        let worker = control.clone();
        let mut other = Slot::default();
        other
            .start(
                &ctx,
                "findings-cancelled".into(),
                "findings",
                control,
                move || app::analysis_jobs::run(&case, &request, worker).map(ViewJob::Analysis),
            )
            .unwrap();
        wait(&mut other, &ctx);
        assert_eq!(other.summary.as_ref().unwrap().status, JobStatus::Cancelled);
        assert_eq!(first.summary.as_ref().unwrap().status, JobStatus::Complete);
        assert!(paint(&mut first, &ctx, "timeline-current").contains("visible-evidence.bin"));
        assert!(!paint(&mut first, &ctx, "different-query").contains("visible-evidence.bin"));
        let control = JobControl::new();
        let detail = JobControl::new();
        let watcher = detail.clone();
        first.control = Some(control);
        first.detail_control = Some(detail);
        drop(first);
        assert!(watcher.progress().cancelled);
    }
}
