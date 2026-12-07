use crate::state::Desktop;
use crate::tasks;
use crate::{files::Purpose, settings::Settings};
use eframe::egui;
use metaxtract_app::{
    self as app,
    storage::{self, CaseInfo, CaseWorkspace},
};
use std::{io, path::PathBuf, sync::Arc};
impl Desktop {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        open: Option<PathBuf>,
        smoke: bool,
        korean: bool,
    ) -> Self {
        let settings = Settings::load();
        crate::i18n::set(settings.language.unwrap_or_else(|| {
            if settings.korean {
                crate::i18n::Language::Korean
            } else {
                crate::i18n::system_language()
            }
        }));
        settings.appearance.apply(&cc.egui_ctx, settings.scale);
        let (sender, receiver) = tasks::channel();
        let mut app = Self {
            validation: None,
            case_generation: 0,
            updates: Default::default(),
            commands: Default::default(),
            tab: if open.is_some() {
                settings.workspace.tab
            } else {
                crate::state::Tab::Case
            },
            records: Default::default(),
            preview: Default::default(),
            inspect: Default::default(),
            search: Default::default(),
            analysis: Default::default(),
            workflows: Default::default(),
            scan: Default::default(),
            case: None,
            temporary_session: None,
            session_ui: Default::default(),
            info: None,
            scans: vec![],
            history_next: None,
            active_scan: None,
            notes: String::new(),
            title: crate::i18n::tr("Investigation").into(),
            picker: None,
            saved_settings: serde_json::to_string(&settings).unwrap_or_default(),
            settings_checkpoint: std::time::Instant::now(),
            settings,
            status: if korean {
                crate::i18n::tr("Ready").into()
            } else {
                "Ready. Korean font not found; install Noto Sans CJK or set METAXTRACT_FONT_PATH."
                    .into()
            },
            busy: false,
            notifications: Default::default(),
            readonly: false,
            sender,
            receiver,
            smoke,
            frames: 0,
        };
        app.restore_display_preferences();
        if let Some(path) = open {
            app.open(&cc.egui_ctx, path, false);
        }
        app
    }
    fn restore_display_preferences(&mut self) {
        let w = &self.settings.workspace;
        self.records.order = w.order;
        self.preview.hex = w.preview_hex;
        self.preview.zoom = w.preview_zoom.clamp(0.1, 8.0);
        self.scan.include_hidden = w.include_hidden;
        self.scan.decode_previews = w.decode_previews;
        self.scan.workers = w.workers.clamp(1, 32);
    }
    pub fn save_display_preferences(&mut self, ctx: &egui::Context, force: bool) {
        if !force && self.settings_checkpoint.elapsed().as_secs() < 2 {
            return;
        }
        self.settings_checkpoint = std::time::Instant::now();
        let w = &mut self.settings.workspace;
        w.tab = self.tab;
        w.order = self.records.order;
        w.preview_hex = self.preview.hex;
        w.preview_zoom = self.preview.zoom;
        w.include_hidden = self.scan.include_hidden;
        w.decode_previews = self.scan.decode_previews;
        w.workers = self.scan.workers;
        ctx.input(|input| {
            let viewport = input.viewport();
            if !viewport.maximized.unwrap_or(false) && !viewport.minimized.unwrap_or(false) {
                if let Some(rect) = viewport.inner_rect {
                    w.window_size = [rect.width(), rect.height()];
                }
                if let Some(rect) = viewport.outer_rect {
                    w.window_position = Some([rect.min.x, rect.min.y]);
                }
            }
        });
        let current = serde_json::to_string(&self.settings).unwrap_or_default();
        if current != self.saved_settings {
            match self.settings.save() {
                Ok(()) => self.saved_settings = current,
                Err(error) => self.report_error(error),
            }
        }
    }
    pub fn can_switch_case(&self) -> bool {
        !self.busy
            && !self.scan.running()
            && self.scan.queue.is_empty()
            && !self
                .info
                .as_ref()
                .is_some_and(|i| i.notes != self.notes || i.title != self.title)
    }
    pub fn quick_analysis(&mut self, ctx: &egui::Context, path: PathBuf) {
        self.quick_analysis_many(ctx, vec![path]);
    }
    pub fn quick_analysis_many(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        if !self.can_switch_case() {
            self.report_error(crate::i18n::tr(
                "Finish or save the current work before opening another session.",
            ));
            return;
        }
        self.remember_inputs(&paths);
        self.task(
            ctx,
            crate::i18n::tr("Preparing quick analysis"),
            move || {
                let directory = crate::recovery::TemporarySession::new()?;
                let case = Arc::new(CaseWorkspace::create(
                    directory.path().join("session.mxcase"),
                    crate::i18n::tr("Quick analysis"),
                )?);
                let info = case.info()?;
                let history = case.scan_history(None, 128)?;
                Ok((directory, case, info, history))
            },
            move |app, (directory, case, info, history)| {
                app.case = None;
                app.temporary_session = Some(directory);
                app.loaded(case, info, history);
                app.scan.queue.extend(paths);
                app.tab = crate::state::Tab::Scan;
            },
        );
    }
    pub fn report_error(&mut self, error: impl std::fmt::Display) {
        self.status = error.to_string();
        self.notifications.push(
            crate::i18n::tr("Operation failed"),
            self.status.clone(),
            true,
        );
    }
    pub fn task<T: Send + 'static>(
        &mut self,
        ctx: &egui::Context,
        label: &str,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
        apply: impl FnOnce(&mut Desktop, T) + Send + 'static,
    ) {
        self.task_with_failure(ctx, label, work, apply, |_, _| {});
    }
    pub(crate) fn task_with_failure<T: Send + 'static>(
        &mut self,
        ctx: &egui::Context,
        label: &str,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
        apply: impl FnOnce(&mut Desktop, T) + Send + 'static,
        failure: impl FnOnce(&mut Desktop, String) + Clone + Send + 'static,
    ) {
        if self.busy {
            self.status = crate::i18n::tr("Finish the current operation first.").into();
            return;
        }
        self.busy = true;
        self.status = label.into();
        let ticket = (self.case_generation, self.active_scan.clone());
        let task_id = self.notifications.start(label);
        let started = std::time::Instant::now();
        let sender = self.sender.clone();
        let context = ctx.clone();
        let failure_on_spawn = failure.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("metaxtract-desktop".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                    .unwrap_or_else(|_| Err(io::Error::other("background operation panicked")));
                let _ = sender.send(Box::new(move |app| {
                    if ticket != (app.case_generation, app.active_scan.clone()) {
                        app.notifications.finish(task_id, Some("View context changed. The background operation finished; review its saved output before retrying.".into()), started.elapsed());
                        app.analysis.metrics_loaded = false;
                        failure(app,"View context changed; reopen the saved job to verify its result.".into());
                        return;
                    }
                    app.notifications.finish(
                        task_id,
                        result.as_ref().err().map(ToString::to_string),
                        started.elapsed(),
                    );
                    match result {
                        Ok(v) => {
                            app.status = crate::i18n::tr("Completed").into();
                            apply(app, v);
                            if !app.busy && app.status != crate::i18n::tr("Completed") {
                                app.notifications
                                    .push(app.status.clone(), String::new(), false);
                            }
                        }
                        Err(e) => { app.status = e.to_string(); failure(app,e.to_string()); },
                    }
                }));
                context.request_repaint();
            })
        {
            self.busy = false;
            self.notifications
                .finish(task_id, Some(e.to_string()), started.elapsed());
            self.status = e.to_string();
            failure_on_spawn(self,e.to_string());
        }
    }
    pub fn loaded(
        &mut self,
        case: Arc<CaseWorkspace>,
        info: CaseInfo,
        history: storage::ScanHistoryPage,
    ) {
        self.case_generation = self.case_generation.wrapping_add(1);
        self.picker = None;
        let closing = self.scan.close_when_idle;
        self.scan = Default::default();
        self.records = Default::default();
        self.preview = Default::default();
        self.inspect = Default::default();
        self.search = Default::default();
        self.analysis = Default::default();
        self.workflows = Default::default();
        self.restore_display_preferences();
        self.scan.close_when_idle = closing;
        let temporary = self
            .temporary_session
            .as_ref()
            .is_some_and(|d| case.path().starts_with(d.path()));
        if !temporary && let Err(e) = self.settings.remember(case.path()) {
            self.status = format!("Case opened; recent list was not saved: {e}");
        }
        self.readonly = case.access_mode() == storage::AccessMode::ReadOnly;
        self.title = info.title.clone();
        self.notes = info.notes.clone();
        self.active_scan = history.items.first().map(|s| s.id.clone());
        self.case = Some(case);
        if !temporary {
            if let Some(directory) = &self.temporary_session {
                self.settings.pending.retain(|pending| {
                    pending
                        .case
                        .to_path()
                        .is_ok_and(|p| !p.starts_with(directory.path()))
                });
            }
            self.temporary_session = None;
        }
        self.info = Some(info);
        self.scans = history.items;
        self.restore_pending_queue();
        self.history_next = history.next;
    }
    pub fn open(&mut self, ctx: &egui::Context, path: PathBuf, create: bool) {
        let readonly = self.readonly;
        let title = self.title.clone();
        self.task(
            ctx,
            crate::i18n::tr("Opening case"),
            move || {
                let case = Arc::new(if create {
                    CaseWorkspace::create(&path, &title)?
                } else {
                    app::open_case(&path, !readonly)?
                });
                let info = case.info()?;
                let scans = case.scan_history(None, 128)?;
                Ok((case, info, scans))
            },
            |app, (case, info, scans)| app.loaded(case, info, scans),
        );
    }
    pub(crate) fn chosen_many(
        &mut self,
        ctx: &egui::Context,
        purpose: Purpose,
        paths: Vec<PathBuf>,
    ) {
        if paths.is_empty() {
            return;
        }
        if let Purpose::Batch(field) = purpose {
            self.batch_selected(ctx, field, paths);
            return;
        }
        if matches!(purpose, Purpose::Quick) {
            if self.temporary_session.is_some() && !self.session_ui.discard_once {
                self.session_ui.pending = Some((purpose, paths));
                return;
            }
            self.session_ui.discard_once = false;
            let (paths, rejected) = crate::ingestion::prepare(paths, std::iter::empty());
            if !rejected.is_empty() {
                self.report_error(rejected.join("\n"));
            }
            if !paths.is_empty() {
                self.quick_analysis_many(ctx, paths);
            }
        } else if matches!(purpose, Purpose::Source) {
            self.ingest_paths(ctx, paths);
        } else if let Some(path) = paths.into_iter().next() {
            self.chosen(ctx, purpose, path);
        }
    }
    pub(crate) fn chosen(&mut self, ctx: &egui::Context, purpose: Purpose, path: PathBuf) {
        if self.temporary_session.is_some()
            && matches!(purpose, Purpose::New | Purpose::Open | Purpose::Quick)
            && !self.session_ui.discard_once
        {
            self.session_ui.pending = Some((purpose, vec![path]));
            return;
        }
        self.session_ui.discard_once = false;
        match purpose {
            Purpose::AnalysisContent => self.analysis.scoped.content_source = Some(path),
            Purpose::Workflow(field) => self.workflow_path(field, path),
            Purpose::GeoJson => self.export_geo(ctx, path, false),
            Purpose::Kml => self.export_geo(ctx, path, true),
            Purpose::Preview => self.load_preview(ctx, path),
            Purpose::PdfTrustRoots => self.scan.pdf_trust_roots = Some(path),
            Purpose::C2pa(field) => self.c2pa_selected(field, path),
            Purpose::Batch(field) => self.batch_selected(ctx, field, vec![path]),
            Purpose::Csv => self.export_selection(ctx, path, true),
            Purpose::Jsonl => self.export_selection(ctx, path, false),
            Purpose::Quick => self.quick_analysis(ctx, path),
            Purpose::Source => {
                self.scan.source = path.to_string_lossy().into_owned();
                self.scan.source_path = Some(path);
            }
            Purpose::Open => self.open(ctx, path, false),
            Purpose::New => self.open(ctx, path, true),
            Purpose::Copy | Purpose::SaveSession => {
                if !self.can_switch_case() {
                    self.report_error(crate::i18n::tr(
                        "Finish or save the current work before opening another session.",
                    ));
                    return;
                }
                if let Some(case) = self.case.clone() {
                    self.task(
                        ctx,
                        crate::i18n::tr("Copying case"),
                        move || {
                            let copied = crate::sessions::copy_case(&case, &path)?;
                            let info = copied.info()?;
                            let scans = copied.scan_history(None, 128)?;
                            Ok((copied, info, scans))
                        },
                        |app, (case, info, scans)| app.loaded(case, info, scans),
                    );
                }
            }
        }
    }
}
