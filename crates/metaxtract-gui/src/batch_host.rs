//! Desktop integration for batch copies; no source-root inference or foreground transforms.
use crate::{
    batch_sanitize::BatchAction,
    desktop::Desktop,
    files::{Picker, Purpose},
};
use eframe::egui;
use metaxtract_app::{
    batch_sanitize::{self as batch, BatchManifest, BatchSource},
    core::scan::ScanControl,
};
use std::{
    io,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Copy, Debug)]
pub enum BatchPicker {
    Files,
    Folder,
    Output,
    Job,
    SearchRoot,
}
fn failed(app: &mut Desktop, error: String) {
    app.workflows.batch.failed(error);
}
fn ready(app: &mut Desktop, result: (PathBuf, BatchManifest)) {
    app.workflows.batch.set_manifest(result.0, result.1);
}
fn sources_ready(app: &mut Desktop, sources: Vec<BatchSource>) {
    app.workflows.batch.control = None;
    if app
        .workflows
        .batch
        .sources
        .len()
        .saturating_add(sources.len())
        > batch::MAX_FILES
    {
        app.workflows
            .batch
            .failed("Combined selection exceeds 10,000 rows; narrow the selection");
    } else {
        app.workflows.batch.add_sources(sources);
    }
}
impl Desktop {
    pub(crate) fn batch_sanitize_view(&mut self, ui: &mut egui::Ui) {
        if !self.workflows.batch_open {
            return;
        }
        let mut open = true;
        let mut actions = Vec::new();
        egui::Window::new(crate::textf!(
            "Batch metadata-removal copies",
            "메타데이터 정제 사본 일괄 생성"
        ))
        .id(egui::Id::new("batch-sanitize-window"))
        .open(&mut open)
        .resizable(true)
        .default_width(760.0)
        .show(ui.ctx(), |ui| {
            actions = self.workflows.batch.show(ui, self.busy);
        });
        self.workflows.batch_open = open;
        if !open && let Some(control) = &self.workflows.batch.control {
            control.cancel();
        }
        for action in actions {
            self.dispatch_batch_action(ui.ctx(), action);
        }
    }
    pub(crate) fn dispatch_batch_action(&mut self, ctx: &egui::Context, action: BatchAction) {
        match action {
            BatchAction::AddFiles => {
                self.picker = Some(Picker::new(Purpose::Batch(BatchPicker::Files)))
            }
            BatchAction::AddFolder => {
                self.picker = Some(Picker::new(Purpose::Batch(BatchPicker::Folder)))
            }
            BatchAction::UseSearch => {
                if self.case.is_none() {
                    self.workflows.batch.failed(crate::textf!(
                        "Open a case and select a scan before choosing search results",
                        "검색 결과를 선택하려면 사건을 열고 스캔을 선택하세요"
                    ));
                } else {
                    self.picker = Some(Picker::new(Purpose::Batch(BatchPicker::SearchRoot)));
                }
            }
            BatchAction::PickOutput => {
                self.picker = Some(Picker::new(Purpose::Batch(BatchPicker::Output)))
            }
            BatchAction::PickJob => {
                self.picker = Some(Picker::new(Purpose::Batch(BatchPicker::Job)))
            }
            BatchAction::Create(request) => {
                self.task_with_failure(
                    ctx,
                    &crate::textf!("Planning batch copies", "일괄 사본 계획 중"),
                    move || {
                        let job = batch::BatchJob::create(*request)?;
                        Ok((job.directory().to_path_buf(), job.manifest().clone()))
                    },
                    ready,
                    failed,
                );
            }
            BatchAction::Open(directory) => {
                let control = ScanControl::new();
                self.workflows.batch.control = Some(control.clone());
                self.task_with_failure(
                    ctx,
                    &crate::textf!("Verifying batch job", "일괄 작업 검증 중"),
                    move || {
                        let job = batch::BatchJob::open_with_control(&directory, control)?;
                        Ok((job.directory().to_path_buf(), job.manifest().clone()))
                    },
                    ready,
                    failed,
                );
            }
            BatchAction::Run {
                directory,
                retry_failed,
                control,
                events,
            } => {
                let context = ctx.clone();
                self.task_with_failure(
                    ctx,
                    &crate::textf!("Creating verified batch copies", "검증된 일괄 사본 생성 중"),
                    move || {
                        let mut job =
                            batch::BatchJob::open_with_control(&directory, control.clone())?;
                        job.run(control, retry_failed, |event| {
                            let _ = events.send(event);
                            context.request_repaint();
                        })?;
                        Ok((job.directory().to_path_buf(), job.manifest().clone()))
                    },
                    ready,
                    failed,
                );
            }
        }
    }
    pub(crate) fn batch_selected(
        &mut self,
        ctx: &egui::Context,
        field: BatchPicker,
        paths: Vec<PathBuf>,
    ) {
        if paths.is_empty() {
            return;
        }
        if self.busy {
            self.workflows.batch.failed(crate::textf!(
                "Finish the current operation first",
                "현재 작업을 먼저 완료하세요"
            ));
            return;
        }
        match field {
            BatchPicker::Files => {
                sources_ready(self, paths.into_iter().map(BatchSource::file).collect())
            }
            BatchPicker::Output => self.workflows.batch.set_output_directory(paths[0].clone()),
            BatchPicker::Job => {
                let directory = paths[0].clone();
                if directory.join("manifest.json").is_file() {
                    self.workflows.batch.set_job_directory(directory);
                } else {
                    let stamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos());
                    self.workflows
                        .batch
                        .set_job_directory(directory.join(format!("job-{stamp}")));
                }
            }
            BatchPicker::Folder => {
                let root = paths[0].clone();
                let control = ScanControl::new();
                self.workflows.batch.control = Some(control.clone());
                self.task_with_failure(
                    ctx,
                    &crate::textf!(
                        "Collecting batch folder selection",
                        "일괄 폴더 선택 수집 중"
                    ),
                    move || batch::collect_folder(&root, batch::MAX_FILES, control),
                    sources_ready,
                    failed,
                );
            }
            BatchPicker::SearchRoot => {
                let selection = (|| -> io::Result<_> {
                    let case = self.case.clone().ok_or_else(|| {
                        io::Error::other("Open a case before selecting search results")
                    })?;
                    let query = self.active_query(self.workflows.selected)?;
                    Ok((case, query))
                })();
                match selection {
                    Ok((case, query)) => {
                        let root = paths[0].clone();
                        let control = ScanControl::new();
                        self.workflows.batch.control = Some(control.clone());
                        self.task_with_failure(
                            ctx,
                            &crate::textf!(
                                "Collecting batch search selection",
                                "일괄 검색 선택 수집 중"
                            ),
                            move || {
                                batch::collect_search(
                                    &case,
                                    &query,
                                    &root,
                                    batch::MAX_FILES,
                                    control,
                                )
                            },
                            sources_ready,
                            failed,
                        );
                    }
                    Err(e) => self.workflows.batch.failed(e),
                }
            }
        }
    }
}
