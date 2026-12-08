//! Independent batch-copy panel. The desktop host owns dialogs/background tasks.
use eframe::egui;
use metaxtract_app::{
    batch_sanitize::{
        BatchEvent, BatchManifest, BatchRequest, BatchSource, BatchSummary, CollisionPolicy,
        ItemState,
    },
    core::scan::ScanControl,
};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender},
    time::Duration,
};

pub enum BatchAction {
    AddFiles,
    AddFolder,
    UseSearch,
    PickOutput,
    PickJob,
    Create(Box<BatchRequest>),
    Open(PathBuf),
    Run {
        directory: PathBuf,
        retry_failed: bool,
        control: ScanControl,
        events: Sender<BatchEvent>,
    },
}
pub struct BatchSanitizeUi {
    pub job_directory: String,
    pub output_directory: String,
    pub suffix: String,
    pub collision: CollisionPolicy,
    pub allow_signature_invalidation: bool,
    pub image_mask: u32,
    pub sources: Vec<BatchSource>,
    pub manifest: Option<BatchManifest>,
    pub last_event: Option<BatchEvent>,
    pub control: Option<ScanControl>,
    pub error: Option<String>,
    events: Option<Receiver<BatchEvent>>,
    running: bool,
    loaded_directory: Option<PathBuf>,
    // Preserve paths selected by a native picker until the text is edited.
    job_native: Option<(String, PathBuf)>,
    output_native: Option<(String, PathBuf)>,
}
impl Default for BatchSanitizeUi {
    fn default() -> Self {
        Self {
            job_directory: String::new(),
            output_directory: String::new(),
            suffix: "-sanitized".into(),
            collision: CollisionPolicy::Number,
            allow_signature_invalidation: false,
            image_mask: 8,
            sources: Vec::new(),
            manifest: None,
            last_event: None,
            control: None,
            error: None,
            events: None,
            running: false,
            loaded_directory: None,
            job_native: None,
            output_native: None,
        }
    }
}
impl BatchSanitizeUi {
    pub fn set_job_directory(&mut self, path: PathBuf) {
        self.job_directory = path.to_string_lossy().into_owned();
        self.job_native = Some((self.job_directory.clone(), path));
    }
    pub fn set_output_directory(&mut self, path: PathBuf) {
        self.output_directory = path.to_string_lossy().into_owned();
        self.output_native = Some((self.output_directory.clone(), path));
    }
    pub fn add_sources(&mut self, sources: impl IntoIterator<Item = BatchSource>) {
        self.sources.extend(sources);
    }
    pub fn set_manifest(&mut self, directory: PathBuf, manifest: BatchManifest) {
        self.loaded_directory = Some(directory.clone());
        self.last_event = None;
        self.set_job_directory(directory);
        self.manifest = Some(manifest);
        self.error = None;
        self.running = false;
        self.control = None;
        self.events = None;
    }
    pub fn failed(&mut self, error: impl ToString) {
        if let Some(manifest) = &mut self.manifest {
            for item in &mut manifest.items {
                if item.state == ItemState::Succeeded {
                    item.state = ItemState::Unverified;
                }
            }
        }
        self.last_event = None;
        self.error = Some(error.to_string());
        self.running = false;
        self.control = None;
        self.events = None;
    }
    pub fn apply_event(&mut self, event: BatchEvent) {
        if let Some(manifest) = &mut self.manifest {
            if let Some(item) = &event.item
                && let Some(old) = manifest.items.get_mut(item.id)
            {
                *old = item.clone();
            }
            manifest.sequence = event.sequence;
            manifest.stopped = event.summary.stopped;
        }
        if event.kind == "finished" || event.kind == "stopped" {
            self.running = false;
            self.control = None;
        }
        self.last_event = Some(event);
    }
    fn path(text: &str, native: &Option<(String, PathBuf)>) -> PathBuf {
        native
            .as_ref()
            .filter(|(old, _)| old == text)
            .map(|(_, path)| path.clone())
            .unwrap_or_else(|| PathBuf::from(text))
    }
    fn summary(&self) -> Option<BatchSummary> {
        self.last_event
            .as_ref()
            .map(|e| e.summary.clone())
            .or_else(|| self.manifest.as_ref().map(BatchManifest::summary))
    }
    pub(crate) fn create_action(&self) -> Option<BatchAction> {
        if self.sources.is_empty()
            || self.job_directory.is_empty()
            || self.output_directory.is_empty()
        {
            return None;
        }
        let mut request = BatchRequest::new(
            Self::path(&self.job_directory, &self.job_native),
            Self::path(&self.output_directory, &self.output_native),
        );
        request.sources = self.sources.clone();
        request.suffix = self.suffix.clone();
        request.collision = self.collision;
        request.allow_signature_invalidation = self.allow_signature_invalidation;
        request.options.sanitize_image_mask = self.image_mask;
        Some(BatchAction::Create(Box::new(request)))
    }
    pub(crate) fn run_action(&mut self, retry_failed: bool) -> Option<BatchAction> {
        self.manifest.as_ref()?;
        let directory = self.loaded_directory.clone()?;
        let control = ScanControl::new();
        let (sender, receiver) = mpsc::channel();
        self.control = Some(control.clone());
        self.events = Some(receiver);
        self.running = true;
        self.error = None;
        Some(BatchAction::Run {
            directory,
            retry_failed,
            control,
            events: sender,
        })
    }
    pub(crate) fn cancel_active(&self) {
        if let Some(control) = &self.control {
            control.cancel();
        }
    }
    pub(crate) fn drain_events(&mut self) {
        let mut received = Vec::new();
        if let Some(events) = &self.events {
            while let Ok(event) = events.try_recv() {
                received.push(event);
            }
        }
        for event in received {
            self.apply_event(event);
        }
    }
    /// `host_busy` disables starts while another desktop task runs. Cancel remains active.
    pub fn show(&mut self, ui: &mut egui::Ui, host_busy: bool) -> Vec<BatchAction> {
        self.drain_events();
        if self.running {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        let mut actions = Vec::new();
        ui.heading(crate::textf!(
            "Batch metadata-removal copies",
            "메타데이터 정제 사본 일괄 생성"
        ));
        ui.label(crate::textf!("Originals and existing outputs are preserved. Visible content and retained/nested metadata can still disclose information.", "원본과 기존 출력은 보존합니다. 보이는 내용과 남아 있는 속성·중첩 메타데이터에는 정보가 남을 수 있습니다."));
        if let Some(manifest) = &self.manifest {
            ui.label(if manifest.allow_signature_invalidation {
                crate::textf!("Loaded job: signature invalidation was explicitly allowed. Settings below apply only when creating a new job.", "열린 작업: 서명 무효화를 명시적으로 허용한 작업입니다. 아래 설정은 새 작업 생성에만 적용합니다.")
            } else {
                crate::textf!("Loaded job: signature invalidation is blocked. Settings below apply only when creating a new job.", "열린 작업: 서명 무효화를 차단합니다. 아래 설정은 새 작업 생성에만 적용합니다.")
            });
        }
        let available = !host_busy && !self.running;
        ui.add_enabled_ui(available, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (label, action) in [(crate::textf!("Add files", "파일 추가"), BatchAction::AddFiles), (crate::textf!("Add folder", "폴더 추가"), BatchAction::AddFolder), (crate::textf!("Use search results", "검색 결과 사용"), BatchAction::UseSearch)] {
                    if ui.button(label).clicked() { actions.push(action); }
                }
                if ui.button(crate::textf!("Clear selection", "선택 비우기")).clicked() { self.sources.clear(); }
            });
            ui.label(crate::textf!("{} selected inputs", "선택 입력 {}개", self.sources.len()));
            ui.horizontal(|ui| {
                ui.label(crate::textf!("Output folder", "출력 폴더"));
                ui.text_edit_singleline(&mut self.output_directory);
                if ui.button("…").clicked() { actions.push(BatchAction::PickOutput); }
            });
            ui.horizontal(|ui| {
                ui.label(crate::textf!("Job folder (new for creation)", "작업 폴더 (새 작업은 새 폴더)"));
                ui.text_edit_singleline(&mut self.job_directory);
                if ui.button("…").clicked() { actions.push(BatchAction::PickJob); }
            });
            ui.horizontal(|ui| {
                ui.label(crate::textf!("Filename suffix", "파일명 접미사"));
                ui.text_edit_singleline(&mut self.suffix);
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(crate::textf!("Filename collisions", "파일명 충돌"));
                ui.selectable_value(&mut self.collision, CollisionPolicy::Number, crate::textf!("Add a number", "번호 추가"));
                ui.selectable_value(&mut self.collision, CollisionPolicy::Skip, crate::textf!("Skip", "건너뛰기"));
            });
            image_policy_form(ui, &mut self.image_mask);
            ui.checkbox(&mut self.allow_signature_invalidation, crate::textf!("I explicitly allow embedded signatures to become invalid in the new copies", "새 사본의 내장 서명이 무효화되는 것을 명시적으로 허용합니다"));
            ui.weak(crate::textf!("Job state and receipts contain source paths and hashes. Store them with sensitive case data.", "작업 상태와 영수증에는 원본 경로와 해시가 포함됩니다. 민감한 사건 자료와 함께 보관하세요."));
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!self.sources.is_empty() && !self.job_directory.is_empty() && !self.output_directory.is_empty(), egui::Button::new(crate::textf!("Create reviewable job", "검토할 작업 생성"))).clicked()
                    && let Some(action)=self.create_action() {
                    actions.push(action);
                }
                if ui.add_enabled(!self.job_directory.is_empty(), egui::Button::new(crate::textf!("Open / verify existing job", "기존 작업 열기·검증"))).clicked() { actions.push(BatchAction::Open(Self::path(&self.job_directory, &self.job_native))); }
            });
            if self.manifest.is_some() {
                ui.horizontal_wrapped(|ui| {
                    for (label, retry_failed) in [(crate::textf!("Run / resume pending files", "대기 파일 실행·재개"), false), (crate::textf!("Retry failed files", "실패 파일 재시도"), true)] {
                        if ui.button(label).clicked()
                            && let Some(action)=self.run_action(retry_failed) {
                            actions.push(action);
                        }
                    }
                });
            }
        });
        // Never place this inside host_busy's disabled area.
        if self.control.is_some()
            && ui
                .button(crate::textf!(
                    "Cancel after the current safe checkpoint",
                    "현재 안전 지점에서 취소"
                ))
                .clicked()
        {
            self.cancel_active();
        }
        if let Some(summary) = self.summary() {
            ui.label(crate::textf!("{} total · {} succeeded · {} failed · {} skipped · {} pending · {} cancelled · {} unverified", "전체 {} · 성공 {} · 실패 {} · 건너뜀 {} · 대기 {} · 취소 {} · 미검증 {}", summary.total, summary.succeeded, summary.failed, summary.skipped, summary.pending, summary.cancelled, summary.unverified));
            if summary.stopped.is_some() {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    crate::textf!(
                        "Stopped. Committed copies remain; reopen/resume to verify and continue.",
                        "중단됨. 완료 사본은 보존됩니다. 작업을 다시 열어 검증하고 재개하세요."
                    ),
                );
            }
        }
        if let Some(error) = &self.error {
            ui.colored_label(egui::Color32::YELLOW, error);
        }
        if let Some(manifest) = &self.manifest {
            egui::ScrollArea::vertical()
                .id_salt("batch-copy-items")
                .max_height(360.0)
                .show(ui, |ui| {
                    for item in &manifest.items {
                        ui.push_id(item.id, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(state_label(item.state));
                                ui.label(&item.source.display);
                            });
                            if let Some(output) = &item.output_display {
                                ui.weak(output);
                            }
                            if let Some(message) = &item.message {
                                ui.label(message);
                            }
                            ui.separator();
                        });
                    }
                });
        }
        actions
    }
}
fn state_label(state: ItemState) -> String {
    crate::textf!(
        "{}",
        "{}",
        match state {
            ItemState::Pending => crate::textf!("Pending", "대기"),
            ItemState::Running => crate::textf!("Processing", "처리 중"),
            ItemState::Succeeded => crate::textf!("Succeeded", "성공"),
            ItemState::Unverified => crate::textf!("Needs verification", "검증 필요"),
            ItemState::Failed => crate::textf!("Failed", "실패"),
            ItemState::Skipped => crate::textf!("Skipped", "건너뜀"),
            ItemState::Cancelled => crate::textf!("Cancelled", "취소"),
        }
    )
}

impl Drop for BatchSanitizeUi {
    fn drop(&mut self) {
        if let Some(control) = &self.control {
            control.cancel();
        }
    }
}

pub(crate) fn image_policy_form(ui: &mut egui::Ui, mask: &mut u32) {
    ui.label(crate::textf!(
        "Image metadata to remove",
        "제거할 이미지 메타데이터"
    ));
    let mut all = *mask == 8;
    if ui
        .checkbox(
            &mut all,
            crate::textf!("All non-rendering metadata", "렌더링 외 메타데이터 전체"),
        )
        .changed()
    {
        *mask = if all { 8 } else { 1 };
    }
    if !all {
        ui.horizontal_wrapped(|ui| {
            for (label, bit) in [
                (crate::textf!("Location", "위치"), 1),
                (crate::textf!("Identity", "식별 정보"), 2),
                (crate::textf!("Dates", "날짜"), 4),
            ] {
                let mut selected = *mask & bit != 0;
                if ui.checkbox(&mut selected, label).changed() {
                    if selected {
                        *mask |= bit;
                    } else {
                        *mask &= !bit;
                    }
                }
            }
        });
    }
    ui.weak(crate::textf!("Selective copies preserve unselected fields. Unknown metadata is listed outside the verified removal scope.", "선택 정제는 비선택 필드를 보존합니다. 미해석 메타데이터는 제거 검증 범위 밖으로 표시합니다."));
}
