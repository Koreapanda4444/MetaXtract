use crate::{
    desktop::Desktop,
    files::{Picker, Purpose},
    inspectors::json_view,
};
use eframe::egui;
use metaxtract_app::{
    self as app,
    analysis::{self as a, redaction::RedactionProfile},
    storage::{self as s, CaseWorkspace},
    workflows as w,
};
use std::{io, path::PathBuf, sync::Arc};

#[derive(Clone, Copy, Debug)]
pub enum Field {
    Input,
    Output,
    Key,
    Public,
    Receipt,
}
impl Field {
    fn index(self) -> usize {
        self as usize
    }
}
#[derive(Default)]
pub struct PathEntry {
    text: String,
    native: Option<PathBuf>,
}
impl PathEntry {
    fn path(&self) -> io::Result<PathBuf> {
        if let Some(p) = &self.native {
            return Ok(p.clone());
        }
        if self.text.trim().is_empty() {
            return Err(io::Error::other(crate::i18n::tr(
                "Choose every required path",
            )));
        }
        Ok(PathBuf::from(&self.text))
    }
}
pub struct WorkflowsUi {
    pub(crate) csv: crate::csv_columns::CsvUi,
    pub(crate) report_control: Option<a::streamed_report::ReportControl>,
    report_content: bool,
    pub(crate) batch: crate::batch_sanitize::BatchSanitizeUi,
    pub(crate) batch_open: bool,
    pub(crate) preset_name: String,
    category: usize,
    pub(crate) scope: usize,
    pub(crate) action: usize,
    review_open: bool,
    paths: [PathEntry; 5],
    pub(crate) selected: bool,
    pub(crate) redact: bool,
    pub(crate) profile: String,
    pub(crate) format: usize,
    report_language: usize,
    title: String,
    analyst: String,
    baseline: String,
    signing: bool,
    allow_signature_invalidation: bool,
    property_mask: u32,
    image_mask: u32,
    trusted: bool,
    name: String,
    password: app::Zeroizing<String>,
    pub(crate) result: Option<serde_json::Value>,
    after: i64,
}
impl Default for WorkflowsUi {
    fn default() -> Self {
        Self {
            csv: Default::default(),
            report_control: None,
            report_content: false,
            batch: Default::default(),
            batch_open: false,
            preset_name: String::new(),
            category: 0,
            scope: 1,
            action: 0,
            review_open: false,
            paths: Default::default(),
            selected: false,
            redact: false,
            profile: serde_json::to_string_pretty(&RedactionProfile::privacy())
                .expect("built-in profile"),
            format: 0,
            report_language: 2,
            title: crate::i18n::tr("Metadata investigation").into(),
            analyst: String::new(),
            baseline: String::new(),
            signing: false,
            allow_signature_invalidation: false,
            property_mask: 63,
            image_mask: 8,
            trusted: true,
            name: "analyst".into(),
            password: app::Zeroizing::new(String::new()),
            result: None,
            after: 0,
        }
    }
}
impl Drop for WorkflowsUi {
    fn drop(&mut self) {
        if let Some(c) = &self.report_control {
            c.cancel();
        }
    }
}
impl WorkflowsUi {
    pub(crate) fn select_action(&mut self, action: usize) {
        self.action = action.min(18);
        self.category = workflow_category(self.action);
        self.result = None;
        self.review_open = false;
        self.password = Default::default();
    }
}
enum Outcome {
    Value(serde_json::Value),
    Open(Arc<CaseWorkspace>, s::CaseInfo, s::ScanHistoryPage),
    Imported(
        serde_json::Value,
        s::CaseInfo,
        s::ScanHistoryPage,
        Option<String>,
    ),
}
fn value(v: impl serde::Serialize) -> io::Result<Outcome> {
    Ok(Outcome::Value(
        serde_json::to_value(v).map_err(io::Error::other)?,
    ))
}
impl Desktop {
    pub fn workflow_path(&mut self, field: Field, path: PathBuf) {
        let p = &mut self.workflows.paths[field.index()];
        p.text = path.to_string_lossy().into_owned();
        p.native = Some(path);
    }
    fn workflow_path_row(&mut self, ui: &mut egui::Ui, field: Field, label: &str) {
        ui.horizontal(|ui| {
            ui.label(label);
            let p = &mut self.workflows.paths[field.index()];
            if ui
                .add(egui::TextEdit::singleline(&mut p.text).desired_width(400.0))
                .changed()
            {
                p.native = None;
            }
            if ui.button(crate::i18n::tr("Browse")).clicked() {
                let name = match (self.workflows.action, self.workflows.format, field) {
                    (0, 0, Field::Output) => "metadata.jsonl",
                    (0, _, Field::Output) => "metadata.csv",
                    (2, 0, Field::Output) => "report.html",
                    (2, _, Field::Output) => "report.json",
                    _ => "output",
                };
                self.picker = Some(Picker::new(Purpose::Workflow(field)).suggested(name));
            }
        });
    }
    pub fn workflows_view(&mut self, ui: &mut egui::Ui) {
        if let Some(c) = &self.workflows.report_control {
            let p = c.progress();
            ui.label(crate::textf!(
                "Report phase: {} · {} output bytes",
                "보고서 단계: {} · 출력 {}바이트",
                p.phase,
                p.output_bytes
            ));
            if ui.button(crate::i18n::tr("Cancel")).clicked() {
                c.cancel();
            }
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }
        crate::components::heading(ui, crate::i18n::tr("Export and tools"));
        if ui
            .button(crate::textf!(
                "Batch sanitized copies",
                "정제 사본 일괄 생성"
            ))
            .clicked()
        {
            self.workflows.batch_open = true;
        }
        self.preset_controls(ui);
        let actions = WORKFLOW_LABELS.map(crate::i18n::tr);
        let previous = self.workflows.action;
        ui.horizontal_wrapped(|ui| {
            for (i, label) in [
                "Export",
                "Privacy and security",
                "Case management",
                "Diagnostics",
            ]
            .iter()
            .enumerate()
            {
                if ui
                    .selectable_value(&mut self.workflows.category, i, crate::i18n::tr(label))
                    .changed()
                {
                    self.workflows.select_action(WORKFLOW_GROUPS[i][0]);
                }
            }
        });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            for &i in WORKFLOW_GROUPS[self.workflows.category] {
                if ui
                    .selectable_label(self.workflows.action == i, actions[i])
                    .clicked()
                {
                    self.workflows.select_action(i);
                }
            }
        });
        ui.add_space(8.0);
        ui.strong(actions[self.workflows.action]);
        if previous != self.workflows.action {
            self.workflows.result = None;
            self.workflows.review_open = false;
            self.workflows.format = 0;
            self.workflows.password = Default::default();
        }
        if matches!(self.workflows.action, 0 | 2) {
            ui.horizontal_wrapped(|ui| {
                ui.label(crate::i18n::tr("1. Format"));
                for (label, action, format) in [
                    ("CSV", 0, 1),
                    ("JSONL", 0, 0),
                    ("HTML", 2, 0),
                    ("JSON", 2, 1),
                ] {
                    if ui
                        .selectable_label(
                            self.workflows.action == action && self.workflows.format == format,
                            label,
                        )
                        .clicked()
                    {
                        self.workflows.select_action(action);
                        self.workflows.format = format;
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(crate::i18n::tr("2. Scope"));
                for (i, label) in ["Whole scan", "Current file filter", "Selected records only"]
                    .iter()
                    .enumerate()
                {
                    ui.selectable_value(&mut self.workflows.scope, i, crate::i18n::tr(label));
                }
            });
            self.workflows.selected = self.workflows.scope == 2;
            let count = match self.workflows.scope {
                0 => self
                    .scans
                    .iter()
                    .find(|s| Some(&s.id) == self.active_scan.as_ref())
                    .map(|s| s.record_count),
                2 => Some(self.records.selected.len() as u64),
                _ => self
                    .records
                    .query
                    .as_ref()
                    .filter(|q| Some(&q.records.scan_id) == self.active_scan.as_ref())
                    .map(|_| self.records.total),
            };
            ui.label(crate::textf!(
                "Export scope: {} records",
                "내보낼 범위: {}개 레코드",
                count
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| crate::i18n::tr("counted during export").into())
            ));
            ui.label(crate::i18n::tr("3. Destination"));
        }
        let action = self.workflows.action;
        if action == 2 {
            ui.checkbox(
                &mut self.workflows.report_content,
                crate::i18n::tr("Include verified content similarity"),
            );
            if self.workflows.report_content {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Original evidence root"));
            }
        }
        ui.add_space(8.0);
        if matches!(action, 14 | 15) {
            ui.checkbox(
                &mut self.workflows.selected,
                crate::i18n::tr("Selected records only"),
            );
            ui.label(crate::i18n::tr("Uses the selected scan and current filter. Virtual members are not reopened as disk paths."));
        }
        if matches!(action, 0..=2) {
            if action != 1 {
                ui.checkbox(
                    &mut self.workflows.redact,
                    crate::i18n::tr("Apply redaction profile"),
                );
            }
            crate::redaction_form::form(ui, &mut self.workflows.profile);
        }
        match action {
            18 => {
                ui.label(crate::textf!(
                    "Document properties to remove",
                    "제거할 문서 속성"
                ));
                ui.horizontal_wrapped(|ui| {
                    for (name, bit) in [
                        ("Author", 1),
                        ("Title", 2),
                        ("Description", 4),
                        ("Dates", 8),
                        ("Custom", 16),
                        ("Application", 32),
                    ] {
                        let mut selected = self.workflows.property_mask & bit != 0;
                        if ui.checkbox(&mut selected, name).changed() {
                            if selected {
                                self.workflows.property_mask |= bit;
                            } else {
                                self.workflows.property_mask &= !bit;
                            }
                        }
                    }
                });
                crate::batch_sanitize::image_policy_form(ui, &mut self.workflows.image_mask);
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Input"));
                self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Output"));
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(crate::textf!(
                            "Preview exact metadata changes",
                            "메타데이터 변경 미리보기"
                        )),
                    )
                    .clicked()
                {
                    match self.workflows.paths[Field::Input.index()].path() {
                        Ok(input) => {
                            let image_mask = self.workflows.image_mask;
                            let property_mask = self.workflows.property_mask;
                            self.task(
                                ui.ctx(),
                                &crate::textf!("Verifying proposed copy", "예정 사본 검증"),
                                move || {
                                    let mut request =
                                        app::sanitize::SanitizeRequest::new(input, PathBuf::new());
                                    request.options.sanitize_image_mask = image_mask;
                                    request.options.sanitize_property_mask = property_mask;
                                    app::sanitize::preview_copy(
                                        &request,
                                        app::core::scan::ScanControl::new(),
                                    )
                                },
                                |state, preview| {
                                    state.workflows.result = serde_json::to_value(preview).ok();
                                },
                            );
                        }
                        Err(error) => self.report_error(error),
                    }
                }
                ui.label("Create a new copy. Image pixels, orientation and color profiles remain. Visible content may contain personal information.");
                ui.checkbox(
                    &mut self.workflows.allow_signature_invalidation,
                    "Allow invalidating embedded authenticity signatures",
                );
            }
            0 => {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.workflows.format, 0, "JSONL");
                    ui.selectable_value(&mut self.workflows.format, 1, "CSV");
                });
                if self.workflows.format == 1 {
                    self.csv_columns_view(ui);
                }
                self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Output"));
            }
            1 => {
                ui.label(crate::i18n::tr("Preview uses the focused record in Records. Save writes the profile JSON. Source metadata is retained."));
                if ui
                    .add_enabled(
                        !self.busy && self.records.focused.is_some(),
                        crate::components::button(crate::i18n::tr("Preview changes")),
                    )
                    .clicked()
                {
                    let result = self.read_profile();
                    match result {
                        Ok(profile) => {
                            let id = self.records.focused.as_ref().expect("focused record").0;
                            let case = self.case.clone().expect("open case");
                            self.task(
                                ui.ctx(),
                                crate::i18n::tr("Previewing redaction"),
                                move || {
                                    let record = case.record(id)?.ok_or_else(|| {
                                        io::Error::other("record no longer exists")
                                    })?;
                                    let alias = app::schema::EvidencePath::root(
                                        app::schema::RelativePath::parse("evidence.bin")
                                            .map_err(io::Error::other)?,
                                    );
                                    a::redaction::preview(
                                        &record,
                                        &profile,
                                        Some(alias),
                                        Default::default(),
                                    )
                                },
                                |s, preview| {
                                    s.workflows.result = serde_json::to_value(preview).ok();
                                },
                            );
                        }
                        Err(e) => self.report_error(e),
                    }
                }
                self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Save profile"));
            }
            2 => {
                ui.horizontal(|ui| {
                    ui.label(crate::i18n::tr("Title"));
                    ui.text_edit_singleline(&mut self.workflows.title);
                });
                ui.horizontal(|ui| {
                    ui.label(crate::i18n::tr("Analyst"));
                    ui.text_edit_singleline(&mut self.workflows.analyst);
                });
                ui.horizontal_wrapped(|ui| {
                    crate::search::scan_picker(
                        ui,
                        "report-baseline",
                        "Baseline scan (optional)",
                        &mut self.workflows.baseline,
                        &self.scans,
                    );
                    if ui.small_button(crate::i18n::tr("No baseline")).clicked() {
                        self.workflows.baseline.clear();
                    }
                });
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.workflows.format, 0, "HTML");
                    ui.selectable_value(&mut self.workflows.format, 1, "JSON");
                });
                self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Report"));
                ui.horizontal(|ui| {
                    ui.label(crate::textf!("Report language", "보고서 언어"));
                    ui.selectable_value(&mut self.workflows.report_language, 0, "English");
                    ui.selectable_value(&mut self.workflows.report_language, 1, "한국어");
                    ui.selectable_value(&mut self.workflows.report_language, 2, "EN / KR");
                });
                ui.checkbox(
                    &mut self.workflows.signing,
                    crate::i18n::tr("Sign report with encrypted key"),
                );
                if self.workflows.signing {
                    self.workflow_path_row(
                        ui,
                        Field::Receipt,
                        crate::i18n::tr("Signature receipt"),
                    );
                }
            }
            3 => {
                self.workflow_path_row(ui, Field::Key, crate::i18n::tr("New private key"));
                self.workflow_path_row(ui, Field::Public, crate::i18n::tr("New public key"));
            }
            4 => {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("File"));
                self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Signature JSON"));
            }
            5 | 13 => {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Original file"));
                self.workflow_path_row(ui, Field::Receipt, crate::i18n::tr("Signature JSON"));
                self.workflow_path_row(ui, Field::Public, crate::i18n::tr("Trusted public key"));
                ui.label(if action == 5 {
                    crate::i18n::tr("Detached signature from Sign file")
                } else {
                    crate::i18n::tr("Receipt from a signed Report")
                });
            }
            6 => {
                ui.label(crate::i18n::tr("Complete bundle includes original metadata and annotations. Redaction/filter settings do not apply. Original evidence files are not included."));
                self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Bundle ZIP"));
                ui.checkbox(&mut self.workflows.signing, crate::i18n::tr("Sign bundle"));
            }
            7 | 8 => {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Bundle ZIP"));
                ui.checkbox(
                    &mut self.workflows.trusted,
                    crate::i18n::tr("Require trusted signer"),
                );
                if self.workflows.trusted {
                    self.workflow_path_row(
                        ui,
                        Field::Public,
                        crate::i18n::tr("Trusted public key"),
                    );
                } else {
                    ui.label(crate::i18n::tr(
                        "Checks internal consistency only; signer identity is untrusted",
                    ));
                }
                if action == 8 {
                    self.workflow_path_row(ui, Field::Output, crate::i18n::tr("New case path"));
                }
            }
            9 => {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Import source"));
                ui.horizontal(|ui| {
                    for (i, label) in [
                        "JSONL",
                        crate::i18n::tr("Python case"),
                        crate::i18n::tr("Python bundle"),
                    ]
                    .iter()
                    .enumerate()
                    {
                        ui.selectable_value(&mut self.workflows.format, i, *label);
                    }
                });
                if self.workflows.format == 2 {
                    ui.checkbox(
                        &mut self.workflows.trusted,
                        crate::i18n::tr("Require trusted signer"),
                    );
                    if self.workflows.trusted {
                        self.workflow_path_row(
                            ui,
                            Field::Public,
                            crate::i18n::tr("Trusted public key"),
                        );
                    }
                }
                ui.label(crate::i18n::tr(
                    "Imports append records; existing scans remain available",
                ));
            }
            10 => {
                ui.label(crate::i18n::tr("Verification checks current case state and hash-chained activity. An independently retained anchor detects removed history prefixes."));
                ui.checkbox(
                    &mut self.workflows.trusted,
                    crate::i18n::tr("Use retained anchor"),
                );
                if self.workflows.trusted {
                    self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Anchor JSON"));
                }
                self.workflow_path_row(
                    ui,
                    Field::Output,
                    crate::i18n::tr("Save current anchor (optional)"),
                );
                ui.horizontal(|ui| {
                    ui.label(crate::i18n::tr("Activity after sequence"));
                    ui.add(egui::DragValue::new(&mut self.workflows.after).range(0..=i64::MAX));
                });
            }
            11 => {
                ui.label(crate::i18n::tr("Shows the current build, parser registry, bundled worker and stored scan engine. Record diagnostics remain in the inspector."));
            }
            14 | 15 => {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Original evidence root"));
                if action == 15 {
                    self.workflow_path_row(ui, Field::Output, crate::i18n::tr("Evidence ZIP"));
                    ui.label(crate::i18n::tr(
                        "Original files retain their embedded metadata. Export root files only.",
                    ));
                }
            }
            16 => {
                self.workflow_path_row(ui, Field::Input, crate::i18n::tr("Evidence ZIP"));
            }
            17 => {
                ui.label(crate::i18n::tr(
                    "Clears cached rows only. Case, evidence and scan checkpoints are retained.",
                ));
            }
            _ => {
                self.workflow_path_row(ui, Field::Public, crate::i18n::tr("Public key"));
            }
        }
        let uses_key = matches!(action, 3 | 4) || matches!(action, 2 | 6) && self.workflows.signing;
        if uses_key {
            if action != 3 {
                self.workflow_path_row(ui, Field::Key, crate::i18n::tr("Encrypted private key"));
            }
            ui.horizontal(|ui| {
                ui.label(crate::i18n::tr("Identity name"));
                ui.text_edit_singleline(&mut self.workflows.name);
            });
            ui.horizontal(|ui| {
                ui.label(crate::i18n::tr("Key password"));
                ui.add(egui::TextEdit::singleline(&mut *self.workflows.password).password(true));
            });
            ui.label(crate::i18n::tr(
                "Password is cleared after starting the operation",
            ));
        } else if action == 12 {
            ui.horizontal(|ui| {
                ui.label(crate::i18n::tr("Identity name"));
                ui.text_edit_singleline(&mut self.workflows.name);
            });
        }
        let destination_valid = if matches!(action, 0 | 2 | 18) {
            match self.workflows.paths[Field::Output.index()].path() {
                Ok(p) if p.exists() => {
                    ui.weak(crate::i18n::tr(
                        "Choose a new output path; this file already exists.",
                    ));
                    false
                }
                Ok(_) => true,
                Err(_) => false,
            }
        } else {
            true
        };
        let requires_case = matches!(action, 0 | 2 | 6 | 9 | 10 | 12 | 14 | 15 | 17);
        let writable = matches!(action, 9 | 12);
        let switch_allowed = !self
            .info
            .as_ref()
            .is_some_and(|i| i.title != self.title || i.notes != self.notes);
        if ui
            .add_enabled(
                destination_valid
                    && !self.busy
                    && !self.scan.running()
                    && (!requires_case || self.case.is_some())
                    && (!writable || !self.readonly)
                    && (action != 8 || switch_allowed),
                crate::components::button(crate::i18n::tr("Run")),
            )
            .clicked()
        {
            if matches!(action, 2 | 3 | 4 | 6 | 8 | 9 | 10 | 14 | 15 | 17) {
                self.workflows.review_open = true;
            } else {
                self.run_workflow(ui.ctx());
            }
        }
        ui.label(crate::i18n::tr(
            "Outputs use new paths and never overwrite existing files",
        ));
        if let Some(result) = &self.workflows.result {
            ui.separator();
            match result.get("verified").and_then(serde_json::Value::as_bool) {
                Some(true) => {
                    ui.colored_label(
                        egui::Color32::LIGHT_GREEN,
                        crate::i18n::tr("Verification passed"),
                    );
                }
                Some(false) => {
                    ui.colored_label(
                        egui::Color32::LIGHT_RED,
                        crate::i18n::tr("Verification found differences"),
                    );
                }
                None => {
                    ui.strong(crate::i18n::tr("Operation completed"));
                }
            }
            for key in [
                "records",
                "checked_files",
                "verified_files",
                "virtual_records_not_reopened",
            ] {
                if let Some(n) = result.get(key).and_then(serde_json::Value::as_u64) {
                    ui.label(format!("{key}: {n}"));
                }
            }
            if let Some(path) = result
                .get("output_display")
                .and_then(serde_json::Value::as_str)
            {
                ui.label(format!("Saved: {path}"));
            }
            if let Some(warnings) = result.get("warnings").and_then(serde_json::Value::as_array) {
                for warning in warnings {
                    if let Some(text) = warning.as_str() {
                        ui.label(text);
                    }
                }
            }
            if let Some(verification) = result.get("verification") {
                ui.strong("Verified before saving");
                ui.label(format!(
                    "Observations: {} → {}",
                    verification["before_observations"], verification["after_observations"]
                ));
                for (key, label) in [
                    ("removed_or_changed_fields", "Removed or changed"),
                    ("retained_fields", "Remaining observed fields"),
                    ("new_or_changed_fields", "New or changed"),
                ] {
                    ui.collapsing(label, |ui| {
                        if let Some(fields) =
                            verification.get(key).and_then(serde_json::Value::as_array)
                        {
                            for field in fields {
                                if let Some(text) = field.as_str() {
                                    ui.label(text);
                                }
                            }
                        }
                    });
                }
                if let Some(scope) = verification
                    .get("scope")
                    .and_then(serde_json::Value::as_str)
                {
                    ui.label(scope);
                }
            }
            ui.collapsing(crate::i18n::tr("Result details"), |ui| {
                json_view(ui, result)
            });
        }
        let mut review = self.workflows.review_open;
        let mut execute = false;
        crate::components::modal(crate::i18n::tr("Review operation")).open(&mut review).show(ui.ctx(),|ui|{
            ui.heading(actions[action]);
            if let Some(info)=&self.info{ui.label(format!("{} · {}",info.title,self.active_scan.as_deref().unwrap_or("—")));}
            for (field,label) in [(Field::Input,"Input"),(Field::Output,"Output"),(Field::Public,"Trusted public key"),(Field::Receipt,"Signature receipt")] {let entry=&self.workflows.paths[field.index()];if !entry.text.is_empty(){ui.label(format!("{}: {}",crate::i18n::tr(label),entry.text));}}
            if matches!(action,6|8|9){ui.label(crate::i18n::tr("Complete case operations include original metadata. Export filters and redaction do not apply."));}
            if matches!(action,2|4|6){ui.label(if self.workflows.signing||action==4{crate::i18n::tr("Signing with the selected private key")}else{crate::i18n::tr("Unsigned output")});}
            if matches!(action,7|8|10){ui.label(if self.workflows.trusted{crate::i18n::tr("Using independently trusted verification material")}else{crate::i18n::tr("Internal consistency only; identity is untrusted")});}
            if ui.add_enabled(!self.busy,egui::Button::new(crate::i18n::tr("Run"))).clicked(){execute=true;}
        });
        self.workflows.review_open = review && !execute;
        if execute {
            self.run_workflow(ui.ctx());
        }
    }

    pub(crate) fn read_profile(&self) -> io::Result<RedactionProfile> {
        if self.workflows.profile.len() > 65536 {
            return Err(io::Error::other("Profile exceeds 64 KiB"));
        }
        let p: RedactionProfile =
            serde_json::from_str(&self.workflows.profile).map_err(io::Error::other)?;
        p.validate()?;
        Ok(p)
    }
    pub(crate) fn run_workflow(&mut self, ctx: &egui::Context) {
        let action = self.workflows.action;
        let prepared = (|| -> io::Result<_> {
            let query = if matches!(action, 0 | 2 | 14 | 15) {
                Some(if matches!(action, 0 | 2) && self.workflows.scope == 0 {
                    s::SearchQuery::new(
                        self.active_scan
                            .as_deref()
                            .ok_or_else(|| io::Error::other("Select a scan"))?,
                        s::SearchExpression::All(vec![]),
                    )
                } else {
                    self.active_query(self.workflows.selected)?
                })
            } else {
                None
            };
            let profile = if action == 1 || self.workflows.redact && matches!(action, 0 | 2) {
                Some(self.read_profile()?)
            } else {
                None
            };
            let mut paths = std::collections::BTreeMap::new();
            for f in [
                Field::Input,
                Field::Output,
                Field::Key,
                Field::Public,
                Field::Receipt,
            ] {
                let entry = &self.workflows.paths[f.index()];
                if entry.native.is_some() || !entry.text.is_empty() {
                    paths.insert(f.index(), entry.path()?);
                }
            }
            Ok((query, profile, paths))
        })();
        let (query, profile, paths) = match prepared {
            Ok(v) => v,
            Err(e) => {
                self.report_error(e);
                return;
            }
        };
        let workspace = self.case.clone();
        let scan = self.active_scan.clone();
        let title = self.workflows.title.clone();
        let analyst = self.workflows.analyst.clone();
        let baseline = self.workflows.baseline.clone();
        let format = self.workflows.format;
        let csv_columns =
            (self.workflows.csv.enabled && format == 1).then(|| self.workflows.csv.columns.clone());
        let report_language = match self.workflows.report_language {
            0 => a::reporting::ReportLanguage::English,
            1 => a::reporting::ReportLanguage::Korean,
            _ => a::reporting::ReportLanguage::Bilingual,
        };
        let name = self.workflows.name.clone();
        let signing = self.workflows.signing;
        let trusted = self.workflows.trusted;
        let allow_signature_invalidation = self.workflows.allow_signature_invalidation;
        let property_mask = self.workflows.property_mask;
        let image_mask = self.workflows.image_mask;
        let after = self.workflows.after;
        let password = std::mem::take(&mut self.workflows.password);
        let report_content = self.workflows.report_content;
        let report_limits = self.analysis.scoped.limits;
        let report_pin = if action == 2 {
            match workspace
                .as_ref()
                .map(|c| app::analysis_jobs::ScopePin::capture(c))
                .transpose()
            {
                Ok(p) => p,
                Err(e) => {
                    self.report_error(e);
                    return;
                }
            }
        } else {
            None
        };
        let report_control = (action == 2).then(a::streamed_report::ReportControl::new);
        self.workflows.report_control = report_control.clone();
        self.workflows.result = None;
        self.task_with_failure(ctx,crate::i18n::tr(WORKFLOW_LABELS[action]),move || {
            let path=|f:Field|paths.get(&f.index()).ok_or_else(||io::Error::other(crate::i18n::tr("Required path is missing")));
            let case=||workspace.as_ref().ok_or_else(||io::Error::other(crate::i18n::tr("Open a case")));
            let identity=||w::identity(path(Field::Key)?,&name,&password);
            let public=||if trusted {w::read_text(path(Field::Public)?,16384).map(Some)}else{Ok(None)};
            match action {
                18=>{let mut request=app::sanitize::SanitizeRequest::new(path(Field::Input)?.clone(),path(Field::Output)?.clone());request.allow_signature_invalidation=allow_signature_invalidation;request.options.sanitize_property_mask=property_mask;request.options.sanitize_image_mask=image_mask;value(app::sanitize::create_copy(&request,app::core::scan::ScanControl::new())?)},
                0=> {
                    if let Some(columns)=csv_columns {
                        let mut request=app::csv_export::CsvExportRequest::new(case()?,query.as_ref().expect("prepared query").clone(),columns)?;
                        request.redaction=profile;
                        value(app::csv_export::create(case()?,&request,path(Field::Output)?)?)
                    } else {
                        value(a::export::export_records(case()?,query.as_ref().expect("prepared query"),path(Field::Output)?,if format==0{a::export::ExportFormat::Jsonl}else{a::export::ExportFormat::Csv},profile.as_ref(),Default::default())?)
                    }
                },
                1=>{w::write_json(path(Field::Output)?,&profile.expect("prepared profile"))?;value(serde_json::json!({"profile_saved":true}))},
                2=> {
                    let case=case()?;let mut options=w::report_options(&title,&analyst)?;options.redaction=profile;options.language=report_language;
                    let baseline=if baseline.trim().is_empty(){None}else{Some(a::search::parse(&baseline,"")?)};
                    let signer=if signing{Some(identity()?)}else{None};
                    if signing {let receipt=path(Field::Receipt)?;if receipt.exists() || receipt==path(Field::Output)? {return Err(io::Error::other(crate::i18n::tr("Use a separate new receipt path")));}}
                    let mut request=app::report::ReportRequest::new(case,query.as_ref().expect("prepared query").clone(),options)?;
                    request.pin=report_pin.ok_or_else(||io::Error::other("missing pinned report scope"))?;request.baseline=baseline;request.content_source=if report_content{Some(path(Field::Input)?.clone())}else{None};request.limits.job=report_limits;request.limits.max_total_input_bytes=report_limits.max_input_bytes;request.limits.max_total_disk_bytes=report_limits.max_disk_bytes;request.limits.max_output_bytes=report_limits.max_result_bytes;
                    let output=app::report::create(case,&request,path(Field::Output)?,if format==0 {a::reporting::ReportFormat::Html}else{a::reporting::ReportFormat::Json},signer.as_ref(),report_control.expect("prepared report control"))?;
                    if signing {w::write_json(path(Field::Receipt)?,&output)?;}value(output)
                },
                3=> {
                    let key=path(Field::Key)?;let public=path(Field::Public)?;
                    if key==public || public.exists(){return Err(io::Error::other(crate::i18n::tr("Use separate new key paths")));}
                    let id=s::SigningIdentity::generate(&name)?;id.save_encrypted(key,&password)?;w::write_bytes(public,id.public_pem()?.as_bytes())?;
                    value(serde_json::json!({"name":id.name(),"fingerprint":id.fingerprint(),"encrypted_private_key_saved":true}))
                },
                4=>{let bytes=app::read_bytes(path(Field::Input)?,256*1024*1024)?;let sig=identity()?.sign_manifest(&bytes);w::write_json(path(Field::Output)?,&sig)?;value(sig)},
                5=>{let bytes=app::read_bytes(path(Field::Input)?,256*1024*1024)?;let sig:s::ManifestSignature=w::read_json(path(Field::Receipt)?)?;let pem=w::read_text(path(Field::Public)?,16384)?;value(serde_json::json!({"verified":true,"fingerprint":s::verify_manifest(&bytes,&sig,&pem)?}))},
                6=>{let id=if signing{Some(identity()?)}else{None};value(case()?.export_snapshot(path(Field::Output)?,id.as_ref(),&Default::default())?)},
                7=>value(s::verify_snapshot(path(Field::Input)?,public()?.as_deref(),&Default::default())?),
                8=> {let opened=Arc::new(CaseWorkspace::open_snapshot(path(Field::Input)?,path(Field::Output)?,s::AccessMode::ReadWrite,public()?.as_deref(),&Default::default())?);let info=opened.info()?;let history=opened.scan_history(None,128)?;Ok(Outcome::Open(opened,info,history))},
                9=>{let case=case()?;let limits=s::ImportLimits::default();let result=match format{0=>case.import_jsonl(path(Field::Input)?,&limits)?,1=>case.import_python_case(path(Field::Input)?,&limits)?,_=>case.import_python_bundle(path(Field::Input)?,public()?.as_deref(),&limits)?};let scan=result.scans.first().cloned();Ok(Outcome::Imported(serde_json::to_value(result).map_err(io::Error::other)?,case.info()?,case.scan_history(None,128)?,scan))},
                10=>{let case=case()?;let expected=if trusted {Some(w::read_json::<s::AuditAnchor>(path(Field::Input)?)?)}else{None};let verified=case.verify_integrity(expected.as_ref())?;let head=case.audit_head()?;if let Some(p)=paths.get(&Field::Output.index()){w::write_json(p,&head)?;}let events=case.audit_events(after,128)?;value(serde_json::json!({"integrity":verified,"anchor":head,"events":events,"next_after":events.last().map(|e|e.sequence),"page_limit":128}))},
                11=>value(w::diagnostics(workspace.as_deref(),scan.as_deref())?),
                13=>{let receipt:a::reporting::ReportOutput=w::read_json(path(Field::Receipt)?)?;let pem=w::read_text(path(Field::Public)?,16384)?;let input=std::fs::File::open(path(Field::Input)?)?;value(serde_json::json!({"verified":true,"fingerprint":a::reporting::verify_report(input,&receipt,&pem,Default::default())?}))},
                14=>value(w::verify_originals(case()?,query.as_ref().expect("prepared query"),path(Field::Input)?)?),
                15=>value(w::export_evidence(case()?,query.as_ref().expect("prepared query"),path(Field::Input)?,path(Field::Output)?)?),
                16=>value(a::export::verify_original_evidence(path(Field::Input)?,Default::default())?),
                17=>value(serde_json::json!({"purged_entries":app::core::scan::RecordCache::purge_existing(w::cache_path(case()?.path()))?})),
                _=>{let pem=w::read_text(path(Field::Public)?,16384)?;let registered=case()?.register_public_identity(&name,&pem)?;value(serde_json::json!({"registered":registered,"identities":case()?.identities(None,128)?}))}
            }
        },|s,out|{s.workflows.report_control=None;match out {
            Outcome::Value(v)=>s.workflows.result=Some(v),
            Outcome::Open(case,info,history)=>s.loaded(case,info,history),
            Outcome::Imported(v,info,history,scan)=>{s.info=Some(info);s.scans=history.items;s.history_next=history.next;s.active_scan=scan;s.records=Default::default();s.analysis.metrics_loaded=false;s.workflows.result=Some(v);}
        }},|s,_|s.workflows.report_control=None);
    }
}

const WORKFLOW_GROUPS: [&[usize]; 4] = [
    &[0, 2, 15],
    &[1, 3, 4, 5, 12, 13, 14, 16, 18],
    &[6, 7, 8, 9],
    &[10, 11, 17],
];
fn workflow_category(action: usize) -> usize {
    WORKFLOW_GROUPS
        .iter()
        .position(|group| group.contains(&action))
        .unwrap_or(0)
}

const WORKFLOW_LABELS: [&str; 19] = [
    "Export records",
    "Redaction profile",
    "Report",
    "Generate encrypted keys",
    "Sign file",
    "Verify file signature",
    "Export complete case bundle",
    "Verify bundle",
    "Open bundle as new case",
    "Import into case",
    "Verify audit",
    "Parser diagnostics",
    "Register public identity",
    "Verify report receipt",
    "Verify original files",
    "Export original evidence ZIP",
    "Verify evidence ZIP",
    "Purge metadata cache",
    "Create sanitized copy",
];
