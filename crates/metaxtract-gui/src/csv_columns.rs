//! Column editor and bounded preview backed by the same request as CLI exports.
use crate::desktop::Desktop;
use eframe::egui;
use metaxtract_app::{
    self as app,
    analysis::export::*,
    storage::{SearchExpression, SearchQuery},
};
use std::{io, path::Path};
#[derive(Default)]
pub(crate) struct CsvUi {
    pub enabled: bool,
    pub columns: CsvColumnConfig,
    preset_path: String,
    preview: Option<CsvPreview>,
    preview_context: Option<String>,
    message: Option<String>,
}
fn tr<'a>(english: &'a str, korean: &'a str) -> &'a str {
    if crate::i18n::language() == crate::i18n::Language::Korean {
        korean
    } else {
        english
    }
}
impl Desktop {
    pub(crate) fn preview_csv_columns(&mut self, ctx: &egui::Context) {
        let preview_context = self.csv_preview_context();
        let prepared = (|| -> io::Result<_> {
            let case = self
                .case
                .clone()
                .ok_or_else(|| io::Error::other("Open a case"))?;
            let query = if self.workflows.scope == 0 {
                SearchQuery::new(
                    self.active_scan
                        .as_deref()
                        .ok_or_else(|| io::Error::other("Select a scan"))?,
                    SearchExpression::All(vec![]),
                )
            } else {
                self.active_query(self.workflows.selected)?
            };
            let mut request = app::csv_export::CsvExportRequest::new(
                &case,
                query,
                self.workflows.csv.columns.clone(),
            )?;
            if self.workflows.redact {
                request.redaction = Some(self.read_profile()?);
            }
            Ok((case, request))
        })();
        match prepared {
            Ok((case, request)) => self.task(
                ctx,
                tr("Previewing CSV", "CSV 미리보기 중"),
                move || app::csv_export::preview(&case, &request, 5),
                move |app, p| {
                    app.workflows.csv.preview = Some(p);
                    app.workflows.csv.preview_context = preview_context;
                },
            ),
            Err(e) => self.report_error(e),
        }
    }
    pub(crate) fn current_csv_preview(&self) -> Option<&CsvPreview> {
        self.workflows.csv.preview.as_ref()
    }
    fn csv_preview_context(&self) -> Option<String> {
        serde_json::to_string(&serde_json::json!({
            "case":self.case.as_ref().and_then(|c|c.identity_revision().ok()),
            "query":self.active_query(self.workflows.selected).ok(),
            "scan":self.active_scan,"scope":self.workflows.scope,
            "redact":self.workflows.redact,"profile":self.workflows.profile,
            "columns":self.workflows.csv.columns,
        }))
        .ok()
    }
    pub(crate) fn csv_columns_view(&mut self, ui: &mut egui::Ui) {
        let preview_context = self.csv_preview_context();
        let csv = &mut self.workflows.csv;
        if csv.preview_context != preview_context {
            csv.preview = None;
        }
        let columns_before = csv.columns.clone();
        ui.checkbox(
            &mut csv.enabled,
            tr("Choose CSV columns", "CSV 열 직접 선택"),
        );
        if !csv.enabled {
            return;
        }
        ui.label(tr("Each cell contains a state and every selected value. Integer digits and date precision are retained; spreadsheet import settings may still change display.", "각 셀에 상태와 전체 값을 저장합니다. 정수와 날짜 정밀도를 유지하며, 스프레드시트의 가져오기 설정에 따라 표시가 달라질 수 있습니다."));
        let mut move_up = None;
        let mut move_down = None;
        let mut remove = None;
        let count = csv.columns.columns.len();
        for (i, column) in csv.columns.columns.iter_mut().enumerate() {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.label(format!("{}.", i + 1));
                    ui.add(
                        egui::TextEdit::singleline(&mut column.label)
                            .desired_width(145.0)
                            .char_limit(256),
                    );
                    if ui.add_enabled(i > 0, egui::Button::new("↑")).clicked() {
                        move_up = Some(i);
                    }
                    if ui
                        .add_enabled(i + 1 < count, egui::Button::new("↓"))
                        .clicked()
                    {
                        move_down = Some(i);
                    }
                    if ui.add_enabled(count > 1, egui::Button::new("×")).clicked() {
                        remove = Some(i);
                    }
                });
                let mut kind = match column.source {
                    CsvColumnSource::File { .. } => 0,
                    CsvColumnSource::Claim { .. } => 1,
                    CsvColumnSource::Raw { .. } => 2,
                };
                let original = kind;
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt(("csv-source", i))
                        .selected_text(
                            [
                                tr("File", "파일"),
                                tr("Claim key", "정규화 키"),
                                tr("Raw tag", "원시 태그"),
                            ][kind],
                        )
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut kind, 0, tr("File", "파일"));
                            ui.selectable_value(&mut kind, 1, tr("Claim key", "정규화 키"));
                            ui.selectable_value(&mut kind, 2, tr("Raw tag", "원시 태그"));
                        });
                    egui::ComboBox::from_id_salt(("csv-repr", i))
                        .selected_text(match column.representation {
                            CsvRepresentation::TypedJson => tr("Typed JSON", "자료형 JSON"),
                            CsvRepresentation::TextArray => tr("Text array", "문자열 배열"),
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut column.representation,
                                CsvRepresentation::TypedJson,
                                tr("Typed JSON", "자료형 JSON"),
                            );
                            ui.selectable_value(
                                &mut column.representation,
                                CsvRepresentation::TextArray,
                                tr("Text array", "문자열 배열"),
                            );
                        });
                });
                if original != kind {
                    column.source = match kind {
                        0 => CsvColumnSource::File {
                            field: CsvFileField::Path,
                        },
                        1 => CsvColumnSource::Claim {
                            key: "metadata.device_model".into(),
                        },
                        _ => CsvColumnSource::Raw {
                            namespace: "image.tiff.ifd0".into(),
                            name: "model".into(),
                        },
                    };
                }
                match &mut column.source {
                    CsvColumnSource::File { field } => {
                        egui::ComboBox::from_id_salt(("csv-file", i))
                            .selected_text(format!("{field:?}"))
                            .show_ui(ui, |ui| {
                                for value in [
                                    CsvFileField::Path,
                                    CsvFileField::Mime,
                                    CsvFileField::SizeBytes,
                                    CsvFileField::Status,
                                    CsvFileField::Sha256,
                                    CsvFileField::DiagnosticCount,
                                    CsvFileField::CreatedNs,
                                    CsvFileField::ModifiedNs,
                                ] {
                                    ui.selectable_value(field, value, format!("{value:?}"));
                                }
                            });
                    }
                    CsvColumnSource::Claim { key } => {
                        ui.horizontal(|ui| {
                            ui.label(tr("Key", "키"));
                            ui.add(egui::TextEdit::singleline(key).char_limit(4096));
                        });
                    }
                    CsvColumnSource::Raw { namespace, name } => {
                        ui.horizontal(|ui| {
                            ui.label(tr("Namespace", "네임스페이스"));
                            ui.add(
                                egui::TextEdit::singleline(namespace)
                                    .desired_width(150.0)
                                    .char_limit(4096),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label(tr("Name", "이름"));
                            ui.add(
                                egui::TextEdit::singleline(name)
                                    .desired_width(150.0)
                                    .char_limit(4096),
                            );
                        });
                    }
                }
            });
        }
        if let Some(i) = move_up {
            csv.columns.columns.swap(i, i - 1);
            csv.preview = None;
        }
        if let Some(i) = move_down {
            csv.columns.columns.swap(i, i + 1);
            csv.preview = None;
        }
        if let Some(i) = remove {
            csv.columns.columns.remove(i);
            csv.preview = None;
        }
        if ui
            .add_enabled(
                csv.columns.columns.len() < 256,
                egui::Button::new(tr("Add column", "열 추가")),
            )
            .clicked()
        {
            let n = csv.columns.columns.len() + 1;
            csv.columns.columns.push(CsvColumn {
                label: format!("column_{n}"),
                source: CsvColumnSource::File {
                    field: CsvFileField::Path,
                },
                representation: Default::default(),
            });
            csv.preview = None;
        }
        ui.horizontal(|ui| {
            ui.label(tr("Column preset JSON", "열 프리셋 JSON"));
            ui.add(egui::TextEdit::singleline(&mut csv.preset_path).desired_width(280.0));
        });
        let preview = ui
            .horizontal(|ui| {
                if ui.button(tr("Save columns", "열 저장")).clicked() {
                    let result = csv.columns.validate().and_then(|()| {
                        app::workflows::write_json(Path::new(&csv.preset_path), &csv.columns)
                    });
                    csv.message = Some(match result {
                        Ok(()) => tr("Saved", "저장됨").into(),
                        Err(e) => e.to_string(),
                    });
                }
                if ui.button(tr("Load columns", "열 불러오기")).clicked() {
                    match app::csv_export::read_columns(Path::new(&csv.preset_path)) {
                        Ok(config) => {
                            csv.columns = config;
                            csv.preview = None;
                            csv.message = None;
                        }
                        Err(e) => csv.message = Some(e.to_string()),
                    }
                }
                ui.add_enabled(
                    !self.busy && self.case.is_some(),
                    egui::Button::new(tr("Preview 5 rows", "5행 미리보기")),
                )
                .clicked()
            })
            .inner;
        if columns_before != csv.columns {
            csv.preview = None;
        }
        if let Err(error) = csv.columns.validate() {
            ui.colored_label(ui.visuals().error_fg_color, error.to_string());
        }
        if let Some(message) = &csv.message {
            ui.label(message);
        }
        if let Some(p) = &csv.preview {
            ui.collapsing(tr("CSV preview", "CSV 미리보기"), |ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("csv-preview-scroll")
                    .show(ui, |ui| {
                        egui::Grid::new("csv-preview-grid")
                            .striped(true)
                            .show(ui, |ui| {
                                for c in &p.columns.columns {
                                    ui.strong(&c.label);
                                }
                                ui.end_row();
                                for row in &p.rows {
                                    for cell in row {
                                        let text = serde_json::to_string(cell).unwrap_or_default();
                                        let short: String = text.chars().take(180).collect();
                                        ui.label(short).on_hover_text(text);
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                if p.more {
                    ui.label(tr(
                        "Additional rows are included when exporting the complete scope.",
                        "전체 범위로 내보낼 때 나머지 행도 포함됩니다.",
                    ));
                }
            });
        }
        if preview {
            self.preview_csv_columns(ui.ctx());
        }
    }
}
