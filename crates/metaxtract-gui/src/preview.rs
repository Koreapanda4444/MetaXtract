use crate::desktop::Desktop;
use eframe::egui;
use metaxtract_app as app;
use std::path::PathBuf;
#[derive(Default)]
pub struct PreviewUi {
    pub record_id: Option<i64>,
    pub content: Option<app::preview::Preview>,
    pub texture: Option<egui::TextureHandle>,
    pub hex: bool,
    pub zoom: f32,
    pub find: String,
    pub source_error: Option<String>,
    pub verified_path: Option<PathBuf>,
    pub pdf_page_input: u32,
    pub control: Option<app::core::scan::ScanControl>,
}
impl Desktop {
    pub fn load_preview(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some((id, record)) = self.records.focused.clone() else {
            return;
        };
        if self.busy {
            return;
        }
        if let Some(control) = self.preview.control.take() {
            control.cancel();
        }
        let control = app::core::scan::ScanControl::new();
        self.preview.control = Some(control.clone());
        let page = self.preview.pdf_page_input.max(1);
        let chosen_path = path.clone();
        self.task_with_failure(
            ctx,
            crate::i18n::tr("Verifying and decoding preview"),
            move || app::preview::load_page(&record, &path, page, control),
            move |app, content| {
                if app.records.focused.as_ref().map(|r| r.0) != Some(id) {
                    return;
                }
                app.remember_inputs(std::slice::from_ref(&chosen_path));
                app.preview.control = None;
                app.preview.source_error = None;
                app.preview.verified_path = Some(chosen_path);
                app.preview.record_id = Some(id);
                app.preview.texture = None;
                app.preview.content = Some(content);
            },
            |app, error| {
                app.preview.control = None;
                app.preview.source_error = Some(error);
            },
        );
    }
    pub fn load_linked_preview(&mut self, ctx: &egui::Context) {
        let (Some(case), Some(scan), Some((id, record))) = (
            self.case.clone(),
            self.active_scan.clone(),
            self.records.focused.clone(),
        ) else {
            return;
        };
        if self.busy {
            return;
        }
        if let Some(control) = self.preview.control.take() {
            control.cancel();
        }
        let control = app::core::scan::ScanControl::new();
        let page = self.preview.pdf_page_input.max(1);
        let authorized_sources = self.settings.authorized_sources.clone();
        let hex = self.preview.hex;
        self.preview = PreviewUi {
            record_id: Some(id),
            zoom: self.preview.zoom.max(0.1),
            hex,
            pdf_page_input: page,
            control: Some(control.clone()),
            ..Default::default()
        };
        self.task(
            ctx,
            crate::i18n::tr("Verifying source and loading preview"),
            move || {
                let result =
                    app::preview::source_candidate(&case, &scan, &record).and_then(|path| {
                        let path = path.canonicalize()?;
                        let authorized =
                            crate::file_actions::authorized(&path, &authorized_sources);
                        if !authorized {
                            return Err(std::io::Error::other(crate::i18n::tr(
                                "Select this source once to authorize automatic previews.",
                            )));
                        }
                        app::preview::load_page(&record, &path, page, control)
                            .map(|preview| (path, preview))
                    });
                Ok(result)
            },
            move |app, result| {
                if app.records.focused.as_ref().map(|r| r.0) != Some(id) {
                    return;
                }
                app.preview.control = None;
                match result {
                    Ok((path, preview)) => {
                        app.preview.verified_path = Some(path);
                        app.preview.content = Some(preview);
                    }
                    Err(error) => app.preview.source_error = Some(error.to_string()),
                }
            },
        );
    }
    pub fn preview_view(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.records.focused.as_ref().map(|r| r.0) else {
            ui.label(crate::i18n::tr("Open a record to preview it."));
            return;
        };
        if self.preview.record_id != Some(id) {
            if let Some(control) = self.preview.control.take() {
                control.cancel();
            }
            self.preview = Default::default();
            self.preview.record_id = Some(id);
        }
        if let Some(path) = &self.preview.verified_path {
            ui.label(format!(
                "{}: {}",
                crate::i18n::tr("Verified source"),
                path.display()
            ));
        }
        if let Some(error) = &self.preview.source_error {
            ui.colored_label(egui::Color32::YELLOW, crate::i18n::tr("Original source is unavailable or changed. Choose a matching source to reconnect."));
            ui.collapsing(crate::i18n::tr("Details"), |ui| {
                ui.add(egui::Label::new(error).selectable(true).wrap());
            });
        }
        let mut requested_page = false;
        ui.horizontal_wrapped(|ui| {
            if self.busy && self.preview.control.is_some() && ui.small_button("Cancel preview / 미리보기 취소").clicked()
                && let Some(control) = &self.preview.control {
                control.cancel();
            }
            let pdf = self.preview.content.as_ref().is_some_and(|p| p.pdf_pages.is_some() || p.pdf_page.is_some());
            if pdf {
                self.preview.pdf_page_input = self.preview.pdf_page_input.max(1);
                if let Some(loaded)=self.preview.content.as_ref().and_then(|p|p.pdf_page) {ui.label(format!("Loaded page {loaded} / 표시 중 페이지 {loaded}"));}
                ui.label("PDF page / PDF 페이지");
                ui.add(egui::DragValue::new(&mut self.preview.pdf_page_input).range(1..=u32::MAX).speed(1.0));
                if let Some(pages) = self.preview.content.as_ref().and_then(|p| p.pdf_pages) { ui.label(format!("/ {pages} (declared / 선언값)")); }
                requested_page = ui.add_enabled(!self.busy && self.preview.verified_path.is_some(), egui::Button::new("Load page / 페이지 불러오기")).clicked();
            }
            if ui
                .add_enabled(
                    !self.busy,
                    crate::components::button(crate::i18n::tr("Choose matching source")),
                )
                .clicked()
            {
                self.picker = Some(crate::files::Picker::new(crate::files::Purpose::Preview));
            }
            ui.checkbox(&mut self.preview.hex, crate::i18n::tr("Hex"));
            self.preview.zoom = self.preview.zoom.clamp(0.1, 8.0);
            if ui.small_button("−").clicked() {
                self.preview.zoom = (self.preview.zoom / 1.25).max(0.1);
            }
            if ui.small_button("+").clicked() {
                self.preview.zoom = (self.preview.zoom * 1.25).min(8.0);
            }
            if ui.small_button(crate::i18n::tr("Fit")).clicked() {
                self.preview.zoom = 1.0;
            }
            ui.add(
                egui::DragValue::new(&mut self.preview.zoom)
                    .range(0.1..=8.0)
                    .speed(0.1)
                    .suffix("×"),
            );
            ui.label(crate::i18n::tr(
                "PDF: selected page, 1 GiB source · 64 KiB hex · 32 KiB text · other sources: 64 MiB",
            ));
        });
        if requested_page && let Some(path) = self.preview.verified_path.clone() {
            self.load_preview(ui.ctx(), path);
        }
        ui.add(
            egui::TextEdit::singleline(&mut self.preview.find)
                .hint_text(crate::i18n::tr("Find in text or hex preview"))
                .char_limit(256),
        );
        if let Some(content) = &self.preview.content {
            for note in &content.notices {
                ui.small(crate::i18n::bilingual(note));
            }
            if !content.pdf_runs.is_empty() {
                ui.collapsing(
                    "PDF code and mapping evidence / PDF 원시코드·매핑 근거",
                    |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(180.0)
                            .show(ui, |ui| {
                                for run in &content.pdf_runs {
                                    ui.monospace(format!(
                                        "{} · {}",
                                        run.namespace, run.mapping_status
                                    ));
                                    ui.add(
                                        egui::Label::new(format!(
                                            "{} · {} · {} · {}",
                                            run.page_object,
                                            run.content_object,
                                            run.font_object,
                                            run.cmap_object
                                        ))
                                        .selectable(true)
                                        .wrap(),
                                    );
                                    let codes: String = run.raw_codes_hex.chars().take(2048).collect();
                                    let text: String = run.text.chars().take(2048).collect();
                                    ui.add(egui::Label::new(format!("<{codes}> → {text}")).selectable(true).wrap());
                                    if codes.len() < run.raw_codes_hex.len() || text.len() < run.text.len() { ui.small("Displayed evidence truncated; full bounded values remain in JSON / 표시 근거를 줄였습니다. 전체 제한값은 JSON에 보존됩니다."); }
                                }
                            });
                    },
                );
            }
            if self.preview.texture.is_none() && !content.rgb.is_empty() {
                self.preview.texture = Some(ui.ctx().load_texture(
                    format!("preview-{id}"),
                    egui::ColorImage::from_rgb([content.width, content.height], &content.rgb),
                    egui::TextureOptions::LINEAR,
                ));
            }
            egui::ScrollArea::both()
                .id_salt("record-preview")
                .max_height(260.0)
                .show(ui, |ui| {
                    if self.preview.hex {
                        let needle = self.preview.find.to_lowercase();
                        let lines: Vec<_> = content
                            .hex
                            .iter()
                            .filter(|line| {
                                needle.is_empty() || line.to_lowercase().contains(&needle)
                            })
                            .collect();
                        egui::ScrollArea::vertical().id_salt("hex-lines").show_rows(
                            ui,
                            18.0,
                            lines.len(),
                            |ui, range| {
                                for &line in &lines[range] {
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(line).monospace())
                                            .selectable(true),
                                    );
                                }
                            },
                        );
                    } else {
                        if let Some(texture) = &self.preview.texture {
                            ui.add(
                                egui::Image::new(texture).fit_to_exact_size(
                                    egui::vec2(content.width as f32, content.height as f32)
                                        * (720.0 / content.width as f32)
                                            .min(400.0 / content.height as f32)
                                            .min(1.0)
                                        * self.preview.zoom,
                                ),
                            );
                        }
                        if !content.text.is_empty() {
                            let needle = self.preview.find.to_lowercase();
                            let lines: Vec<_> = content
                                .text
                                .lines()
                                .enumerate()
                                .filter(|(_, line)| {
                                    needle.is_empty() || line.to_lowercase().contains(&needle)
                                })
                                .collect();
                            egui::ScrollArea::vertical()
                                .id_salt("text-lines")
                                .show_rows(ui, 20.0, lines.len(), |ui, range| {
                                    for &(line, text) in &lines[range] {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(format!(
                                                    "{:04}  {text}",
                                                    line + 1
                                                ))
                                                .monospace(),
                                            )
                                            .selectable(true),
                                        );
                                    }
                                });
                        }
                        if content.text.is_empty() && self.preview.texture.is_none() {
                            ui.label(crate::i18n::tr(
                                "Text/image decoder unavailable. Switch to Hex.",
                            ));
                        }
                    }
                });
        } else {
            ui.label(crate::i18n::tr("Select the original or an independently extracted member. Size and SHA-256 must match."));
        }
    }
}
