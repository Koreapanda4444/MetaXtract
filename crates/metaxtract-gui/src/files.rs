use eframe::egui;
use std::{io, path::PathBuf, sync::mpsc};
#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    Open,
    New,
    Copy,
    SaveSession,
    Source,
    AnalysisContent,
    Quick,
    Csv,
    Jsonl,
    Preview,
    PdfTrustRoots,
    C2pa(crate::c2pa::C2paField),
    Batch(crate::batch_host::BatchPicker),
    GeoJson,
    Kml,
    Workflow(crate::workflows::Field),
}
pub struct Picker {
    context: Option<(u64, Option<String>, usize)>,
    suggested: Option<String>,
    pub purpose: Purpose,
    result: Option<mpsc::Receiver<io::Result<Vec<PathBuf>>>>,
    error: Option<String>,
}
impl Picker {
    pub fn new(purpose: Purpose) -> Self {
        Self {
            context: None,
            suggested: None,
            purpose,
            result: None,
            error: None,
        }
    }
    pub fn matches_context(&mut self, value: (u64, Option<String>, usize)) -> bool {
        if let Some(context) = &self.context {
            context == &value
        } else {
            self.context = Some(value);
            true
        }
    }
    pub fn suggested(mut self, name: &str) -> Self {
        self.suggested = Some(name.into());
        self
    }
    fn launch(&mut self, ctx: &egui::Context, folder: bool) {
        let (sender, receiver) = mpsc::sync_channel(1);
        let purpose = self.purpose;
        let suggested = self.suggested.clone();
        let title = crate::i18n::tr("Choose path").to_owned();
        let context = ctx.clone();
        let task = std::thread::Builder::new()
            .name("metaxtract-file-dialog".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(move || {
                    let dialog = rfd::FileDialog::new().set_title(title);
                    let dialog = if let Some(name) = suggested {
                        dialog.set_file_name(name)
                    } else {
                        dialog
                    };
                    if folder {
                        dialog.pick_folder().into_iter().collect()
                    } else {
                        match purpose {
                            Purpose::New | Purpose::Copy | Purpose::SaveSession => dialog
                                .add_filter("MetaXtract", &["mxcase"])
                                .set_file_name("analysis.mxcase")
                                .save_file(),
                            Purpose::Csv => dialog
                                .add_filter("CSV", &["csv"])
                                .set_file_name("metadata.csv")
                                .save_file(),
                            Purpose::Jsonl => dialog
                                .add_filter("JSONL", &["jsonl"])
                                .set_file_name("metadata.jsonl")
                                .save_file(),
                            Purpose::GeoJson => {
                                dialog.add_filter("GeoJSON", &["geojson"]).save_file()
                            }
                            Purpose::Kml => dialog.add_filter("KML", &["kml"]).save_file(),
                            Purpose::Workflow(
                                crate::workflows::Field::Output | crate::workflows::Field::Receipt,
                            ) => dialog.save_file(),
                            Purpose::Source
                            | Purpose::Quick
                            | Purpose::Batch(crate::batch_host::BatchPicker::Files) => {
                                return dialog.pick_files().unwrap_or_default();
                            }
                            _ => dialog.pick_file(),
                        }
                        .into_iter()
                        .collect()
                    }
                })
                .map_err(|_| io::Error::other("Native dialog failed"));
                let _ = sender.send(result);
                context.request_repaint();
            });
        match task {
            Ok(_) => self.result = Some(receiver),
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    pub fn show(&mut self, ctx: &egui::Context) -> (bool, Vec<PathBuf>) {
        if let Some(receiver) = &self.result {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
            match receiver.try_recv() {
                Ok(Ok(path)) => return (false, path),
                Ok(Err(error)) => {
                    self.error = Some(error.to_string());
                    self.result = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("Native dialog disconnected".into());
                    self.result = None;
                }
                Err(mpsc::TryRecvError::Empty) => return (true, vec![]),
            }
        }
        let mut open = true;
        let mut choose = None;
        if matches!(
            self.purpose,
            Purpose::Source
                | Purpose::Quick
                | Purpose::AnalysisContent
                | Purpose::Batch(crate::batch_host::BatchPicker::SearchRoot)
        ) || self.error.is_some()
        {
            crate::components::modal(crate::i18n::tr("Choose path"))
                .open(&mut open)
                .show(ctx, |ui| {
                    if let Some(error) = &self.error {
                        ui.colored_label(egui::Color32::LIGHT_RED, error);
                    }
                    if ui.button(crate::i18n::tr("Choose file")).clicked() {
                        choose = Some(false);
                    }
                    if ui.button(crate::i18n::tr("Choose folder")).clicked() {
                        choose = Some(true);
                    }
                });
        } else {
            choose = Some(matches!(
                self.purpose,
                Purpose::Batch(
                    crate::batch_host::BatchPicker::Folder
                        | crate::batch_host::BatchPicker::Output
                        | crate::batch_host::BatchPicker::Job
                )
            ));
        }
        if let Some(folder) = choose {
            self.error = None;
            self.launch(ctx, folder);
        }
        (open, vec![])
    }
}
