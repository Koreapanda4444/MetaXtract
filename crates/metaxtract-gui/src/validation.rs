//! Explicit opt-in native GUI workflow verification used by the package verifier.
use crate::{
    desktop::{Desktop, Tab},
    workflows::Field,
};
use eframe::egui;
use std::{
    io::{self, Write},
    path::PathBuf,
    time::{Duration, Instant},
};
pub struct Validation {
    directory: PathBuf,
    step: u8,
    started: Instant,
    original: Vec<u8>,
    csv_preview: Option<serde_json::Value>,
    csv_verified: bool,
    advanced: Option<crate::advanced_acceptance::AdvancedAcceptance>,
}
impl Validation {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            step: 0,
            started: Instant::now(),
            original: vec![],
            csv_preview: None,
            csv_verified: false,
            advanced: None,
        }
    }
}
impl Desktop {
    pub(crate) fn poll_validation(&mut self, ctx: &egui::Context) {
        let Some(mut validation) = self.validation.take() else {
            return;
        };
        ctx.request_repaint_after(Duration::from_millis(25));
        let outcome = (|| -> io::Result<bool> {
            if validation.started.elapsed() > Duration::from_secs(180) {
                return Err(io::Error::other(format!(
                    "Desktop workflow timed out at step {}: {}",
                    validation.step, self.status
                )));
            }
            if validation.step < 16
                && (self.busy || self.scan.running() || !self.scan.queue.is_empty())
            {
                return Ok(false);
            }
            match validation.step {
                0 => {
                    validation.original =
                        std::fs::read(validation.directory.join("validation.png"))?;
                    self.quick_analysis(ctx, validation.directory.join("validation.png"));
                }
                1 => {
                    if self
                        .scan
                        .outcome
                        .as_ref()
                        .is_none_or(|out| out.summary.completed != 1 || out.summary.failed != 0)
                    {
                        return Err(io::Error::other(format!(
                            "Native desktop scan failed: {}",
                            self.status
                        )));
                    }
                    let scan = self
                        .active_scan
                        .as_deref()
                        .ok_or_else(|| io::Error::other("Scan not selected"))?;
                    let query = metaxtract_app::storage::SearchQuery::new(
                        scan,
                        metaxtract_app::storage::SearchExpression::Predicate(
                            metaxtract_app::storage::SearchPredicate {
                                field: metaxtract_app::storage::SearchField::Mime,
                                operator: metaxtract_app::storage::SearchOperator::Equal,
                                value: "image/png".into(),
                            },
                        ),
                    );
                    self.apply_search(query);
                }
                2 => {
                    if self.records.refresh {
                        return Ok(false);
                    }
                    let id = self
                        .records
                        .headers
                        .first()
                        .ok_or_else(|| io::Error::other("Desktop search returned no PNG"))?
                        .id;
                    if self.records.total != 1 {
                        return Err(io::Error::other("Desktop filter count differs"));
                    }
                    self.focus_record(ctx, id);
                }
                3 => {
                    if self.records.focused.is_none() {
                        return Err(io::Error::other(
                            "Inspector did not load the focused record",
                        ));
                    }
                    self.tab = Tab::Analysis;
                    self.request_analysis(ctx);
                }
                4 => {
                    if self.analysis.scoped.running() {
                        return Ok(false);
                    }
                    if self.analysis.scoped.complete_count() != Some(1) {
                        return Err(io::Error::other("Desktop analysis snapshot differs"));
                    }
                    self.tab = Tab::Workflows;
                    self.workflows.select_action(0);
                    self.workflows.format = 1;
                    self.workflows.scope = 1;
                    self.workflows.redact = false;
                    self.workflows.csv.enabled = true;
                    self.workflows.csv.columns = Default::default();
                    self.workflows.csv.columns.columns.push(
                        metaxtract_app::analysis::export::CsvColumn {
                            label: "absent claim".into(),
                            source: metaxtract_app::analysis::export::CsvColumnSource::Claim {
                                key: "fixture.unavailable".into(),
                            },
                            representation: Default::default(),
                        },
                    );
                    metaxtract_app::workflows::write_json(
                        &validation.directory.join("validation-csv-columns.json"),
                        &self.workflows.csv.columns,
                    )?;
                    self.preview_csv_columns(ctx);
                }
                5..=8 => {
                    if validation.step == 5 {
                        let preview = self.current_csv_preview().ok_or_else(|| {
                            io::Error::other("Configured CSV GUI preview did not complete")
                        })?;
                        if preview.rows.len() != 1
                            || preview.more
                            || preview.rows[0].last().is_none_or(|c| {
                                c.state != metaxtract_app::analysis::export::CsvValueState::Missing
                            })
                        {
                            return Err(io::Error::other(
                                "Configured CSV GUI preview values or states differ",
                            ));
                        }
                        validation.csv_preview =
                            Some(serde_json::to_value(preview).map_err(io::Error::other)?);
                        let columns = self.workflows.csv.columns.clone();
                        self.workflows.preset_name = "Installed configured CSV acceptance".into();
                        self.save_workflow_preset()?;
                        let reopened = crate::settings::Settings::load();
                        let preset = reopened
                            .presets
                            .into_iter()
                            .find(|p| p.name == "Installed configured CSV acceptance")
                            .ok_or_else(|| {
                                io::Error::other("Configured CSV desktop preset was not saved")
                            })?;
                        self.workflows.csv.enabled = false;
                        self.workflows.csv.columns = Default::default();
                        self.apply_preset(preset)?;
                        if !self.workflows.csv.enabled || self.workflows.csv.columns != columns {
                            return Err(io::Error::other(
                                "Configured CSV desktop preset changed when reopened",
                            ));
                        }
                    }
                    if validation.step == 6 {
                        let case = self
                            .case
                            .as_ref()
                            .ok_or_else(|| io::Error::other("Configured CSV case disappeared"))?;
                        let request = metaxtract_app::csv_export::CsvExportRequest::new(
                            case,
                            self.active_query(false)?,
                            self.workflows.csv.columns.clone(),
                        )?;
                        let reference = validation.directory.join("validation-csv-reference.csv");
                        metaxtract_app::csv_export::create(case, &request, &reference)?;
                        if std::fs::read(&reference)?
                            != std::fs::read(validation.directory.join("validation.csv"))?
                        {
                            return Err(io::Error::other(
                                "Configured CSV GUI output differs from shared app/CLI export",
                            ));
                        }
                        metaxtract_app::workflows::write_json(
                            &validation.directory.join("validation-csv-preview.json"),
                            validation.csv_preview.as_ref().ok_or_else(|| {
                                io::Error::other("Configured CSV preview evidence disappeared")
                            })?,
                        )?;
                        validation.csv_verified = true;
                    }
                    if validation.step > 5 {
                        let previous = [
                            "validation.csv",
                            "validation.jsonl",
                            "validation.html",
                            "validation.json",
                        ][usize::from(validation.step - 6)];
                        if !validation.directory.join(previous).is_file() {
                            return Err(io::Error::other(format!(
                                "Export missing: {previous}: {}",
                                self.status
                            )));
                        }
                    }
                    let n = usize::from(validation.step - 5);
                    self.workflows.select_action(if n < 2 { 0 } else { 2 });
                    self.workflows.format = if n == 0 || n == 3 { 1 } else { 0 };
                    self.workflows.scope = 1;
                    self.workflow_path(
                        Field::Output,
                        validation.directory.join(
                            [
                                "validation.csv",
                                "validation.jsonl",
                                "validation.html",
                                "validation.json",
                            ][n],
                        ),
                    );
                    self.run_workflow(ctx);
                }
                9 => {
                    if !validation.directory.join("validation.json").is_file() {
                        return Err(io::Error::other("JSON report missing"));
                    }
                    self.workflows.select_action(18);
                    self.workflow_path(Field::Input, validation.directory.join("validation.png"));
                    self.workflow_path(Field::Output, validation.directory.join("sanitized.png"));
                    self.run_workflow(ctx);
                }
                10 => {
                    let receipt = self.workflows.result.as_ref().ok_or_else(|| {
                        io::Error::other(format!("Sanitized copy failed: {}", self.status))
                    })?;
                    if receipt["original_unchanged"] != true
                        || receipt["verification"]["after_observations"]
                            .as_u64()
                            .unwrap_or(0)
                            == 0
                    {
                        return Err(io::Error::other(
                            "Sanitized copy verification was not displayed",
                        ));
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                }
                11 => {
                    let image = ctx.input(|input| {
                        input.events.iter().find_map(|event| {
                            if let egui::Event::Screenshot { image, .. } = event {
                                Some(image.clone())
                            } else {
                                None
                            }
                        })
                    });
                    let Some(image) = image else {
                        return Ok(false);
                    };
                    if image.size[0] < 640
                        || image.size[1] < 480
                        || image
                            .pixels
                            .iter()
                            .map(|pixel| pixel.to_array())
                            .collect::<std::collections::HashSet<_>>()
                            .len()
                            < 32
                    {
                        return Err(io::Error::other(
                            "Desktop rendered an empty or undersized frame",
                        ));
                    }
                    let mut output = std::io::BufWriter::new(std::fs::File::create(
                        validation.directory.join("desktop-frame.ppm"),
                    )?);
                    write!(output, "P6\n{} {}\n255\n", image.size[0], image.size[1])?;
                    for pixel in &image.pixels {
                        output.write_all(&[pixel.r(), pixel.g(), pixel.b()])?;
                    }
                    output.flush()?;
                    self.scan.next_baseline = self.active_scan.clone();
                    self.start_scan(ctx, validation.directory.join("validation.png"), None);
                }
                12 => {
                    let delta = self
                        .scan
                        .outcome
                        .as_ref()
                        .and_then(|outcome| outcome.incremental.as_ref())
                        .ok_or_else(|| {
                            io::Error::other(format!(
                                "Desktop incremental rescan failed: {}",
                                self.status
                            ))
                        })?;
                    if delta.unchanged != 1 || delta.cache_hits != 1 {
                        return Err(io::Error::other(
                            "Desktop rescan failed to reuse verified metadata",
                        ));
                    }
                    let root = validation.directory.join("watched");
                    std::fs::create_dir(&root)?;
                    std::fs::copy(
                        validation.directory.join("validation.png"),
                        root.join("source.png"),
                    )?;
                    let case = self
                        .case
                        .as_ref()
                        .ok_or_else(|| io::Error::other("Desktop case was lost"))?;
                    self.scan.held = true;
                    self.scan.watch = Some(crate::watch::WatchUi::start(
                        root,
                        case.path().into(),
                        false,
                        ctx.clone(),
                    )?);
                }
                13 => {
                    let watch = self.scan.watch.as_mut().ok_or_else(|| {
                        io::Error::other(format!("Desktop monitor failed: {}", self.status))
                    })?;
                    if !watch.coverage_complete {
                        return Ok(false);
                    }
                    watch.pending = false;
                    watch.toggle_pause();
                }
                14 => {
                    let watch = self
                        .scan
                        .watch
                        .as_mut()
                        .ok_or_else(|| io::Error::other("Desktop monitor disappeared"))?;
                    if !watch.paused {
                        return Err(io::Error::other("Desktop monitor did not pause"));
                    }
                    watch.toggle_pause();
                }
                15 => {
                    let watch = self
                        .scan
                        .watch
                        .as_ref()
                        .ok_or_else(|| io::Error::other("Desktop monitor disappeared"))?;
                    if watch.paused || !watch.pending {
                        return Ok(false);
                    }
                    self.scan.watch = None;
                    self.scan.held = false;
                }
                _ => {
                    if !validation.directory.join("validation.json").is_file() {
                        return Err(io::Error::other(format!(
                            "JSON report missing: {}",
                            self.status
                        )));
                    }
                    if std::fs::read(validation.directory.join("validation.png"))?
                        != validation.original
                    {
                        return Err(io::Error::other(
                            "Desktop workflows changed source evidence",
                        ));
                    }
                    let advanced = validation.advanced.get_or_insert_with(|| {
                        crate::advanced_acceptance::AdvancedAcceptance::new(
                            validation.directory.clone(),
                        )
                    });
                    return advanced.poll(self, ctx);
                }
            }
            validation.step += 1;
            Ok(false)
        })();
        match outcome {
            Ok(false) => self.validation = Some(validation),
            mut result => {
                let advanced = validation
                    .advanced
                    .as_ref()
                    .map(crate::advanced_acceptance::AdvancedAcceptance::receipt);
                if let Some(receipt) = &advanced
                    && let Err(error) = metaxtract_app::workflows::write_json(
                        &validation.directory.join("desktop-advanced.json"),
                        receipt,
                    )
                {
                    eprintln!("Advanced desktop verification report: {error}");
                    result = Err(error);
                }
                let value = match result {
                    Ok(true) => {
                        serde_json::json!({"ok":true,"open_scan_search_inspect_analyze_export":true,"source_preserved":true,"sanitized_copy":true,"configured_csv_preview_preset_export":validation.csv_verified,"incremental_rescan":true,"monitor_start_pause_resume_stop":true,"rendered_frame":"desktop-frame.ppm","acceptance_mode":"automated_native_gui; not manual usability review","advanced_acceptance":advanced})
                    }
                    Err(e) => {
                        serde_json::json!({"ok":false,"error":e.to_string(),"advanced_acceptance":advanced})
                    }
                    _ => unreachable!(),
                };
                if let Err(e) = metaxtract_app::workflows::write_json(
                    &validation.directory.join("desktop-workflows.json"),
                    &value,
                ) {
                    eprintln!("Desktop verification report: {e}");
                }
                self.session_ui.discard_once = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
}
