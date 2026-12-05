//! Opt-in installed-application acceptance. Shared desktop handlers do the work;
//! observations and rendered frames are recorded separately from manual testing.
use crate::{
    batch_host::BatchPicker,
    batch_sanitize::BatchAction,
    c2pa::C2paField,
    desktop::{Desktop, Tab},
    files::Purpose,
    workflows::Field,
};
use eframe::egui;
use metaxtract_app::{
    self as app,
    schema::*,
    storage::{SearchExpression, SearchQuery},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::PathBuf,
};

const RELATIONSHIP_RECORDS: u64 = 256;
const BATCH_FILES: usize = 10;
pub(crate) struct AdvancedAcceptance {
    directory: PathBuf,
    step: u8,
    checks: BTreeMap<String, Value>,
    frames: Vec<String>,
    fixture_manifest: Vec<u8>,
    fixture_asset: Vec<u8>,
    fixture_pdf: Vec<u8>,
    expected: Value,
    cancellation: Option<Value>,
    batch_directory: Option<PathBuf>,
    painted_labels: BTreeMap<String, Vec<String>>,
    complete: bool,
}
fn error(message: &str) -> io::Error {
    io::Error::other(message)
}
fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(error(message))
    }
}
fn decode(value: &str) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut carry = 0u32;
    let mut bits = 0;
    for byte in value.bytes() {
        let n = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return Err(error("Invalid bundled acceptance fixture base64")),
        };
        carry = (carry << 6) | n;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((carry >> bits) as u8);
            carry &= (1 << bits) - 1;
        }
    }
    Ok(out)
}
fn two_page_pdf() -> Vec<u8> {
    let cmap=b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def /CMapName /Acceptance def /CMapType 2 def 1 begincodespacerange <0000> <ffff> endcodespacerange 4 beginbfchar <0001> <d55c> <0002> <ae00> <0003> <ccab> <0004> <cabd> endbfchar endcmap CMapName currentdict /CMap defineresource pop end end";
    fn stream(bytes: &[u8]) -> Vec<u8> {
        let mut out = format!("<< /Length {} >>\nstream\n", bytes.len()).into_bytes();
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\nendstream");
        out
    }
    let objects=vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 2 /Kids [4 0 R 5 0 R] /MediaBox [0 0 300 400] /Resources << /Font << /F1 3 0 R >> >> >>".to_vec(),
        b"<< /Type /Font /Subtype /Type0 /BaseFont /AcceptanceKoreanMapping /Encoding /Identity-H /DescendantFonts [9 0 R] /ToUnicode 8 0 R >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 7 0 R >>".to_vec(),
        stream(b"BT /F1 16 Tf 20 100 Td <00030004> Tj ET"),
        stream(b"BT /F1 16 Tf 20 100 Td <00010002> Tj ET"),
        stream(cmap),
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /AcceptanceKoreanMapping /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>".to_vec(),
    ];
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = vec![0];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        out.extend_from_slice(object);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for offset in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    out
}
impl AdvancedAcceptance {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            step: 0,
            checks: BTreeMap::new(),
            frames: vec![],
            fixture_manifest: vec![],
            fixture_asset: vec![],
            fixture_pdf: vec![],
            expected: Value::Null,
            cancellation: None,
            batch_directory: None,
            painted_labels: BTreeMap::new(),
            complete: false,
        }
    }
    pub(crate) fn receipt(&self) -> Value {
        json!({"schema":"metaxtract.native-gui-advanced-acceptance.v1","complete":self.complete,"step":self.step,"checks":self.checks,"rendered_frames":self.frames,"painted_label_evidence":self.painted_labels,"interaction":"Installed native GUI; shared selection/action/background handlers; real case and file outputs. No automated pixel clicks, manual native-dialog review, visual glyph-shape verification, or manual usability claim.","fixture_origin":"Self-generated two-page PDF with independently declared ToUnicode mapping, project-generated ephemeral-key C2PA store, and copies of the existing package-verifier PNG; no customer data or runtime external tools.","not_executed_here":["manual accessibility/usability","PDF visual glyph-shape correctness","10k relationship benchmark (separate scale acceptance)","other OS results until their installed package verification runs"]})
    }
    fn request_frame(
        &mut self,
        ctx: &egui::Context,
        name: &str,
        required: &[&[&str]],
    ) -> io::Result<()> {
        fn text(shape: &egui::Shape, out: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        text(shape, out);
                    }
                }
                _ => {}
            }
        }
        let mut layers = ctx.memory(|memory| memory.layer_ids().collect::<Vec<_>>());
        layers.push(egui::LayerId::background());
        let painted = ctx.graphics(|graphics| {
            let mut out = Vec::new();
            for layer in layers {
                if let Some(list) = graphics.get(layer) {
                    for shape in list.all_entries() {
                        if shape
                            .clip_rect
                            .intersects(shape.shape.visual_bounding_rect())
                        {
                            text(&shape.shape, &mut out);
                        }
                    }
                }
            }
            out
        });
        let mut evidence = Vec::new();
        for alternatives in required {
            let found = painted
                .iter()
                .find(|text| alternatives.iter().any(|needle| text.contains(needle)))
                .ok_or_else(|| {
                    error(&format!(
                        "Advanced GUI did not paint the required state for {name}: {alternatives:?}"
                    ))
                })?;
            evidence.push(found.clone());
        }
        self.painted_labels.insert(name.into(), evidence);
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        Ok(())
    }
    fn capture(&mut self, ctx: &egui::Context, name: &str) -> io::Result<bool> {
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
        require(
            image.size[0] >= 640 && image.size[1] >= 480,
            "Advanced GUI frame was undersized",
        )?;
        let mut colors = BTreeSet::new();
        for pixel in &image.pixels {
            colors.insert(pixel.to_array());
            if colors.len() >= 32 {
                break;
            }
        }
        require(colors.len() >= 32, "Advanced GUI rendered an empty frame")?;
        let mut file = io::BufWriter::new(std::fs::File::create(self.directory.join(name))?);
        write!(file, "P6\n{} {}\n255\n", image.size[0], image.size[1])?;
        for pixel in &image.pixels {
            file.write_all(&[pixel.r(), pixel.g(), pixel.b()])?;
        }
        file.flush()?;
        self.frames.push(name.into());
        Ok(true)
    }
    fn run_batch(app: &mut Desktop, ctx: &egui::Context) -> io::Result<()> {
        let action = app
            .workflows
            .batch
            .run_action(false)
            .ok_or_else(|| error("Batch UI did not offer its loaded job for resume"))?;
        app.dispatch_batch_action(ctx, action);
        Ok(())
    }
    fn report(&self, app: &mut Desktop, ctx: &egui::Context, html: bool) -> io::Result<()> {
        let mut profile = app::analysis::redaction::RedactionProfile::privacy();
        profile.hide_paths = true;
        app.workflows.select_action(2);
        app.workflows.format = if html { 0 } else { 1 };
        app.workflows.scope = 0;
        app.workflows.selected = false;
        app.workflows.redact = true;
        app.workflows.profile = serde_json::to_string(&profile).map_err(io::Error::other)?;
        app.workflow_path(
            Field::Output,
            self.directory.join(if html {
                "advanced-report.html"
            } else {
                "advanced-report.json"
            }),
        );
        app.tab = Tab::Workflows;
        app.run_workflow(ctx);
        Ok(())
    }
    fn assert_states(&self, value: &Value) -> io::Result<()> {
        for field in [
            "signature_integrity",
            "assertion_integrity",
            "content_binding",
        ] {
            require(
                value[field] == self.expected[field],
                &format!("Advanced C2PA state differs for {field}"),
            )?;
        }
        require(
            value["certificate_trust"] == "unknown_no_C2PA_trust_policy",
            "An unselected C2PA trust policy became trusted",
        )
    }
    pub(crate) fn poll(&mut self, app: &mut Desktop, ctx: &egui::Context) -> io::Result<bool> {
        if self.complete {
            return Ok(true);
        }
        // Processing cancellation observes real channel events while the task is busy.
        if self.step == 14 {
            app.workflows.batch.drain_events();
            if app
                .workflows
                .batch
                .last_event
                .as_ref()
                .is_some_and(|event| {
                    matches!(event.kind.as_str(), "file_started" | "file_finished")
                })
            {
                app.workflows.batch.cancel_active();
                self.step = 15;
                return Ok(false);
            }
            require(
                app.busy,
                "Batch completed before a processing-cancellation checkpoint was observed",
            )?;
            return Ok(false);
        }
        if app.busy || app.scan.running() || !app.scan.queue.is_empty() {
            return Ok(false);
        }
        match self.step {
            0 => {
                app.settings.workspace.show_inspector = true;
                app.settings.workspace.inspector_width = 480.0;
                let fixture: Value = serde_json::from_str(include_str!(
                    "../../../conformance/corpus/gui-c2pa-standalone.json"
                ))
                .map_err(io::Error::other)?;
                self.fixture_manifest = decode(
                    fixture["base64"]
                        .as_str()
                        .ok_or_else(|| error("C2PA acceptance store missing"))?,
                )?;
                self.fixture_asset = decode(
                    fixture["external_asset_base64"]
                        .as_str()
                        .ok_or_else(|| error("C2PA acceptance asset missing"))?,
                )?;
                self.expected = fixture["expected"].clone();
                self.fixture_pdf = two_page_pdf();
                std::fs::write(
                    self.directory.join("acceptance-credentials-secret.c2pa"),
                    &self.fixture_manifest,
                )?;
                std::fs::write(
                    self.directory.join("acceptance-original-secret.bin"),
                    &self.fixture_asset,
                )?;
                std::fs::write(
                    self.directory.join("acceptance-two-pages.pdf"),
                    &self.fixture_pdf,
                )?;
                app.start_scan(ctx, self.directory.join("acceptance-two-pages.pdf"), None);
            }
            1 => {
                require(
                    app.scan
                        .outcome
                        .as_ref()
                        .is_some_and(|out| out.summary.completed == 1 && out.summary.failed == 0),
                    "Advanced PDF desktop scan failed",
                )?;
                let scan = app
                    .active_scan
                    .clone()
                    .ok_or_else(|| error("Advanced PDF scan was not selected"))?;
                app.tab = Tab::Records;
                app.apply_search(SearchQuery::new(scan, SearchExpression::All(vec![])));
            }
            2 => {
                if app.records.refresh {
                    return Ok(false);
                }
                require(
                    app.records.total == 1,
                    "Advanced PDF selection count differs",
                )?;
                let id = app
                    .records
                    .headers
                    .first()
                    .ok_or_else(|| error("Advanced PDF record missing"))?
                    .id;
                app.focus_record(ctx, id);
                app.inspect.tab = crate::inspectors::InspectorTab::Preview;
            }
            3 => {
                require(
                    app.records.focused.is_some(),
                    "Advanced PDF inspector did not load",
                )?;
                app.inspect.tab = crate::inspectors::InspectorTab::Preview;
                app.preview.pdf_page_input = 2;
                app.load_preview(ctx, self.directory.join("acceptance-two-pages.pdf"));
            }
            4 => {
                let preview = app
                    .preview
                    .content
                    .as_ref()
                    .ok_or_else(|| error("Page-two preview was not loaded"))?;
                require(
                    preview.verified && preview.pdf_page == Some(2) && preview.pdf_pages == Some(2),
                    "Advanced PDF page selection/identity differs",
                )?;
                require(
                    preview.text.contains("한글") && !preview.text.contains("첫쪽"),
                    "Page-two ToUnicode Hangul mapping differs or includes page one",
                )?;
                require(
                    preview.pdf_runs.iter().any(|run| {
                        run.mapping_status == "verified_tounicode_utf16be"
                            && run.text.contains("한글")
                    }),
                    "Preview lacked raw-linked verified ToUnicode evidence",
                )?;
                require(
                    app.preview.control.is_none(),
                    "Completed PDF preview retained a live control",
                )?;
                for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                    require(
                        ctx.fonts(|fonts| {
                            fonts.has_glyphs(&egui::FontId::new(14.0, family), "한글한국어가힣")
                        }),
                        "Installed desktop lacks Korean display glyphs",
                    )?;
                }
                self.request_frame(
                    ctx,
                    "desktop-advanced-pdf-page2.ppm",
                    &[&["Loaded page 2"], &["한글"]],
                )?;
            }
            5 => {
                if !self.capture(ctx, "desktop-advanced-pdf-page2.ppm")? {
                    return Ok(false);
                }
                app.preview.pdf_page_input = 1;
                app.load_preview(ctx, self.directory.join("acceptance-two-pages.pdf"));
                app.preview
                    .control
                    .as_ref()
                    .ok_or_else(|| error("PDF preview cancellation control missing"))?
                    .cancel();
            }
            6 => {
                require(
                    app.preview.control.is_none(),
                    "Cancelled PDF preview did not clean up its control",
                )?;
                let reason = app.preview.source_error.as_deref().unwrap_or("");
                require(
                    reason.to_ascii_lowercase().contains("cancel"),
                    "PDF cancellation was not observed by the shared preview handler",
                )?;
                require(
                    app.preview
                        .content
                        .as_ref()
                        .is_some_and(|preview| preview.pdf_page == Some(2)),
                    "Cancelled request replaced the previously verified PDF page",
                )?;
                self.checks.insert("pdf_page_preview".into(),json!({"status":"passed","source":"self-generated 2-page PDF","observed_page":2,"declared_pages":2,"mapped_text":"한글","mapping_status":"verified_tounicode_utf16be","display_glyph_coverage":true,"glyph_probe":"한글한국어가힣; proportional and monospace","cancelled_request_page":1,"cancel_reason":reason,"control_cleaned":true,"frame":"desktop-advanced-pdf-page2.ppm","scope":"Text/code/ToUnicode evidence and actual display glyph availability on selected page; no PDF glyph-shape or full-layout claim"}));
                app.tab = Tab::Analysis;
                app.analysis.view = 8;
                app.chosen(
                    ctx,
                    Purpose::C2pa(C2paField::Manifest),
                    self.directory.join("acceptance-credentials-secret.c2pa"),
                );
                app.chosen(
                    ctx,
                    Purpose::C2pa(C2paField::Original),
                    self.directory.join("acceptance-original-secret.bin"),
                );
                app.start_c2pa_assessment(ctx);
            }
            7 => {
                let snapshot = app
                    .analysis
                    .c2pa
                    .acceptance_snapshot()
                    .ok_or_else(|| error("C2PA GUI assessment was not displayed"))?;
                let reports = snapshot["reports"]
                    .as_array()
                    .ok_or_else(|| error("C2PA GUI report snapshot missing"))?;
                let first = reports
                    .first()
                    .ok_or_else(|| error("C2PA GUI report is empty"))?;
                self.assert_states(first)?;
                require(
                    snapshot["active_control"] == false,
                    "C2PA GUI retained its completed control",
                )?;
                let case = app.case.as_ref().ok_or_else(|| error("C2PA case lost"))?;
                let scan = snapshot["scan_id"]
                    .as_str()
                    .ok_or_else(|| error("C2PA stored scan missing"))?;
                let page = case.search_records(
                    &SearchQuery::new(scan, SearchExpression::All(vec![])),
                    None,
                    128,
                )?;
                let records = page
                    .items
                    .iter()
                    .map(|hit| {
                        case.record(hit.id)?
                            .ok_or_else(|| error("Stored C2PA record disappeared"))
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                let stored = app::analysis::c2pa::extract(&records, Default::default())?;
                require(
                    serde_json::to_value(&stored).map_err(io::Error::other)? == snapshot["reports"],
                    "C2PA GUI and stored canonical projections differ",
                )?;
                require(
                    case.scan_receipt(scan, "application.c2pa.assessment")?
                        .is_some(),
                    "Explicit C2PA association receipt missing",
                )?;
                self.checks.insert("c2pa_association".into(),json!({"status":"passed","selection":"shared explicit manifest/original selection handlers; no automatic association or manual-dialog claim","stored_projection_equal":true,"observed":first,"frame":"desktop-advanced-c2pa.ppm"}));
                self.request_frame(
                    ctx,
                    "desktop-advanced-c2pa.ppm",
                    &[&["C2PA"], &["File binding:", "파일 바인딩:"]],
                )?;
            }
            8 => {
                if !self.capture(ctx, "desktop-advanced-c2pa.ppm")? {
                    return Ok(false);
                }
                self.report(app, ctx, false)?;
            }
            9 => {
                let report: Value =
                    app::workflows::read_json(&self.directory.join("advanced-report.json"))?;
                let serialized = serde_json::to_string(&report).map_err(io::Error::other)?;
                require(
                    !serialized.contains("acceptance-credentials-secret")
                        && !serialized.contains("acceptance-original-secret"),
                    "Advanced JSON report leaked hidden source paths",
                )?;
                let advanced = report["advanced_verification"]
                    .as_array()
                    .ok_or_else(|| error("Advanced JSON report section missing"))?;
                let evidence = advanced
                    .iter()
                    .find(|entry| {
                        entry["c2pa"]
                            .as_array()
                            .is_some_and(|rows| !rows.is_empty())
                    })
                    .ok_or_else(|| error("Advanced JSON C2PA evidence missing"))?;
                require(
                    evidence["redaction_applied"] == true,
                    "Advanced JSON did not apply the selected redaction policy",
                )?;
                let credential = &evidence["c2pa"][0];
                self.assert_states(credential)?;
                require(
                    credential["supporting_observations"]
                        .as_array()
                        .is_some_and(|ids| !ids.is_empty()),
                    "Advanced JSON discarded retained supporting observation IDs",
                )?;
                self.report(app, ctx, true)?;
            }
            10 => {
                let html = std::fs::read_to_string(self.directory.join("advanced-report.html"))?;
                require(
                    html.contains("Advanced verification") && html.contains("C2PA check"),
                    "Advanced HTML tables missing",
                )?;
                require(
                    !html.contains("acceptance-credentials-secret")
                        && !html.contains("acceptance-original-secret"),
                    "Advanced HTML report leaked hidden source paths",
                )?;
                for field in [
                    "signature_integrity",
                    "assertion_integrity",
                    "content_binding",
                ] {
                    require(
                        html.contains(self.expected[field].as_str().unwrap_or("missing")),
                        "Advanced HTML lost an independent C2PA status",
                    )?;
                }
                require(
                    html.contains("unknown_no_C2PA_trust_policy"),
                    "Advanced HTML changed unknown certificate trust",
                )?;
                self.checks.insert("advanced_reports".into(),json!({"status":"passed","artifacts":["advanced-report.json","advanced-report.html"],"same_independent_states":self.expected,"certificate_trust":"unknown_no_C2PA_trust_policy","redaction":"hide_paths; retained evaluator states and supporting observation IDs checked","frame":"desktop-advanced-report.ppm","scope":"Actual shared GUI workflow exports; HTML structure/status checked, no browser-layout claim"}));
                self.request_frame(ctx, "desktop-advanced-report.ppm", &[])?;
            }
            11 => {
                if !self.capture(ctx, "desktop-advanced-report.ppm")? {
                    return Ok(false);
                }
                let inputs = self.directory.join("advanced-batch-inputs");
                let outputs = self.directory.join("advanced-batch-outputs");
                let jobs = self.directory.join("advanced-batch-jobs");
                std::fs::create_dir(&inputs)?;
                std::fs::create_dir(&outputs)?;
                std::fs::create_dir(&jobs)?;
                let mut paths = Vec::new();
                for index in 0..BATCH_FILES {
                    let path = inputs.join(format!("copy-{index:02}.png"));
                    std::fs::copy(self.directory.join("validation.png"), &path)?;
                    paths.push(path);
                }
                app.tab = Tab::Workflows;
                app.workflows.batch_open = true;
                app.batch_selected(ctx, BatchPicker::Files, paths);
                app.batch_selected(ctx, BatchPicker::Output, vec![outputs]);
                app.batch_selected(ctx, BatchPicker::Job, vec![jobs]);
                let action = app
                    .workflows
                    .batch
                    .create_action()
                    .ok_or_else(|| error("Batch GUI did not construct its reviewable job"))?;
                app.dispatch_batch_action(ctx, action);
            }
            12 => {
                let manifest = app
                    .workflows
                    .batch
                    .manifest
                    .as_ref()
                    .ok_or_else(|| error("Batch GUI job was not created"))?;
                require(
                    manifest.summary().pending == BATCH_FILES,
                    "Batch GUI plan did not preserve all pending inputs",
                )?;
                let path = PathBuf::from(&app.workflows.batch.job_directory);
                require(
                    path.join("manifest.json").is_file(),
                    "Batch plan was not persisted",
                )?;
                self.batch_directory = Some(path);
                Self::run_batch(app, ctx)?;
                // Step 14 alone is polled while the real background task is busy.
                self.step = 14;
                return Ok(false);
            }
            15 => {
                let manifest = app
                    .workflows
                    .batch
                    .manifest
                    .as_ref()
                    .ok_or_else(|| error("Cancelled batch GUI manifest missing"))?;
                let summary = manifest.summary();
                require(
                    summary.stopped == Some(app::core::scan::StopReason::Cancelled)
                        && summary.pending + summary.cancelled > 0,
                    "Batch cancellation did not leave persisted resumable work",
                )?;
                require(
                    app.workflows.batch.control.is_none(),
                    "Stopped batch retained an active control",
                )?;
                self.cancellation = Some(serde_json::to_value(summary).map_err(io::Error::other)?);
                self.request_frame(
                    ctx,
                    "desktop-advanced-batch-cancelled.ppm",
                    &[
                        &[
                            "Batch metadata-removal copies",
                            "메타데이터 정제 사본 일괄 생성",
                        ],
                        &["Stopped.", "중단됨."],
                    ],
                )?;
            }
            16 => {
                if !self.capture(ctx, "desktop-advanced-batch-cancelled.ppm")? {
                    return Ok(false);
                }
                Self::run_batch(app, ctx)?;
            }
            17 => {
                let manifest = app
                    .workflows
                    .batch
                    .manifest
                    .as_ref()
                    .ok_or_else(|| error("Resumed batch GUI manifest missing"))?;
                require(
                    manifest.summary().succeeded == BATCH_FILES
                        && manifest.summary().failed == 0
                        && manifest.summary().pending == 0,
                    "Resumed batch did not finish all verified copies",
                )?;
                let path = self
                    .batch_directory
                    .clone()
                    .ok_or_else(|| error("Batch job path missing"))?;
                app.dispatch_batch_action(ctx, BatchAction::Open(path));
            }
            18 => {
                let manifest = app
                    .workflows
                    .batch
                    .manifest
                    .as_ref()
                    .ok_or_else(|| error("Reopened batch GUI manifest missing"))?;
                let summary = manifest.summary();
                require(
                    summary.succeeded == BATCH_FILES && summary.unverified == 0,
                    "Reopened batch did not verify completed receipts",
                )?;
                let directory = self
                    .batch_directory
                    .as_ref()
                    .ok_or_else(|| error("Batch job path missing"))?;
                let saved: Value = app::workflows::read_json(&directory.join("manifest.json"))?;
                require(
                    saved["items"].as_array().is_some_and(|items| {
                        items.len() == BATCH_FILES
                            && items.iter().all(|item| item["state"] == "Succeeded")
                    }),
                    "Committed batch manifest state differs",
                )?;
                let original = std::fs::read(self.directory.join("validation.png"))?;
                for item in &manifest.items {
                    let receipt: Value = app::workflows::read_json(
                        &directory
                            .join("receipts")
                            .join(format!("{:06}.json", item.id)),
                    )?;
                    require(
                        receipt["copy"]["original_unchanged"] == true,
                        "Batch receipt did not verify source preservation",
                    )?;
                    require(
                        std::fs::read(item.source.input.to_path()?)? == original,
                        "Batch changed an original fixture",
                    )?;
                    require(
                        item.output
                            .as_ref()
                            .is_some_and(|path| path.to_path().is_ok_and(|path| path.is_file())),
                        "Batch committed output missing",
                    )?;
                }
                self.checks.insert("batch_copies".into(),json!({"status":"passed","inputs":BATCH_FILES,"cancelled_summary":self.cancellation,"reopened_verified_summary":summary,"manifest_and_receipts_checked":BATCH_FILES,"interaction":"Shared BatchHost dispatcher and UI create/run/resume/cancel actions","frames":["desktop-advanced-batch-cancelled.ppm","desktop-advanced-batch-complete.ppm"]}));
                self.request_frame(
                    ctx,
                    "desktop-advanced-batch-complete.ppm",
                    &[
                        &[
                            "Batch metadata-removal copies",
                            "메타데이터 정제 사본 일괄 생성",
                        ],
                        &["10 succeeded", "성공 10"],
                    ],
                )?;
            }
            19 => {
                if !self.capture(ctx, "desktop-advanced-batch-complete.ppm")? {
                    return Ok(false);
                }
                app.workflows.batch_open = false;
                let case = app
                    .case
                    .clone()
                    .ok_or_else(|| error("Relationship fixture case missing"))?;
                let fixture_directory = self.directory.join("advanced-relationship-inputs");
                app.task(
                    ctx,
                    "Preparing synthetic relationship acceptance records",
                    move || {
                        std::fs::create_dir(&fixture_directory)?;
                        let root = app::core::scan::ScanRoot::open(
                            &fixture_directory,
                            app::core::scan::SymlinkPolicy::Skip,
                        )?;
                        let hash_options = app::core::scan::HashOptions {
                            blake3: false,
                            buffer_bytes: 4096,
                            max_source_bytes: 1024,
                            ..Default::default()
                        };
                        let scan = case.begin_scan(
                            "Self-generated GUI relationship acceptance",
                            "application.acceptance.synthetic",
                        )?;
                        let mut records = Vec::new();
                        for index in 0..RELATIONSHIP_RECORDS {
                            let name = format!("{index:04}.bin");
                            std::fs::write(
                                fixture_directory.join(&name),
                                b"independent relationship fixture\n",
                            )?;
                            let mut opened = root.open_file(
                                &app::core::scan::NativePath::from_path(std::path::Path::new(
                                    &name,
                                )),
                                app::core::scan::SymlinkPolicy::Skip,
                            )?;
                            let hashes =
                                app::core::scan::hash_evidence(&mut opened, &hash_options, || {
                                    Ok(())
                                })?;
                            require(
                                hashes.stable,
                                "Relationship acceptance fixture changed while hashing",
                            )?;
                            let mut record = ExtractionRecord::new(SourceDescriptor {
                                path: EvidencePath::root(
                                    RelativePath::parse(format!("acceptance-relationships/{name}"))
                                        .map_err(io::Error::other)?,
                                ),
                                kind: SourceKind::File,
                                identity: opened.stamp.identity(),
                                declared_media_type: None,
                                detected_media_type: None,
                            });
                            record.digests = hashes.digests;
                            records.push(record);
                        }
                        case.append_records(&scan, &records)?;
                        case.finish_scan(&scan, app::storage::ScanStatus::Completed)?;
                        Ok((scan, case.info()?, case.scan_history(None, 128)?))
                    },
                    |state, (scan, info, history)| {
                        state.active_scan = Some(scan);
                        state.info = Some(info);
                        state.scans = history.items;
                        state.history_next = history.next;
                        state.records = Default::default();
                        state.analysis.selected = false;
                        state.analysis.metrics_loaded = false;
                    },
                );
            }
            20 => {
                app.tab = Tab::Analysis;
                app.analysis.view = 5;
                app.analysis.selected = false;
                app.start_relationship_index(ctx);
            }
            21 => {
                let observed = app
                    .analysis
                    .relationships
                    .acceptance_snapshot()
                    .ok_or_else(|| error("Relationship GUI index result missing"))?;
                require(
                    observed["summary"]["complete"] == true
                        && observed["summary"]["indexed_records"] == RELATIONSHIP_RECORDS
                        && observed["summary"]["matched_records"] == RELATIONSHIP_RECORDS,
                    "Relationship indexing did not cover its entire selection",
                )?;
                require(
                    observed["display_nodes"] == 200
                        && observed["next_offset"].as_u64().is_some()
                        && observed["total"] == RELATIONSHIP_RECORDS,
                    "Relationship GUI display budget changed the all-record index",
                )?;
                self.checks.insert("relationship_index".into(),json!({"status":"passed","fixture_preparation":"256 self-generated equal-content files hashed with the public read-only evidence hasher; canonical records inserted through storage API, without claiming a native parser scan","interaction":"Shared GUI indexing handler and displayed all-scope summary","observed":observed,"frame":"desktop-advanced-relationships.ppm","scope":"256 indexed records versus 200 displayed nodes; 10k scale acceptance remains separate"}));
                self.request_frame(
                    ctx,
                    "desktop-advanced-relationships.ppm",
                    &[&["Analyzed all 256", "검색 대상 전체 256"]],
                )?;
            }
            22 => {
                if !self.capture(ctx, "desktop-advanced-relationships.ppm")? {
                    return Ok(false);
                }
                for (name, bytes) in [
                    ("acceptance-two-pages.pdf", &self.fixture_pdf),
                    ("acceptance-credentials-secret.c2pa", &self.fixture_manifest),
                    ("acceptance-original-secret.bin", &self.fixture_asset),
                ] {
                    require(
                        std::fs::read(self.directory.join(name))? == *bytes,
                        "Advanced desktop workflows changed original fixture bytes",
                    )?;
                }
                require(
                    self.checks.len() == 5 && self.frames.len() == 6,
                    "Advanced GUI receipt lacks executed checks or rendered evidence",
                )?;
                self.complete = true;
                return Ok(true);
            }
            _ => return Err(error("Unknown advanced desktop acceptance step")),
        }
        self.step += 1;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rendered_label_evidence_reads_the_real_egui_paint_list() {
        let directory = tempfile::tempdir().unwrap();
        let mut acceptance = AdvancedAcceptance::new(directory.path().into());
        let ctx = egui::Context::default();
        let mut observed = None;
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.label("Loaded page 2 / 표시 중 페이지 2");
            });
            observed = Some(acceptance.request_frame(ctx, "frame.ppm", &[&["Loaded page 2"]]));
        });
        observed.unwrap().unwrap();
        assert!(acceptance.painted_labels["frame.ppm"][0].contains("Loaded page 2"));
        assert!(!acceptance.complete);
        let mut absent = None;
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.label("Other view");
            });
            absent =
                Some(acceptance.request_frame(ctx, "absent.ppm", &[&["Never rendered state"]]));
        });
        assert!(absent.unwrap().is_err());
    }
    #[test]
    fn generated_two_page_fixture_is_checked_by_the_native_page_decoder() {
        let bytes = two_page_pdf();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("acceptance.pdf");
        std::fs::write(&path, &bytes).unwrap();
        let extracted = app::core::extract_file_recursive(
            std::fs::File::open(path).unwrap(),
            bytes,
            b"acceptance.pdf".to_vec(),
            app::core::RecursiveLimits {
                preview: true,
                // The core/native selector is zero-based; desktop page 2 maps to 1.
                preview_page: 1,
                preview_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let preview = extracted
            .nodes
            .iter()
            .flat_map(|node| &node.results)
            .find(|result| result.parser_id == "pdf.preview")
            .unwrap();
        assert!(preview.error.is_none(), "{:?}", preview.error);
        let texts = preview
            .observations
            .iter()
            .filter(|o| o.key == "preview_text")
            .filter_map(|o| {
                if let RawValue::Text(text) = &o.value {
                    Some(text.text.as_str())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert!(texts.iter().any(|text| text.contains("한글")));
        assert!(!texts.iter().any(|text| text.contains("첫쪽")));
        assert!(
            preview
                .observations
                .iter()
                .any(|o| o.key == "preview_page_loaded"
                    && matches!(o.value, RawValue::Unsigned(2) | RawValue::Signed(2)))
        );
    }
    #[test]
    fn bundled_small_c2pa_fixture_verifies_against_its_explicit_asset() {
        let directory = tempfile::tempdir().unwrap();
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../conformance/corpus/gui-c2pa-standalone.json"
        ))
        .unwrap();
        let manifest = directory.path().join("selected.c2pa");
        let asset = directory.path().join("selected.bin");
        std::fs::write(
            &manifest,
            decode(fixture["base64"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        std::fs::write(
            &asset,
            decode(fixture["external_asset_base64"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let case = app::storage::CaseWorkspace::create(
            directory.path().join("acceptance.mxcase"),
            "Synthetic C2PA acceptance",
        )
        .unwrap();
        let mut request = app::c2pa::C2paRequest::new(manifest);
        request.original = Some(asset);
        let assessment =
            app::c2pa::assess_and_store(&case, &request, app::core::scan::ScanControl::new())
                .unwrap();
        assert_eq!(
            assessment.reports[0].content_binding,
            "valid_for_supported_asset_ranges"
        );
        assert_eq!(
            assessment.reports[0].certificate_trust,
            "unknown_no_C2PA_trust_policy"
        );
    }
}
