use crate::desktop::Desktop;
use eframe::egui;
use metaxtract_app::{
    self as app,
    analysis::{
        AnalysisLimits,
        c2pa::{C2paEvidence, C2paValue},
    },
};
use std::path::PathBuf;
#[derive(Default)]
pub struct C2paUi {
    reports: Vec<C2paEvidence>,
    scan: String,
    revision: u64,
    total: u64,
    loaded: bool,
    association: C2paAssociationUi,
}
#[derive(Clone, Copy, Debug)]
pub enum C2paField {
    Manifest,
    Original,
    TrustPem,
}
#[derive(Default)]
struct C2paAssociationUi {
    manifest: Option<PathBuf>,
    original: Option<PathBuf>,
    trust_pem: Option<PathBuf>,
    policy_id: String,
    evaluation_time: String,
    control: Option<app::core::scan::ScanControl>,
}
impl Drop for C2paAssociationUi {
    fn drop(&mut self) {
        if let Some(control) = &self.control {
            control.cancel();
        }
    }
}
impl C2paUi {
    pub(crate) fn acceptance_snapshot(&self) -> Option<serde_json::Value> {
        self.loaded.then(|| serde_json::json!({"scan_id":self.scan,"revision":self.revision,"reports":self.reports,"active_control":self.association.control.is_some()}))
    }
    pub(crate) fn cancel_active(&self) {
        if let Some(control) = &self.association.control {
            control.cancel();
        }
    }
}
fn brief(value: &C2paValue) -> String {
    match value {
        C2paValue::Text(v) | C2paValue::Integer(v) | C2paValue::JsonText(v) => {
            v.chars().take(256).collect()
        }
        C2paValue::Bytes(v) => format!(
            "{}{}",
            v.chars().take(128).collect::<String>(),
            if v.len() > 128 { "…" } else { "" }
        ),
        C2paValue::FloatBits(v) => format!("{} (0x{v:016x})", f64::from_bits(*v)),
        C2paValue::Bool(v) => v.to_string(),
        C2paValue::Null => "null".into(),
        C2paValue::Array(v) => format!("[{}]", v.len()),
        C2paValue::Map(v) => format!("{{{}}}", v.len()),
        C2paValue::Tag { number, .. } => format!("tag {number}"),
    }
}
fn verdict(value: &str) -> &'static str {
    crate::i18n::tr(match value {
        "valid_for_claim_bytes" => "Claim signature matches the original claim bytes",
        "valid_referenced_assertion_hashes" => "Referenced assertion hashes agree",
        "valid_for_supported_asset_ranges" => "File data hash agrees with the supported ranges",
        "valid_supported_local_ingredient_reference_hashes" => {
            "Supported local ingredient reference hashes agree"
        }
        "valid_supported_local_manifest_links" => "Supported local manifest links agree",
        "no_local_ingredient_manifest_references" => "No local ingredient manifest references",
        "chain_valid_for_explicit_anchors_at_evaluation_time" => {
            "Certificate chain agrees with the selected anchors and evaluation time"
        }
        "untrusted_for_explicit_anchors_at_evaluation_time" => {
            "Certificate chain was rejected by the selected anchors or evaluation time"
        }
        "invalid" => "Integrity check failed",
        "resource_limit" => "Verification reached a resource limit",
        "not_current_asset_manifest" => {
            "Ingredient or earlier manifest; current file binding is not evaluated"
        }
        "external_asset_required" => "The original asset is required for file binding",
        status if status.starts_with("unsupported") => "Unsupported verification scope",
        _ => "Unverified",
    })
}
fn draw(ui: &mut egui::Ui, value: &C2paValue, remaining: &mut usize) {
    if *remaining == 0 {
        return;
    }
    *remaining -= 1;
    match value {
        C2paValue::Map(pairs) => {
            for (index, (key, value)) in pairs.iter().enumerate() {
                if *remaining == 0 {
                    break;
                }
                ui.push_id(index, |ui| {
                    ui.collapsing(brief(key), |ui| draw(ui, value, remaining));
                });
            }
        }
        C2paValue::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                if *remaining == 0 {
                    break;
                }
                ui.push_id(index, |ui| {
                    ui.collapsing(index.to_string(), |ui| draw(ui, value, remaining));
                });
            }
        }
        C2paValue::Tag { number, value } => {
            ui.label(format!("CBOR tag {number}"));
            draw(ui, value, remaining);
        }
        _ => {
            ui.monospace(brief(value));
        }
    }
}
impl Desktop {
    pub(crate) fn c2pa_selected(&mut self, field: C2paField, path: PathBuf) {
        let state = &mut self.analysis.c2pa.association;
        match field {
            C2paField::Manifest => state.manifest = Some(path),
            C2paField::Original => state.original = Some(path),
            C2paField::TrustPem => state.trust_pem = Some(path),
        }
    }
    fn c2pa_association_view(&mut self, ui: &mut egui::Ui) {
        let mut choose = None;
        let mut run = false;
        ui.collapsing(crate::textf!("Assess a selected manifest or media file", "선택한 매니페스트 또는 미디어 파일 평가"),|ui| {
            ui.label(crate::textf!("Choose a .c2pa file and its original asset, or choose media with an embedded manifest. No files are associated automatically.",".c2pa 파일과 원본 자산을 선택하거나 매니페스트가 내장된 미디어를 선택합니다. 파일은 자동으로 연결되지 않습니다."));
            let state=&mut self.analysis.c2pa.association;
            ui.add_enabled_ui(!self.busy,|ui| {
                for (field,label,path) in [
                    (C2paField::Manifest,crate::textf!("Manifest or embedded media", "매니페스트 또는 내장 미디어"),&mut state.manifest),
                    (C2paField::Original,crate::textf!("Explicit original asset (optional)", "명시적 원본 자산(선택)"),&mut state.original),
                    (C2paField::TrustPem,crate::textf!("Explicit trust anchor PEM (optional)", "명시적 신뢰 앵커 PEM(선택)"),&mut state.trust_pem),
                ] {
                    ui.horizontal(|ui| {
                        if ui.button(&label).clicked() {choose=Some(field);}
                        if let Some(selected)=path {ui.label(selected.display().to_string());if ui.small_button(crate::textf!("Clear","지우기")).clicked() {*path=None;}}
                    });
                }
                ui.label(crate::textf!("An anchor assessment requires a policy ID and an explicit Unix evaluation time (seconds). Without them, signer trust remains unevaluated.","앵커 평가에는 정책 ID와 명시적 Unix 평가 시각(초)이 필요합니다. 지정하지 않으면 서명자 신뢰를 평가하지 않습니다."));
                ui.horizontal(|ui| {ui.label(crate::textf!("Policy ID", "정책 ID"));ui.text_edit_singleline(&mut state.policy_id);});
                ui.horizontal(|ui| {ui.label(crate::textf!("Unix evaluation time", "Unix 평가 시각"));ui.text_edit_singleline(&mut state.evaluation_time);});
                if ui.add_enabled(state.manifest.is_some() && self.case.is_some() && !self.readonly,egui::Button::new(crate::textf!("Assess and save in this case", "평가 후 이 케이스에 저장"))).clicked() {run=true;}
                if self.case.is_none() || self.readonly {ui.label(crate::textf!("Open a writable case to save an assessment.","평가를 저장하려면 쓰기 가능한 케이스를 여세요."));}
            });
            if self.busy && let Some(control)=&state.control && ui.button(crate::textf!("Cancel assessment", "평가 취소")).clicked() {control.cancel();}
        });
        if let Some(field) = choose {
            self.picker = Some(crate::files::Picker::new(crate::files::Purpose::C2pa(
                field,
            )));
        }
        if !run {
            return;
        }
        self.start_c2pa_assessment(ui.ctx());
    }
    pub(crate) fn start_c2pa_assessment(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let state = &mut self.analysis.c2pa.association;
        let Some(manifest) = state.manifest.clone() else {
            return;
        };
        let mut request = app::c2pa::C2paRequest::new(manifest);
        request.original = state.original.clone();
        request.trust_pem = state.trust_pem.clone();
        request.policy_id = (!state.policy_id.is_empty()).then(|| state.policy_id.clone());
        request.evaluation_time_unix = if state.evaluation_time.trim().is_empty() {
            None
        } else {
            match state.evaluation_time.trim().parse::<i64>() {
                Ok(time) => Some(time),
                Err(_) => {
                    self.report_error(std::io::Error::other(crate::textf!(
                        "Enter a Unix evaluation time in seconds.",
                        "Unix 평가 시각을 초 단위 정수로 입력하세요."
                    )));
                    return;
                }
            }
        };
        let control = app::core::scan::ScanControl::new();
        state.control = Some(control.clone());
        let Some(case) = self.case.clone() else {
            return;
        };
        self.task_with_failure(
            ctx,
            &crate::textf!(
                "Assessing selected Content Credentials",
                "선택한 콘텐츠 자격 증명 평가 중"
            ),
            move || {
                let assessment = app::c2pa::assess_and_store(&case, &request, control)?;
                Ok((assessment, case.info()?, case.scan_history(None, 128)?))
            },
            |state, (assessment, info, history)| {
                state.active_scan = Some(assessment.scan_id.clone());
                state.analysis.c2pa.scan = assessment.scan_id;
                state.analysis.c2pa.reports = assessment.reports;
                state.analysis.c2pa.revision = info.revision;
                state.analysis.c2pa.total = assessment.record_ids.len() as u64;
                state.analysis.c2pa.loaded = true;
                state.analysis.c2pa.association.control = None;
                state.info = Some(info);
                state.scans = history.items;
                state.history_next = history.next;
                state.records = Default::default();
                state.analysis.metrics_loaded = false;
            },
            |state, _| state.analysis.c2pa.association.control = None,
        );
    }
    pub(crate) fn c2pa_view(&mut self, ui: &mut egui::Ui) {
        ui.heading(crate::i18n::tr("Content Credentials (C2PA)"));
        ui.label(crate::i18n::tr("Cryptographic checks do not establish signer trust or content truth. Full C2PA validity has not been established; declarations must not be attributed to a signer."));
        self.c2pa_association_view(ui);
        if ui
            .add_enabled(
                !self.busy,
                egui::Button::new(crate::i18n::tr(
                    "Review Content Credentials in current scope",
                )),
            )
            .clicked()
        {
            match (self.case.clone(), self.active_query(self.analysis.selected)) {
                (Some(case), Ok(query)) => self.task(
                    ui.ctx(),
                    "Reading Content Credentials",
                    move || {
                        let revision = case.info()?.revision;
                        let total = case.count_search(&query)?;
                        let page = case.search_records(&query, None, 200)?;
                        let mut records = Vec::new();
                        let mut bytes = 0;
                        for hit in page.items {
                            let record = case
                                .record(hit.id)?
                                .ok_or_else(|| std::io::Error::other("Record disappeared"))?;
                            bytes += serde_json::to_vec(&record)
                                .map_err(std::io::Error::other)?
                                .len();
                            if bytes > AnalysisLimits::default().max_bytes {
                                return Err(std::io::Error::other(
                                    "Narrow the file filter to fit the Content Credentials budget",
                                ));
                            }
                            records.push(record);
                        }
                        let reports = app::analysis::c2pa::extract(
                            &records,
                            AnalysisLimits {
                                max_records: 200,
                                max_results: 1000,
                                ..Default::default()
                            },
                        )?;
                        if case.info()?.revision != revision {
                            return Err(std::io::Error::other(
                                "Case changed; review Content Credentials again",
                            ));
                        }
                        Ok(C2paUi {
                            reports,
                            scan: query.records.scan_id,
                            revision,
                            total,
                            loaded: true,
                            ..Default::default()
                        })
                    },
                    |state, result| state.analysis.c2pa = result,
                ),
                (_, Err(error)) => self.report_error(error),
                _ => {}
            }
        }
        let state = &self.analysis.c2pa;
        if !state.loaded {
            return;
        }
        if self.active_scan.as_ref() != Some(&state.scan)
            || self
                .info
                .as_ref()
                .is_some_and(|i| i.revision != state.revision)
        {
            ui.colored_label(
                egui::Color32::YELLOW,
                crate::i18n::tr(
                    "Older Content Credentials snapshot; review again for the current scope.",
                ),
            );
        }
        if state.total > 200 {
            ui.label(crate::i18n::tr(
                "This review covers the first 200 files. Narrow the filter for other files.",
            ));
        }
        if state.reports.is_empty() {
            ui.label(crate::i18n::tr(
                "No embedded Content Credentials in this selection.",
            ));
        }
        let mut open = None;
        let mut remaining = 1000;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for report in &state.reports {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong(report.source.to_string());
                    for verification in &report.verifications {
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.label(&verification.manifest_label);
                            ui.label(crate::textf!(
                                "Claim signature: {}",
                                "주장 서명: {}",
                                verdict(&verification.signature_integrity)
                            ));
                            ui.label(crate::textf!(
                                "Assertion hashes: {}",
                                "주장 해시: {}",
                                verdict(&verification.assertion_integrity)
                            ));
                            ui.label(crate::textf!(
                                "File binding: {}",
                                "파일 바인딩: {}",
                                verdict(&verification.content_binding)
                            ));
                            ui.label(crate::textf!(
                                "Local ingredient references: {}",
                                "로컬 재료 참조: {}",
                                verdict(&verification.ingredient_integrity)
                            ));
                            ui.label(crate::textf!(
                                "Local provenance links: {}",
                                "로컬 이력 연결: {}",
                                verdict(&verification.provenance_integrity)
                            ));
                            ui.label(crate::textf!(
                                "Certificate chain assessment: {}",
                                "인증서 체인 평가: {}",
                                verdict(&verification.certificate_trust)
                            ));
                            if let Some(policy) = &verification.trust_policy_id {
                                ui.label(format!(
                                    "Policy: {policy} · Unix evaluation time: {}",
                                    verification
                                        .trust_evaluation_time_unix
                                        .map_or_else(|| "unverified".into(), |v| v.to_string())
                                ));
                            }
                            if let Some(fingerprint) = &verification.certificate_sha256 {
                                ui.monospace(format!("SHA-256: {fingerprint}"));
                            }
                            ui.collapsing(
                                crate::i18n::tr("Verification scope and limitations"),
                                |ui| {
                                    ui.label(&verification.scope);
                                    ui.monospace(format!(
                                        "{} · {} · {} · {} · {}",
                                        verification.certificate_trust,
                                        verification.certificate_validity,
                                        verification.certificate_profile,
                                        verification.certificate_revocation,
                                        verification.timestamp_integrity
                                    ));
                                    ui.label(&verification.certificate_trust_reason);
                                    ui.label(format!(
                                        "{} · {} · {}",
                                        verification.signature_integrity,
                                        verification.assertion_integrity,
                                        verification.content_binding
                                    ));
                                    ui.weak(crate::textf!(
                                        "{} supporting observations",
                                        "근거 관찰값 {}개",
                                        verification.supporting_observations.len()
                                    ));
                                },
                            );
                        });
                    }
                    for issue in &report.issues {
                        ui.colored_label(egui::Color32::YELLOW, issue);
                    }
                    for object in &report.boxes {
                        if let Some(value) = &object.decoded {
                            let label = object
                                .parent
                                .as_ref()
                                .and_then(|parent| {
                                    report.boxes.iter().find(|b| &b.identity == parent)
                                })
                                .and_then(|b| b.label.as_deref())
                                .unwrap_or(&object.box_type);
                            ui.push_id(&object.identity, |ui| {
                                ui.collapsing(label, |ui| {
                                    draw(ui, value, &mut remaining);
                                    ui.weak(crate::textf!(
                                        "Raw packet observation {}",
                                        "원시 패킷 관찰값 {}",
                                        object.payload_observation.map_or(0, |id| id.get())
                                    ));
                                });
                            });
                        }
                        if let Some(issue) = &object.issue {
                            ui.label(format!("{}: {issue}", object.identity));
                        }
                    }
                    ui.collapsing(crate::i18n::tr("Original JUMBF inventory"), |ui| {
                        for object in &report.boxes {
                            ui.label(format!(
                                "{} · {} · {} bytes",
                                object.label.as_deref().unwrap_or(&object.box_type),
                                object.uuid.as_deref().unwrap_or(""),
                                object.size
                            ));
                        }
                    });
                    if ui.button(crate::i18n::tr("Open selected file")).clicked() {
                        open = Some((state.scan.clone(), report.source.clone()));
                    }
                });
            }
        });
        if remaining == 0 {
            ui.label(crate::i18n::tr(
                "View truncated; complete raw packets remain in the case.",
            ));
        }
        if let Some((scan, path)) = open {
            self.navigate_to_path(ui.ctx(), scan, path);
        }
    }
}
