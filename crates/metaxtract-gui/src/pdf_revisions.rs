use crate::desktop::Desktop;
use eframe::egui;
use metaxtract_app::{
    self as app,
    analysis::{
        AnalysisLimits,
        pdf_revisions::{ChangeKind, ObjectEvidence, PdfRevisionReport},
    },
};
#[derive(Default)]
pub struct RevisionsUi {
    reports: Vec<PdfRevisionReport>,
    scan: String,
    revision: u64,
    total: u64,
    loaded: bool,
}
fn kind(kind: &ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "Added / 추가",
        ChangeKind::Replaced => "Replaced / 대체",
        ChangeKind::Deleted => "Deleted / 삭제",
    }
}
fn location(e: &ObjectEvidence) -> String {
    if let Some(offset) = e.offset {
        format!("{} @ {offset}", e.object)
    } else if let Some(stream) = e.object_stream {
        format!(
            "{} · ObjStm {stream} [{}] @ {:?}",
            e.object,
            e.object_index.unwrap_or(0),
            e.object_stream_offset
        )
    } else {
        e.object.clone()
    }
}
pub fn show_report(ui: &mut egui::Ui, report: &PdfRevisionReport) {
    ui.strong(report.source.to_string());
    ui.label(if report.chain_complete {
        "Validated previous-revision chain / 이전 리비전 체인 검증됨"
    } else {
        "Partial previous-revision history / 이전 리비전 이력 일부만 확인됨"
    });
    for note in &report.limitations {
        ui.small(note);
    }
    for revision in &report.revisions {
        ui.collapsing(format!("Revision {} · xref {:?} · EOF {:?} · {}",revision.index,revision.xref_offset,revision.eof_marker_end,revision.snapshot_status),|ui|{
            ui.label("Revision 0 is latest. File-structure order does not establish edit times or authors. / 리비전 0이 최신입니다. 파일 구조 순서는 편집 시각·작성자를 입증하지 않습니다.");
            for change in &revision.changes_from_previous {ui.group(|ui|{
                ui.strong(format!("{} · {}",kind(&change.kind),change.path));
                for (label,field) in [("Before / 이전",change.before.as_ref()),("After / 이후",change.after.as_ref())] {if let Some(field)=field {
                    ui.monospace(format!("{label}: {} · {} · {} bytes",location(&field.location),field.value_type,field.bytes.len()));
                    if let Some(text)=&field.display_text {ui.add(egui::Label::new(text.chars().take(2048).collect::<String>()).selectable(true).wrap());}
                }}
            });}
            ui.collapsing(format!("{} object changes / 객체 변경 {}개",revision.object_changes.len(),revision.object_changes.len()),|ui|{for change in &revision.object_changes {ui.monospace(format!("{} · {} → {}",kind(&change.kind),change.before.as_ref().map(location).unwrap_or_else(||"absent / 없음".into()),location(&change.after)));}});
            ui.collapsing(format!("{} snapshot fields / 스냅샷 필드 {}개",revision.fields.len(),revision.fields.len()),|ui|{egui::ScrollArea::vertical().max_height(240.0).show(ui,|ui|{for field in &revision.fields {ui.monospace(format!("{} · {} · {} bytes",field.path,location(&field.location),field.bytes.len()));}});});
            for signature in &revision.signature_ranges {ui.label(format!("{}: {:?} · end {} · {} · {}",signature.signature,signature.byte_ranges,signature.signed_covered_end,signature.relation_to_eof,signature.integrity));}
            ui.weak(format!("{} supporting observations / 근거 관찰값 {}개",revision.supporting_observations.len(),revision.supporting_observations.len()));
        });
    }
}
impl Desktop {
    pub(crate) fn revisions_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("PDF internal revisions / PDF 내부 리비전");
        ui.label("Compare validated historical Info, XMP and supported attachments. Partial states never imply deleted metadata. / 검증된 과거 Info·XMP·지원 첨부를 비교합니다. 일부 상태만으로 메타데이터 삭제를 추정하지 않습니다.");
        if ui
            .add_enabled(
                !self.busy,
                egui::Button::new(
                    "Review revisions in current filter / selection · 현재 필터·선택 리비전 검토",
                ),
            )
            .clicked()
        {
            match (self.case.clone(),self.active_query(self.analysis.selected)) {
                (Some(case),Ok(query))=>self.task(ui.ctx(),"Reviewing PDF revisions / PDF 리비전 검토",move||{
                    let revision=case.info()?.revision;
                    let total=case.count_search(&query)?;
                    let records=app::collect(&case,&query)?;
                    let reports=app::analysis::pdf_revisions::assess(&records,AnalysisLimits::default())?;
                    if case.info()?.revision!=revision{return Err(std::io::Error::other("Case changed; review PDF revisions again / 케이스가 변경되었습니다. 다시 검토하세요"));}
                    Ok(RevisionsUi{reports,scan:query.records.scan_id,revision,total,loaded:true})
                },|state,result|state.analysis.revisions=result),
                (_,Err(error))=>self.report_error(error),_=>{}
            }
        }
        let state = &self.analysis.revisions;
        if !state.loaded {
            return;
        }
        if self.active_scan.as_ref() != Some(&state.scan)
            || self
                .info
                .as_ref()
                .is_some_and(|i| i.revision != state.revision)
        {
            ui.colored_label(egui::Color32::YELLOW,"Older revision review; reload for the current scope / 이전 검토 결과입니다. 현재 범위로 다시 불러오세요");
        }
        ui.label(format!(
            "{} files in scope / 범위 내 파일 {}개",
            state.total, state.total
        ));
        if state.reports.is_empty() {
            ui.label("No native PDF revision evidence / 네이티브 PDF 리비전 근거 없음");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for report in &state.reports {
                egui::Frame::group(ui.style()).show(ui, |ui| show_report(ui, report));
            }
        });
    }
}
