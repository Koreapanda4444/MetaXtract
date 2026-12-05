use crate::desktop::Desktop;
use eframe::egui;
use metaxtract_app::{
    self as app,
    analysis::{
        disk_relationships::{
            self, Focus, IndexControl, IndexLimits, IndexedFile, IndexedGroup, Neighborhood,
            RelationshipIndex,
        },
        relationships::{RelationshipBasis, RelationshipGraph},
    },
};
use std::sync::{Arc, Mutex};
#[derive(Default)]
pub struct RelationshipsUi {
    graph: Option<RelationshipGraph>,
    index: Option<Arc<Mutex<RelationshipIndex>>>,
    page: Option<Neighborhood>,
    control: Option<IndexControl>,
    focus: Focus,
    input_record: String,
    input_group: String,
    file_filter: String,
    files: Vec<IndexedFile>,
    groups: Vec<IndexedGroup>,
    file_offset: u64,
    group_offset: u64,
    record_ids: Vec<i64>,
    scan: String,
    revision: u64,
    total: u64,
    selected: Option<usize>,
    exact: bool,
    zoom: f32,
    pan: egui::Vec2,
}
impl RelationshipsUi {
    pub(crate) fn acceptance_snapshot(&self) -> Option<serde_json::Value> {
        self.page.as_ref().map(|page|serde_json::json!({"summary":page.summary,"display_nodes":page.graph.files.len(),"display_edges":page.graph.edges.len(),"next_offset":page.next_offset,"total":page.total,"active_control":self.control.is_some()}))
    }
}
impl Desktop {
    pub(crate) fn start_relationship_index(&mut self, ctx: &egui::Context) {
        match (self.case.clone(), self.active_query(self.analysis.selected)) {
            (Some(case), Ok(q)) => {
                let control = IndexControl::new();
                self.analysis.relationships.control = Some(control.clone());
                self.task_with_failure(
                    ctx,
                    "Indexing all matching file relationships",
                    move || {
                        let index = disk_relationships::build_index(
                            &case,
                            &q,
                            &control,
                            IndexLimits::default(),
                        )?;
                        let page = index.neighborhood(Focus::All, 0, 200)?;
                        let files = index.files("", 0, 50)?;
                        let groups = index.groups(0, 50)?;
                        Ok((index, page, files, groups))
                    },
                    |s, (index, page, files, groups)| {
                        let mut state = RelationshipsUi::default();
                        state.graph = Some(page.graph.clone());
                        state.scan = page.summary.scan_id.clone();
                        state.revision = page.summary.revision;
                        state.total = page.summary.indexed_records;
                        state.record_ids = page.record_ids.clone();
                        state.index = Some(Arc::new(Mutex::new(index)));
                        state.page = Some(page);
                        state.files = files;
                        state.groups = groups;
                        state.zoom = 1.0;
                        s.analysis.relationships = state;
                    },
                    |state, _| {
                        state.analysis.relationships.control = None;
                    },
                );
            }
            (_, Err(e)) => self.report_error(e),
            _ => {}
        }
    }

    pub(crate) fn relationships_view(&mut self, ui: &mut egui::Ui) {
        ui.heading(crate::i18n::tr("Cross-file relationships"));
        ui.label(crate::i18n::tr(
            "XMP links are candidates; original and sidecar evidence remain separate.",
        ));
        ui.label(crate::i18n::tr("Blue: recorded digest and size agree. Gold: a shared metadata value; a relationship is unconfirmed. Groups use a spanning star. Shared values do not establish authorship or chronology."));
        if ui
            .add_enabled(
                !self.busy,
                egui::Button::new(crate::i18n::tr(
                    "Build graph from current file filter / selection",
                )),
            )
            .clicked()
        {
            self.start_relationship_index(ui.ctx());
        }
        let active_scope = self
            .active_query(self.analysis.selected)
            .ok()
            .and_then(|query| serde_json::to_string(&query).ok());
        let mut browse = None;
        let mut lookup = None;
        let mut group_page = None;
        let state = &mut self.analysis.relationships;
        if let Some(control) = &state.control {
            let progress = control.progress();
            ui.label(crate::textf!(
                "Indexing entire scope: {} / {} records · {} input bytes",
                "전체 범위 색인 중: {} / {}건 · 입력 {}바이트",
                progress.indexed,
                progress.total,
                progress.input_bytes
            ));
            if self.busy
                && ui
                    .button(crate::textf!(
                        "Cancel relationship indexing",
                        "관계 색인 취소"
                    ))
                    .clicked()
            {
                control.cancel();
            }
        }
        if let Some(page) = &state.page {
            let summary = &page.summary;
            if active_scope != serde_json::to_string(&summary.query).ok() {
                ui.colored_label(egui::Color32::YELLOW,crate::textf!("Current filter/selection differs from this indexed scope; rebuild to analyze the new query.", "현재 필터·선택이 이 색인의 범위와 다릅니다. 새 검색 조건을 분석하려면 다시 구축하세요."));
            }
            ui.label(crate::textf!(
                "Analyzed all {} matching records · {} relationship groups · {} stored memberships",
                "검색 대상 전체 {}건 분석 · 관계 그룹 {}개 · 저장된 멤버십 {}개",
                summary.indexed_records,
                summary.relationship_groups,
                summary.memberships
            ));
            ui.weak(crate::textf!("Input results: {} complete · {} partial · {} unsupported · {} failed. Display: {} nodes; rendering does not limit analysis.", "입력 결과: 완료 {} · 부분 {} · 미지원 {} · 실패 {}. 표시: {}노드이며 렌더링 범위가 분석 범위를 제한하지 않습니다.", summary.complete_records, summary.partial_records, summary.unsupported_records, summary.failed_records, page.graph.files.len()));
            ui.weak(crate::textf!(
                "Temporary index {} bytes · scanned input {} bytes · {} ms",
                "임시 색인 {}바이트 · 읽은 입력 {}바이트 · {}ms",
                summary.disk_bytes,
                summary.input_bytes,
                summary.elapsed_ms
            ));
            if page.edge_limit_reached {
                ui.colored_label(egui::Color32::YELLOW, crate::textf!("This display reached its edge limit. All memberships remain indexed; select a group or file to inspect other evidence.", "이 화면이 관계선 표시 한도에 도달했습니다. 모든 멤버십은 색인에 있으며 그룹·파일을 선택해 다른 근거를 확인할 수 있습니다."));
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(crate::textf!("All file pages", "전체 파일 페이지")),
                    )
                    .clicked()
                {
                    browse = Some((Focus::All, 0));
                }
                if ui
                    .add_enabled(
                        !self.busy && page.offset > 0,
                        egui::Button::new(crate::textf!(
                            "Previous neighborhood",
                            "이전 주변 페이지"
                        )),
                    )
                    .clicked()
                {
                    browse = Some((
                        state.focus,
                        page.offset.saturating_sub(match state.focus {
                            Focus::All => 200,
                            Focus::Record(_) => 199,
                            Focus::Group(_) => 198,
                        }),
                    ));
                }
                if ui
                    .add_enabled(
                        !self.busy && page.next_offset.is_some(),
                        egui::Button::new(crate::textf!("Next neighborhood", "다음 주변 페이지")),
                    )
                    .clicked()
                {
                    browse = Some((state.focus, page.next_offset.unwrap_or(0)));
                }
                ui.label(format!("{} / {}", page.offset, page.total));
            });
        }
        ui.collapsing(
            crate::textf!(
                "Choose any indexed file or relationship group",
                "전체 색인에서 파일·관계 그룹 선택"
            ),
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(crate::textf!("Record ID", "레코드 ID"));
                    ui.text_edit_singleline(&mut state.input_record);
                    if ui
                        .add_enabled(
                            !self.busy,
                            egui::Button::new(crate::textf!(
                                "Show file neighborhood",
                                "파일 주변 관계"
                            )),
                        )
                        .clicked()
                        && let Ok(id) = state.input_record.parse()
                    {
                        browse = Some((Focus::Record(id), 0));
                    }
                    ui.label(crate::textf!("Group ID", "그룹 ID"));
                    ui.text_edit_singleline(&mut state.input_group);
                    if ui
                        .add_enabled(
                            !self.busy,
                            egui::Button::new(crate::textf!("Expand group", "그룹 펼치기")),
                        )
                        .clicked()
                        && let Ok(id) = state.input_group.parse()
                    {
                        browse = Some((Focus::Group(id), 0));
                    }
                });
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut state.file_filter);
                    if ui
                        .add_enabled(
                            !self.busy,
                            egui::Button::new(crate::textf!(
                                "Find indexed paths",
                                "색인 경로 찾기"
                            )),
                        )
                        .clicked()
                    {
                        lookup = Some((state.file_filter.clone(), 0));
                    }
                    if ui
                        .add_enabled(!self.busy && state.file_offset > 0, egui::Button::new("←"))
                        .clicked()
                    {
                        lookup = Some((
                            state.file_filter.clone(),
                            state.file_offset.saturating_sub(50),
                        ));
                    }
                    if ui
                        .add_enabled(
                            !self.busy && state.files.len() == 50,
                            egui::Button::new("→"),
                        )
                        .clicked()
                    {
                        lookup = Some((state.file_filter.clone(), state.file_offset + 50));
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("relationship-paths")
                    .max_height(110.0)
                    .show(ui, |ui| {
                        for file in &state.files {
                            if ui
                                .add_enabled(
                                    !self.busy,
                                    egui::Button::new(format!(
                                        "#{} {} ({} groups)",
                                        file.record_id, file.path, file.relationship_groups
                                    )),
                                )
                                .clicked()
                            {
                                browse = Some((Focus::Record(file.record_id), 0));
                            }
                        }
                    });
                ui.horizontal(|ui| {
                    ui.label(crate::textf!("Relationship groups", "관계 그룹"));
                    if ui
                        .add_enabled(!self.busy && state.group_offset > 0, egui::Button::new("←"))
                        .clicked()
                    {
                        group_page = Some(state.group_offset.saturating_sub(50));
                    }
                    if ui
                        .add_enabled(
                            !self.busy && state.groups.len() == 50,
                            egui::Button::new("→"),
                        )
                        .clicked()
                    {
                        group_page = Some(state.group_offset + 50);
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("relationship-groups")
                    .max_height(110.0)
                    .show(ui, |ui| {
                        for group in &state.groups {
                            if ui
                                .add_enabled(
                                    !self.busy,
                                    egui::Button::new(format!(
                                        "#{} {} ({} members)",
                                        group.group_id, group.label, group.members
                                    )),
                                )
                                .clicked()
                            {
                                browse = Some((Focus::Group(group.group_id), 0));
                            }
                        }
                    });
            },
        );
        let Some(graph) = &state.graph else { return };
        ui.label(format!(
            "{} / {} files · {} links · revision {} · {}",
            graph.files.len(),
            state.total,
            graph.edges.len(),
            state.revision,
            state.scan
        ));
        if self
            .info
            .as_ref()
            .is_some_and(|i| i.revision != state.revision)
            || self.active_scan.as_ref() != Some(&state.scan)
        {
            ui.colored_label(
                egui::Color32::YELLOW,
                "Older relationship snapshot; rebuild for current scope.",
            );
        }
        ui.horizontal(|ui| {
            ui.checkbox(&mut state.exact, "Digest links only");
            state.zoom = state.zoom.clamp(0.5, 8.0);
            ui.add(egui::Slider::new(&mut state.zoom, 0.5..=8.0).text(crate::i18n::tr("Zoom")));
            if ui.button(crate::i18n::tr("Fit graph")).clicked() {
                state.zoom = 1.0;
                state.pan = egui::Vec2::ZERO;
            }
        });
        let (r, p) = ui.allocate_painter(
            egui::vec2(ui.available_width().max(200.0), 380.0),
            egui::Sense::click_and_drag(),
        );
        let p = p.with_clip_rect(r.rect);
        if r.dragged() {
            state.pan += ui.input(|i| i.pointer.delta());
        }
        p.rect_filled(r.rect, 4.0, ui.visuals().faint_bg_color);
        let radius = r.rect.width().min(r.rect.height()) * 0.4 * state.zoom;
        let points: Vec<_> = (0..graph.files.len())
            .map(|i| {
                let angle = i as f32 / graph.files.len().max(1) as f32 * std::f32::consts::TAU;
                r.rect.center() + state.pan + egui::vec2(angle.cos(), angle.sin()) * radius
            })
            .collect();
        for edge in graph
            .edges
            .iter()
            .filter(|e| !matches!(e.basis, RelationshipBasis::ContentDigest { .. }))
            .chain(
                graph
                    .edges
                    .iter()
                    .filter(|e| matches!(e.basis, RelationshipBasis::ContentDigest { .. })),
            )
        {
            let digest = matches!(edge.basis, RelationshipBasis::ContentDigest { .. });
            if state.exact && !digest {
                continue;
            }
            let color = if digest {
                egui::Color32::LIGHT_BLUE
            } else {
                egui::Color32::GOLD
            };
            let active = state
                .selected
                .is_none_or(|i| i == edge.first || i == edge.second);
            p.line_segment(
                [points[edge.first], points[edge.second]],
                egui::Stroke::new(
                    if active { 1.0 } else { 0.5 },
                    color.gamma_multiply(if active { 0.8 } else { 0.12 }),
                ),
            );
        }
        for (i, point) in points.iter().enumerate() {
            if r.rect.contains(*point) {
                p.circle_filled(
                    *point,
                    if state.selected == Some(i) { 7.0 } else { 4.0 },
                    egui::Color32::LIGHT_GREEN,
                );
                if state.selected == Some(i) || graph.files.len() < 20 {
                    p.text(
                        *point + egui::vec2(8.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        graph.files[i]
                            .to_string()
                            .chars()
                            .take(30)
                            .collect::<String>(),
                        egui::FontId::proportional(12.0),
                        ui.visuals().text_color(),
                    );
                }
                if r.clicked()
                    && r.interact_pointer_pos()
                        .is_some_and(|v| v.distance(*point) < 10.0)
                {
                    state.selected = Some(i);
                }
            }
        }
        let mut open = None;
        egui::ComboBox::from_id_salt("relationship-file")
            .selected_text(
                state
                    .selected
                    .and_then(|i| graph.files.get(i))
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "Select a file node".into()),
            )
            .show_ui(ui, |ui| {
                for (i, path) in graph.files.iter().enumerate() {
                    ui.selectable_value(&mut state.selected, Some(i), path.to_string());
                }
            });
        if let Some(i) = state.selected {
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Button::new(crate::i18n::tr("Open selected file")),
                )
                .clicked()
            {
                open = Some((state.scan.clone(), graph.files[i].clone()));
            }
            if let Some(record_id) = state.record_ids.get(i)
                && ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(crate::textf!(
                            "Expand selected file across the entire index",
                            "선택 파일의 전체 색인 주변 관계 펼치기"
                        )),
                    )
                    .clicked()
            {
                browse = Some((Focus::Record(*record_id), 0));
            }
            for (edge_index, edge) in graph
                .edges
                .iter()
                .enumerate()
                .filter(|(_, e)| e.first == i || e.second == i)
            {
                if state.exact && !matches!(edge.basis, RelationshipBasis::ContentDigest { .. }) {
                    continue;
                }
                let other = if edge.first == i {
                    edge.second
                } else {
                    edge.first
                };
                ui.collapsing(graph.files[other].to_string(), |ui| {
                    match &edge.basis {
                        RelationshipBasis::RelatedMedia { evidence } => {
                            use app::analysis::media_associations::MediaAssociationBasis;
                            match evidence {
                                MediaAssociationBasis::LivePhotoFilenameCandidate => { ui.label(crate::i18n::tr("Possible Live Photo components: same folder and basename")); }
                                MediaAssociationBasis::LivePhotoDeclaredIdentifier { identifier, still_observation, movie_observation } => {
                                    ui.label(crate::i18n::tr("Shared Live Photo content identifier")); ui.monospace(identifier);
                                    ui.label(crate::textf!("Still field {} · movie field {}", "사진 관찰값 {} · 영상 관찰값 {}", still_observation.get(), movie_observation.get()));
                                }
                                MediaAssociationBasis::TakeoutDeclaredTitle { metadata } => {
                                    ui.label(crate::i18n::tr("Exported metadata references this filename")); ui.monospace(&metadata.title);
                                    if let Some(time) = metadata.reported_capture_seconds { ui.label(crate::textf!("Reported capture time (UTC seconds): {}", "외부 자료의 촬영 시각(UTC 초): {}", time)); }
                                    if let Some(point) = metadata.reported_location { ui.label(format!("{}, {} ({})", point.latitude, point.longitude, metadata.location_source.as_deref().unwrap_or(""))); }
                                    if metadata.zero_location_ambiguous { ui.weak(crate::i18n::tr("Zero coordinates may be an export placeholder")); }
                                }
                            }
                            ui.weak(crate::i18n::tr("Unconfirmed relationship"));
                        }
                        RelationshipBasis::ExternalMetadata {
                            metadata_file,
                            evidence,
                        } => {
                            ui.label(format!("XMP: {}", graph.files[*metadata_file]));
                            match evidence {
                                app::analysis::associations::AssociationBasis::XmpFilenameCandidate { ambiguous } => {
                                    ui.label(crate::i18n::tr(if *ambiguous {
                                        "Same-name XMP; multiple candidate originals"
                                    } else { "Same-name XMP sidecar candidate" }));
                                }
                                app::analysis::associations::AssociationBasis::XmpDeclaredDocumentIdentifier {
                                    identifier, source_observation, sidecar_observation,
                                } => {
                                    ui.label(crate::i18n::tr("Shared XMP document identifier"));
                                    ui.monospace(identifier);
                                    ui.label(crate::textf!("Source observation {} · sidecar observation {}", "원본 관찰값 {} · 사이드카 관찰값 {}", source_observation.get(), sidecar_observation.get()));
                                }
                            }
                            ui.weak(crate::i18n::tr("Unconfirmed relationship"));
                        }
                        RelationshipBasis::ContentDigest { algorithm, digest } => {
                            ui.label(format!("Recorded {algorithm:?}: {digest}"));
                        }
                        RelationshipBasis::SharedMetadata { key, value } => {
                            ui.label(format!(
                                "Shared claim: {key} = {}",
                                crate::inspectors::claim_brief(value)
                            ));
                            ui.weak(crate::i18n::tr("Unconfirmed relationship"));
                        }
                    }
                    if let Some(evidence) = state.page.as_ref().and_then(|page| page.evidence.get(edge_index)) {
                        ui.weak(format!("Group #{} · record #{} observations {:?} / claims {:?} ↔ record #{} observations {:?} / claims {:?}", evidence.group_id,evidence.first_record_id,evidence.first.observations.iter().map(|id|id.get()).collect::<Vec<_>>(),evidence.first.claims.iter().map(|id|id.get()).collect::<Vec<_>>(),evidence.second_record_id,evidence.second.observations.iter().map(|id|id.get()).collect::<Vec<_>>(),evidence.second.claims.iter().map(|id|id.get()).collect::<Vec<_>>()));
                    }
                    if ui.button(crate::i18n::tr("Select neighbor")).clicked() {
                        state.selected = Some(other);
                    }
                });
            }
        }
        let index_handle = state.index.clone();
        if let (Some(index), Some((focus, offset))) = (index_handle.clone(), browse) {
            self.task(
                ui.ctx(),
                "Loading relationship neighborhood",
                move || {
                    index
                        .lock()
                        .map_err(|_| std::io::Error::other("relationship index lock failed"))?
                        .neighborhood(focus, offset, 200)
                },
                |s, page| {
                    let state = &mut s.analysis.relationships;
                    state.graph = Some(page.graph.clone());
                    state.record_ids = page.record_ids.clone();
                    state.focus = page.focus;
                    state.selected = None;
                    state.page = Some(page);
                },
            );
        } else if let (Some(index), Some((filter, offset))) = (index_handle.clone(), lookup) {
            self.task(
                ui.ctx(),
                "Finding indexed relationship files",
                move || {
                    Ok((
                        index
                            .lock()
                            .map_err(|_| std::io::Error::other("relationship index lock failed"))?
                            .files(&filter, offset, 50)?,
                        offset,
                    ))
                },
                |s, (files, offset)| {
                    s.analysis.relationships.files = files;
                    s.analysis.relationships.file_offset = offset;
                },
            );
        } else if let (Some(index), Some(offset)) = (index_handle, group_page) {
            self.task(
                ui.ctx(),
                "Loading relationship groups",
                move || {
                    Ok((
                        index
                            .lock()
                            .map_err(|_| std::io::Error::other("relationship index lock failed"))?
                            .groups(offset, 50)?,
                        offset,
                    ))
                },
                |s, (groups, offset)| {
                    s.analysis.relationships.groups = groups;
                    s.analysis.relationships.group_offset = offset;
                },
            );
        }
        if let Some((scan, path)) = open {
            self.navigate_to_path(ui.ctx(), scan, path);
        }
    }
}

impl Drop for RelationshipsUi {
    fn drop(&mut self) {
        if let Some(control) = &self.control {
            control.cancel();
        }
    }
}

impl RelationshipsUi {
    pub(crate) fn cancel_active(&self) {
        if let Some(control) = &self.control {
            control.cancel();
        }
    }
}
