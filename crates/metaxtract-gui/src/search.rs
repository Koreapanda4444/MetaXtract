use crate::{
    desktop::{Desktop, Tab},
    inspectors::json_view,
};
use eframe::egui;
use metaxtract_app::{
    self as app,
    storage::{self as s, FilterQuery, SearchQuery},
};
use std::io;
#[derive(Default)]
pub struct SearchUi {
    pub text: String,
    pub pending: Option<std::time::Instant>,
    pub visual: crate::query_builder::VisualQuery,
    pub advanced: bool,
    pub json: String,
    pub name: String,
    pub filters: Vec<s::SavedFilter>,
    pub facets: Vec<(String, s::FacetPage)>,
    pub before: String,
    pub after: String,
    pub(crate) disk_comparison: crate::scoped_analysis::ComparisonUi,
    pub compare: bool,
}
impl Desktop {
    pub(crate) fn search_query(&self) -> io::Result<SearchQuery> {
        let scan = self
            .active_scan
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "select a scan"))?;
        let mut q = if self.search.advanced {
            if self.search.json.len() > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "typed query exceeds 64 KiB",
                ));
            }
            serde_json::from_str::<SearchQuery>(&self.search.json).map_err(io::Error::other)?
        } else {
            self.search
                .visual
                .query(scan, &self.search.text, self.records.order)?
        };
        q.records.scan_id = scan.clone();
        q.records.order = self.records.order;
        q.validate()?;
        Ok(q)
    }
    pub(crate) fn apply_search(&mut self, mut q: SearchQuery) {
        q.records.order = self.records.order;
        self.active_scan = Some(q.records.scan_id.clone());
        self.records = Default::default();
        self.records.order = q.records.order;
        self.records.mime_filter = q.records.mime.clone().unwrap_or_default();
        self.records.status_filter = q.records.status;
        self.analysis.metrics_loaded = false;
        self.records.query = Some(q);
        self.records.refresh = true;
        self.search.pending = None;
        self.tab = Tab::Records;
    }
    fn load_filter(&mut self, filter: FilterQuery) -> io::Result<()> {
        let scan = self
            .active_scan
            .clone()
            .ok_or_else(|| io::Error::other("select a scan"))?;
        let mut q = match filter {
            FilterQuery::Structured(q) => q,
            FilterQuery::Records(records) => {
                let mut q = SearchQuery::new(&scan, s::SearchExpression::All(vec![]));
                q.records = records;
                q
            }
            FilterQuery::Legacy { query, status } => {
                let mut q = app::analysis::search::parse(&scan, &query)?;
                match status.to_ascii_lowercase().as_str() {
                    "" | "all" => {}
                    "ok" | "success" => {
                        q.records.status = Some(app::schema::ExtractionStatus::Complete)
                    }
                    "error" | "failed" => {
                        q.records.status = Some(app::schema::ExtractionStatus::Failed)
                    }
                    "warning" | "partial" => {
                        q.records.status = Some(app::schema::ExtractionStatus::Partial)
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "legacy status requires manual review; original filter is retained",
                        ));
                    }
                };
                q
            }
        };
        q.records.scan_id = scan;
        q.validate()?;
        self.search.json = serde_json::to_string_pretty(&q).map_err(io::Error::other)?;
        self.search.advanced = false;
        self.search.text.clear();
        self.search.visual.load(q.clone());
        self.apply_search(q);
        Ok(())
    }
    fn refresh_filters(&mut self, ctx: &egui::Context, older: bool) {
        if let Some(case) = self.case.clone() {
            let after = if older {
                self.search.filters.last().map(|f| f.name.clone())
            } else {
                None
            };
            self.task(
                ctx,
                crate::i18n::tr("Loading filters"),
                move || case.filters(after.as_deref(), 128),
                |app, filters| app.search.filters = filters,
            );
        }
    }
    pub fn search_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.search.compare, false, crate::i18n::tr("Search"));
            ui.selectable_value(
                &mut self.search.compare,
                true,
                crate::i18n::tr("Compare scans"),
            );
        });
        ui.separator();
        if self.search.compare {
            self.comparison_view(ui);
            return;
        }
        crate::components::heading(ui, crate::i18n::tr("Structured metadata search"));
        if self.active_scan.is_none() {
            ui.label(crate::i18n::tr("Select a scan first."));
            return;
        }
        ui.label(crate::i18n::tr("Examples"));
        let visual_query = (!self.search.advanced).then(|| self.search_query());
        let toggle = ui.checkbox(
            &mut self.search.advanced,
            crate::i18n::tr("Typed query JSON (AND/OR/NOT)"),
        );
        if toggle.changed() {
            if self.search.advanced {
                match visual_query
                    .unwrap_or_else(|| self.search_query())
                    .and_then(|q| serde_json::to_string_pretty(&q).map_err(io::Error::other))
                {
                    Ok(json) => self.search.json = json,
                    Err(e) => {
                        self.search.advanced = false;
                        self.report_error(e);
                    }
                }
            } else {
                let result = serde_json::from_str::<SearchQuery>(&self.search.json)
                    .map_err(io::Error::other)
                    .and_then(|q| {
                        q.validate()?;
                        Ok(q)
                    });
                match result {
                    Ok(q) => {
                        self.search.visual.load(q);
                        self.search.text.clear();
                    }
                    Err(e) => {
                        self.search.advanced = true;
                        self.report_error(e);
                    }
                }
            }
        }
        if self.search.advanced {
            ui.add(
                egui::TextEdit::multiline(&mut self.search.json)
                    .desired_rows(7)
                    .desired_width(f32::INFINITY)
                    .code_editor(),
            );
        } else {
            ui.add(
                egui::TextEdit::singleline(&mut self.search.text)
                    .hint_text(crate::i18n::tr("Text or search expression"))
                    .desired_width(f32::INFINITY),
            );
            self.search.visual.ui(ui);
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !self.busy,
                    crate::components::button(crate::i18n::tr("Apply")),
                )
                .clicked()
            {
                match self.search_query() {
                    Ok(q) => self.apply_search(q),
                    Err(e) => self.report_error(e),
                }
            }
            if ui
                .add_enabled(
                    !self.busy,
                    crate::components::button(crate::i18n::tr("Summarize matches")),
                )
                .clicked()
            {
                match (self.case.clone(), self.search_query()) {
                    (Some(case), Ok(q)) => self.task(
                        ui.ctx(),
                        crate::i18n::tr("Counting search facets"),
                        move || {
                            let revision = case.info()?.revision;
                            let mut facets = vec![];
                            for (name, field) in [
                                ("mime", s::FacetField::Mime),
                                ("status", s::FacetField::Status),
                                ("claim", s::FacetField::ClaimKey),
                                ("tag", s::FacetField::Tag),
                            ] {
                                facets.push((name.into(), case.search_facets(&q, field, 32)?));
                            }
                            if case.info()?.revision != revision {
                                return Err(io::Error::other("case changed; retry facet summary"));
                            }
                            Ok(facets)
                        },
                        |app, facets| app.search.facets = facets,
                    ),
                    (_, Err(e)) => self.status = e.to_string(),
                    _ => {}
                }
            }
        });
        for (name, page) in &self.search.facets {
            ui.collapsing(
                format!(
                    "{name} · {} groups{}",
                    page.values.len(),
                    if page.more {
                        " (more; narrow query)"
                    } else {
                        ""
                    }
                ),
                |ui| {
                    for v in &page.values {
                        ui.label(format!("{} · {}", v.records, v.value));
                    }
                },
            );
        }
        ui.separator();
        crate::components::heading(ui, crate::i18n::tr("Saved filters"));
        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.search.name);
            if ui
                .add_enabled(
                    !self.busy && !self.readonly && !self.search.name.is_empty(),
                    crate::components::button(crate::i18n::tr("Save current")),
                )
                .clicked()
            {
                match (self.case.clone(), self.search_query()) {
                    (Some(case), Ok(q)) => {
                        let name = self.search.name.clone();
                        self.task(
                            ui.ctx(),
                            crate::i18n::tr("Saving filter"),
                            move || {
                                case.save_filter(&name, &FilterQuery::Structured(q))?;
                                Ok((case.info()?, case.filters(None, 128)?))
                            },
                            |app, (info, filters)| {
                                app.info = Some(info);
                                app.search.filters = filters;
                            },
                        );
                    }
                    (_, Err(e)) => self.status = e.to_string(),
                    _ => {}
                }
            }
            if ui
                .add_enabled(
                    !self.busy,
                    crate::components::button(crate::i18n::tr("Reload")),
                )
                .clicked()
            {
                self.refresh_filters(ui.ctx(), false);
            }
            if ui
                .add_enabled(
                    !self.busy && self.search.filters.len() == 128,
                    crate::components::button(crate::i18n::tr("More")),
                )
                .clicked()
            {
                self.refresh_filters(ui.ctx(), true);
            }
        });
        let mut load = None;
        let mut remove = None;
        for (i, filter) in self.search.filters.iter().enumerate() {
            ui.push_id(i, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!self.busy, crate::components::button(&filter.name))
                        .clicked()
                    {
                        load = Some(filter.query.clone());
                    }
                    if ui
                        .add_enabled(
                            !self.busy && !self.readonly,
                            crate::components::button(crate::i18n::tr("Delete")),
                        )
                        .clicked()
                    {
                        remove = Some(filter.name.clone());
                    }
                });
            });
        }
        if let Some(query) = load
            && let Err(e) = self.load_filter(query)
        {
            self.status = e.to_string();
        }
        for filter in &self.search.filters {
            if matches!(filter.query, FilterQuery::Legacy { .. }) {
                ui.collapsing(
                    crate::textf!("Legacy criteria · {}", "이전 조건 · {}", filter.name),
                    |ui| json_view(ui, &filter.query),
                );
            }
        }
        if let (Some(name), Some(case)) = (remove, self.case.clone()) {
            self.task(
                ui.ctx(),
                crate::i18n::tr("Removing filter"),
                move || {
                    case.remove_filter(&name)?;
                    Ok((case.info()?, case.filters(None, 128)?))
                },
                |app, (info, filters)| {
                    app.info = Some(info);
                    app.search.filters = filters;
                },
            );
        }
    }
    fn comparison_view(&mut self, ui: &mut egui::Ui) {
        self.scoped_comparison_view(ui);
    }
}

pub(crate) fn scan_picker(
    ui: &mut egui::Ui,
    id: &str,
    label: &str,
    value: &mut String,
    scans: &[s::ScanInfo],
) {
    let title = scans
        .iter()
        .find(|s| &s.id == value)
        .map(scan_label)
        .unwrap_or_else(|| "Select scan".into());
    egui::ComboBox::from_id_salt(id)
        .selected_text(format!("{label}: {title}"))
        .width(290.0)
        .show_ui(ui, |ui| {
            for scan in scans {
                ui.selectable_value(value, scan.id.clone(), scan_label(scan))
                    .on_hover_text(&scan.id);
            }
        });
}
fn scan_label(scan: &s::ScanInfo) -> String {
    format!(
        "{} · {} · {} files · {:?}",
        crate::formatting::unix_seconds(i128::from(scan.started_ms) / 1000),
        scan.source,
        scan.record_count,
        scan.status
    )
}
