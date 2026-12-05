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
    title: String,
    analyst: String,
    baseline: String,
    signing: bool,
    allow_signature_invalidation: bool,
    property_mask: u32,
    trusted: bool,
    name: String,
    password: app::Zeroizing<String>,
    pub(crate) result: Option<serde_json::Value>,
    after: i64,
}
impl Default for WorkflowsUi {
    fn default() -> Self {
        Self {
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
            title: crate::i18n::tr("Metadata investigation").into(),
            analyst: String::new(),
            baseline: String::new(),
            signing: false,
            allow_signature_invalidation: false,
            property_mask: 63,
            trusted: true,
            name: "analyst".into(),
            password: app::Zeroizing::new(String::new()),
            result: None,
            after: 0,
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
    pub fn workflow_path(&mut self, field: Field, …5007 tokens truncated…    }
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

    fn read_profile(&self) -> io::Result<RedactionProfile> {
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
        let name = self.workflows.name.clone();
        let signing = self.workflows.signing;
        let trusted = self.workflows.trusted;
        let allow_signature_invalidation = self.workflows.allow_signature_invalidation;
        let property_mask = self.workflows.property_mask;
        let after = self.workflows.after;
        let password = std::mem::take(&mut self.workflows.password);
        self.workflows.result = None;
        self.task(ctx,crate::i18n::tr("Running workflow"),move || {
            let path=|f:Field|paths.get(&f.index()).ok_or_else(||io::Error::other(crate::i18n::tr("Required path is missing")));
            let case=||workspace.as_ref().ok_or_else(||io::Error::other(crate::i18n::tr("Open a case")));
            let identity=||w::identity(path(Field::Key)?,&name,&password);
            let public=||if trusted {w::read_text(path(Field::Public)?,16384).map(Some)}else{Ok(None)};
            match action {
                18=>{let mut request=app::sanitize::SanitizeRequest::new(path(Field::Input)?.clone(),path(Field::Output)?.clone());request.allow_signature_invalidation=allow_signature_invalidation;request.options.sanitize_property_mask=property_mask;value(app::sanitize::create_copy(&request,app::core::scan::ScanControl::new())?)},
                0=>value(a::export::export_records(case()?,query.as_ref().expect("prepared query"),path(Field::Output)?,if format==0{a::export::ExportFormat::Jsonl}else{a::export::ExportFormat::Csv},profile.as_ref(),Default::default())?),
                1=>{w::write_json(path(Field::Output)?,&profile.expect("prepared profile"))?;value(serde_json::json!({"profile_saved":true}))},
                2=> {
                    let case=case()?;let mut options=w::report_options(&title,&analyst)?;options.redaction=profile;
                    let baseline=if baseline.trim().is_empty(){None}else{Some(app::collect(case,&a::search::parse(&baseline,"")?)?)};
                    let signer=if signing{Some(identity()?)}else{None};
                    if signing {let receipt=path(Field::Receipt)?;if receipt.exists() || receipt==path(Field::Output)? {return Err(io::Error::other(crate::i18n::tr("Use a separate new receipt path")));}}
                    let report=a::reporting::build_report(case,query.as_ref().expect("prepared query"),&options,baseline.as_deref(),None,Default::default())?;
                    let output=a::reporting::write_report(&report,path(Field::Output)?,if format==0 {a::reporting::ReportFormat::Html}else{a::reporting::ReportFormat::Json},signer.as_ref(),Default::default())?;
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
        },|s,out|match out {
            Outcome::Value(v)=>s.workflows.result=Some(v),
            Outcome::Open(case,info,history)=>s.loaded(case,info,history),
            Outcome::Imported(v,info,history,scan)=>{s.info=Some(info);s.scans=history.items;s.history_next=history.next;s.active_scan=scan;s.records=Default::default();s.analysis.metrics_loaded=false;s.workflows.result=Some(v);}
        });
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
