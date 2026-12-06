//! Offline assessments through the bundled parser process. Callers supply only
//! private snapshots; original rechecks and case publication stay in the app.
use crate::schema::{ExtractionRecord, SourceDescriptor};
pub use metaxtract_native::{C2paTrustPolicy, ParserLimits};
use std::path::PathBuf;

pub struct C2paSnapshot {
    pub path: PathBuf,
    pub source: SourceDescriptor,
    pub sha256: Vec<u8>,
}
pub struct C2paPolicySnapshot {
    pub id: String,
    pub evaluation_time_unix: i64,
    pub anchors: C2paSnapshot,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct C2paWorkerAssessment {
    pub record: ExtractionRecord,
    pub trust_anchor_count: usize,
}
