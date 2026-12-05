//! Whole-query relationships backed by a temporary SQLite index. Display pages
//! never define the analysis scope, and shared groups are not expanded to cliques.
use crate::{AnalysisLimits, check_record, encoded_size, invalid, relationships::*, schema::*};
use metaxtract_storage::{AccessMode, CaseWorkspace, SearchQuery};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

fn sql(error: rusqlite::Error) -> io::Error {
    io::Error::other(error)
}
fn json<T: Serialize>(value: &T) -> io::Result<String> {
    serde_json::to_string(value).map_err(io::Error::other)
}
fn decoded<T: serde::de::DeserializeOwned>(value: &str) -> io::Result<T> {
    serde_json::from_str(value).map_err(io::Error::other)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct IndexLimits {
    pub max_records: u64,
    pub max_groups: u64,
    pub max_memberships: u64,
    pub max_disk_bytes: u64,
    pub max_input_bytes: u64,
    pub max_record_bytes: usize,
    pub max_wall_time_ms: u64,
    pub max_display_edges: usize,
    pub max_display_bytes: usize,
}
impl Default for IndexLimits {
    fn default() -> Self {
        Self {
            max_records: 5_000_000,
            max_groups: 5_000_000,
            max_memberships: 50_000_000,
            max_disk_bytes: 4 * 1024 * 1024 * 1024,
            max_input_bytes: 100 * 1024 * 1024 * 1024,
            max_record_bytes: 16 * 1024 * 1024,
            max_wall_time_ms: 300_000,
            max_display_edges: 4000,
            max_display_bytes: 16 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Default)]
pub struct IndexControl {
    cancelled: Arc<AtomicBool>,
    total: Arc<AtomicU64>,
    indexed: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct IndexProgress {
    pub total: u64,
    pub indexed: u64,
    pub input_bytes: u64,
    pub cancelled: bool,
}
impl IndexControl {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
    pub fn progress(&self) -> IndexProgress {
        IndexProgress {
            total: self.total.load(Ordering::Relaxed),
            indexed: self.indexed.load(Ordering::Relaxed),
            input_bytes: self.bytes.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
        }
    }
    fn checkpoint(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                format!(
                    "Relationship indexing cancelled after {} of {} records; no complete index published",
                    self.indexed.load(Ordering::Relaxed),
                    self.total.load(Ordering::Relaxed)
                ),
            ))
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexSummary {
    pub case_id: String,
    pub query: SearchQuery,
    pub scan_id: String,
    pub revision: u64,
    pub matched_records: u64,
    pub indexed_records: u64,
    pub complete_records: u64,
    pub partial_records: u64,
    pub unsupported_records: u64,
    pub failed_records: u64,
    pub total_groups: u64,
    pub relationship_groups: u64,
    pub memberships: u64,
    pub input_bytes: u64,
    pub disk_bytes: u64,
    pub elapsed_ms: u64,
    pub complete: bool,
    pub scope: String,
    pub interpretation: String,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub enum Focus {
    #[default]
    All,
    Record(i64),
    Group(i64),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexedFile {
    pub record_id: i64,
    pub path: EvidencePath,
    pub relationship_groups: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexedGroup {
    pub group_id: i64,
    pub kind: String,
    pub label: String,
    pub members: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MemberEvidence {
    pub observations: Vec<ObservationId>,
    pub claims: Vec<ClaimId>,
    pub has_identifier: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EdgeEvidence {
    pub edge_index: usize,
    pub group_id: i64,
    pub first_record_id: i64,
    pub second_record_id: i64,
    pub first: MemberEvidence,
    pub second: MemberEvidence,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Neighborhood {
    #[serde(flatten)]
    pub graph: RelationshipGraph,
    pub summary: IndexSummary,
    pub record_ids: Vec<i64>,
    pub evidence: Vec<EdgeEvidence>,
    pub focus: Focus,
    pub offset: u64,
    pub next_offset: Option<u64>,
    pub total: u64,
    pub edge_limit_reached: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum GroupBasis {
    Digest {
        algorithm: DigestAlgorithm,
        digest: String,
    },
    Metadata {
        key: CanonicalKey,
        value: NormalizedValue,
    },
    XmpName {
        target: String,
    },
    XmpId {
        identifier: String,
    },
    LiveName {
        stem: String,
    },
    LiveId {
        identifier: String,
    },
    Takeout {
        metadata: crate::media_associations::TakeoutMetadata,
        target: String,
    },
}
impl GroupBasis {
    fn kind(&self) -> i64 {
        match self {
            Self::Digest { .. } => 0,
            Self::Metadata { .. } => 1,
            Self::XmpName { .. } => 2,
            Self::XmpId { .. } => 3,
            Self::LiveName { .. } => 4,
            Self::LiveId { .. } => 5,
            Self::Takeout { .. } => 6,
        }
    }
    fn label(&self) -> String {
        match self {
            Self::Digest { algorithm, digest } => format!("{algorithm:?} {digest}"),
            Self::Metadata { key, value } => format!(
                "{key} = {}",
                serde_json::to_string(value).unwrap_or_default()
            ),
            Self::XmpName { target } => format!("XMP filename: {target}"),
            Self::XmpId { identifier } => format!("XMP identifier: {identifier}"),
            Self::LiveName { stem } => format!("Live Photo filename: {stem}"),
            Self::LiveId { identifier } => format!("Live Photo identifier: {identifier}"),
            Self::Takeout { metadata, .. } => format!("Takeout title: {}", metadata.title),
        }
    }
}
struct Feature {
    basis: GroupBasis,
    role: i64,
    evidence: MemberEvidence,
}
fn feature(
    features: &mut BTreeMap<String, Feature>,
    key: String,
    basis: GroupBasis,
    role: i64,
    evidence: MemberEvidence,
) {
    let feature = features.entry(format!("{key}\0{role}")).or_insert(Feature {
        basis,
        role,
        evidence: MemberEvidence::default(),
    });
    feature.evidence.observations.extend(evidence.observations);
    feature.evidence.claims.extend(evidence.claims);
    feature.evidence.has_identifier |= evidence.has_identifier;
}
fn features(record: &ExtractionRecord, record_id: i64) -> io::Result<BTreeMap<String, Feature>> {
    let mut features = BTreeMap::new();
    for digest in &record.digests {
        if !matches!(
            digest.algorithm,
            DigestAlgorithm::Sha256 | DigestAlgorithm::Blake3
        ) {
            continue;
        }
        if digest.bytes.len() != 32 {
            return Err(invalid("invalid relationship digest length"));
        }
        let digest_text = crate::hex(&digest.bytes);
        feature(
            &mut features,
            format!(
                "digest:{:?}:{digest_text}:{}",
                digest.algorithm, record.source.identity.size_bytes
            ),
            GroupBasis::Digest {
                algorithm: digest.algorithm.clone(),
                digest: digest_text,
            },
            0,
            MemberEvidence::default(),
        );
    }
    for claim in &record.claims {
        if claim.resolution == ClaimResolution::Rejected
            || matches!(claim.value, NormalizedValue::Null)
        {
            continue;
        }
        feature(
            &mut features,
            format!("claim:{}:{}", claim.key, json(&claim.value)?),
            GroupBasis::Metadata {
                key: claim.key.clone(),
                value: claim.value.clone(),
            },
            0,
            MemberEvidence {
                claims: vec![claim.id],
                observations: claim.supporting_observations.clone(),
                has_identifier: false,
            },
        );
    }
    if record.source.path.depth() != 0 || record.source.kind != SourceKind::File {
        return Ok(features);
    }
    let path = record.source.path.root_path().as_str();
    let sidecar = crate::associations::sidecar(record);
    let exported = record
        .observations
        .iter()
        .any(|o| o.provenance.parser.id == "metadata.export");
    if sidecar {
        if path.to_ascii_lowercase().ends_with(".xmp") {
            let target = &path[..path.len() - 4];
            feature(
                &mut features,
                format!("xmp-name:{target}"),
                GroupBasis::XmpName {
                    target: target.into(),
                },
                1,
                MemberEvidence::default(),
            );
        }
    } else if !exported {
        feature(
            &mut features,
            format!("xmp-name:{path}"),
            GroupBasis::XmpName {
                target: path.into(),
            },
            0,
            MemberEvidence::default(),
        );
        let (parent, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        if let Some((stem, _)) = leaf.rsplit_once('.') {
            let target = if parent.is_empty() {
                stem.to_owned()
            } else {
                format!("{parent}/{stem}")
            };
            feature(
                &mut features,
                format!("xmp-name:{target}"),
                GroupBasis::XmpName { target },
                0,
                MemberEvidence::default(),
            );
        }
    }
    if sidecar || !exported {
        for (identifier, observation) in crate::associations::identifiers(record) {
            feature(
                &mut features,
                format!("xmp-id:{identifier}"),
                GroupBasis::XmpId { identifier },
                if sidecar { 1 } else { 0 },
                MemberEvidence {
                    observations: vec![observation],
                    ..Default::default()
                },
            );
        }
    }
    if exported {
        if let Ok(Some(metadata)) = crate::media_associations::takeout_metadata(record) {
            let parent = path.rsplit_once('/').map(|p| p.0).unwrap_or("");
            let target = if parent.is_empty() {
                metadata.title.clone()
            } else {
                format!("{parent}/{}", metadata.title)
            };
            feature(
                &mut features,
                format!("takeout:{target}:{record_id}"),
                GroupBasis::Takeout {
                    metadata: metadata.clone(),
                    target,
                },
                1,
                MemberEvidence {
                    observations: vec![metadata.packet_observation],
                    ..Default::default()
                },
            );
        }
        return Ok(features);
    }
    if let Some(still) = crate::media_associations::media_kind(record) {
        let ids = crate::media_associations::content_ids(record);
        let role = if still { 0 } else { 1 };
        let stem = path.rsplit_once('.').map(|p| p.0).unwrap_or(path);
        feature(
            &mut features,
            format!("live-name:{stem}"),
            GroupBasis::LiveName { stem: stem.into() },
            role,
            MemberEvidence {
                has_identifier: !ids.is_empty(),
                ..Default::default()
            },
        );
        for (identifier, observation) in ids {
            feature(
                &mut features,
                format!("live-id:{identifier}"),
                GroupBasis::LiveId { identifier },
                role,
                MemberEvidence {
                    observations: vec![observation],
                    has_identifier: true,
                    ..Default::default()
                },
            );
        }
    }
    Ok(features)
}

pub struct RelationshipIndex {
    conn: Connection,
    _file: tempfile::NamedTempFile,
    source_path: PathBuf,
    summary: IndexSummary,
    limits: IndexLimits,
}
const ACTIVE: &str = "((g.kind<2 AND g.members>1) OR (g.kind>=2 AND g.sources>0 AND g.targets>0)) AND (g.kind<>4 OR EXISTS(SELECT 1 FROM members s JOIN members t ON s.group_id=t.group_id WHERE s.group_id=g.id AND s.role=0 AND t.role=1 AND NOT(s.has_ids=1 AND t.has_ids=1)))";
const LINK: &str = "a.record_id<>b.record_id AND (g.kind<2 OR a.role<>b.role) AND (g.kind<>4 OR NOT(a.has_ids=1 AND b.has_ids=1))";
fn disk_bytes(conn: &Connection) -> io::Result<u64> {
    let pages: u64 = conn
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .map_err(sql)?;
    let size: u64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .map_err(sql)?;
    Ok(pages.saturating_mul(size))
}

pub fn build_index(
    case: &CaseWorkspace,
    query: &SearchQuery,
    control: &IndexControl,
    limits: IndexLimits,
) -> io::Result<RelationshipIndex> {
    if limits.max_disk_bytes < 4096
        || limits.max_record_bytes == 0
        || limits.max_wall_time_ms == 0
        || limits.max_display_edges > 100_000
        || limits.max_display_bytes == 0
    {
        return Err(invalid(
            "invalid relationship disk, record, deadline, or display-edge policy",
        ));
    }
    let started = Instant::now();
    let info = case.info()?;
    let total = case.count_search(query)?;
    control.indexed.store(0, Ordering::Relaxed);
    control.bytes.store(0, Ordering::Relaxed);
    control.total.store(total, Ordering::Relaxed);
    control.checkpoint()?;
    if total > limits.max_records {
        return Err(invalid(
            "whole-query relationship record budget exceeded; no complete index published",
        ));
    }
    let file = tempfile::NamedTempFile::new()?;
    let mut conn = Connection::open(file.path()).map_err(sql)?;
    conn.execute_batch(&format!(
        "PRAGMA page_size=4096; PRAGMA max_page_count={};",
        limits.max_disk_bytes / 4096
    ))
    .map_err(sql)?;
    conn.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-4096; PRAGMA temp_store=FILE;
    CREATE TABLE records(id INTEGER PRIMARY KEY,path TEXT NOT NULL UNIQUE,path_json TEXT NOT NULL,source_eligible INTEGER NOT NULL);
    CREATE TABLE groups(id INTEGER PRIMARY KEY,key TEXT NOT NULL UNIQUE,kind INTEGER NOT NULL,basis TEXT NOT NULL,target TEXT,members INTEGER NOT NULL DEFAULT 0,sources INTEGER NOT NULL DEFAULT 0,targets INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE members(group_id INTEGER NOT NULL,record_id INTEGER NOT NULL,role INTEGER NOT NULL,evidence TEXT NOT NULL,has_ids INTEGER NOT NULL,PRIMARY KEY(group_id,record_id,role));
    CREATE INDEX by_record ON members(record_id,group_id);CREATE INDEX by_path ON records(path);").map_err(sql)?;
    let mut summary=IndexSummary{case_id:info.case_id.clone(),query:query.clone(),scan_id:query.records.scan_id.clone(),revision:info.revision,matched_records:total,indexed_records:0,complete_records:0,partial_records:0,unsupported_records:0,failed_records:0,total_groups:0,relationship_groups:0,memberships:0,input_bytes:0,disk_bytes:0,elapsed_ms:0,complete:false,scope:"All records matching the exact query/selection; 128-record input pages; display pages do not limit analysis".into(),interpretation:"Recorded digest equality is distinct from shared metadata and unconfirmed XMP/Live Photo/Takeout associations. Original observations and claims remain separate.".into()};
    let mut cursor = None;
    loop {
        control.checkpoint()?;
        if started.elapsed().as_millis() > u128::from(limits.max_wall_time_ms) {
            return Err(invalid(
                "relationship index time budget exceeded; no complete index published",
            ));
        }
        if case.info()?.revision != info.revision {
            return Err(invalid(
                "case changed during relationship indexing; rebuild the whole query",
            ));
        }
        let page = case.search_records(query, cursor.as_ref(), 128)?;
        let tx = conn.transaction().map_err(sql)?;
        for header in page.items {
            control.checkpoint()?;
            let record = case
                .record(header.id)?
                .ok_or_else(|| invalid("relationship source record disappeared"))?;
            check_record(
                &record,
                AnalysisLimits {
                    max_bytes: limits.max_record_bytes,
                    ..Default::default()
                },
            )?;
            let size = encoded_size(&record, limits.max_record_bytes)? as u64;
            summary.input_bytes = summary.input_bytes.saturating_add(size);
            if summary.input_bytes > limits.max_input_bytes {
                return Err(invalid(
                    "relationship input I/O budget exceeded; no complete index published",
                ));
            }
            tx.execute(
                "INSERT INTO records(id,path,path_json,source_eligible)VALUES(?1,?2,?3,?4)",
                params![
                    header.id,
                    record.source.path.to_string(),
                    json(&record.source.path)?,
                    record.source.path.depth() == 0
                        && record.source.kind == SourceKind::File
                        && !record
                            .observations
                            .iter()
                            .any(|o| o.provenance.parser.id == "metadata.export")
                ],
            )
            .map_err(sql)?;
            match record.status {
                ExtractionStatus::Complete => summary.complete_records += 1,
                ExtractionStatus::Partial => summary.partial_records += 1,
                ExtractionStatus::Unsupported => summary.unsupported_records += 1,
                ExtractionStatus::Failed => summary.failed_records += 1,
            }
            for (key, feature) in features(&record, header.id)? {
                let key = key.rsplit_once('\0').map(|v| v.0).unwrap_or(&key);
                summary.total_groups += tx
                    .execute(
                        "INSERT OR IGNORE INTO groups(key,kind,basis,target)VALUES(?1,?2,?3,?4)",
                        params![
                            key,
                            feature.basis.kind(),
                            json(&feature.basis)?,
                            match &feature.basis {
                                GroupBasis::Takeout { target, .. } => Some(target.as_str()),
                                _ => None,
                            }
                        ],
                    )
                    .map_err(sql)? as u64;
                let id: i64 = tx
                    .query_row("SELECT id FROM groups WHERE key=?1", [key], |r| r.get(0))
                    .map_err(sql)?;
                summary.memberships+=tx.execute("INSERT OR IGNORE INTO members(group_id,record_id,role,evidence,has_ids)VALUES(?1,?2,?3,?4,?5)",params![id,header.id,feature.role,json(&feature.evidence)?,feature.evidence.has_identifier]).map_err(sql)? as u64;
            }
            summary.indexed_records += 1;
            control
                .indexed
                .store(summary.indexed_records, Ordering::Relaxed);
            control.bytes.store(summary.input_bytes, Ordering::Relaxed);
            if summary.total_groups > limits.max_groups
                || summary.memberships > limits.max_memberships
            {
                return Err(invalid(
                    "relationship group/membership budget exceeded; no complete index published",
                ));
            }
        }
        tx.commit().map_err(sql)?;
        if disk_bytes(&conn)? > limits.max_disk_bytes {
            return Err(invalid(
                "relationship temporary disk budget exceeded; no complete index published",
            ));
        }
        if page.next.is_none() {
            break;
        }
        cursor = page.next;
    }
    control.checkpoint()?;
    // Resolve Takeout titles in SQL, without holding records or candidate sets in RAM.
    conn.execute_batch("INSERT OR IGNORE INTO members(group_id,record_id,role,evidence,has_ids)
      SELECT g.id,r.id,0,'{\"observations\":[],\"claims\":[],\"has_identifier\":false}',0 FROM groups g JOIN records r ON r.path=g.target WHERE g.kind=6 AND r.source_eligible=1;
      DELETE FROM members WHERE role=2;
      DELETE FROM groups WHERE NOT EXISTS(SELECT 1 FROM members m WHERE m.group_id=groups.id);
      UPDATE groups SET members=(SELECT count(*) FROM members m WHERE m.group_id=groups.id),sources=(SELECT count(*) FROM members m WHERE m.group_id=groups.id AND m.role=0),targets=(SELECT count(*) FROM members m WHERE m.group_id=groups.id AND m.role=1);").map_err(sql)?;
    summary.total_groups = conn
        .query_row("SELECT count(*) FROM groups", [], |r| r.get(0))
        .map_err(sql)?;
    summary.relationship_groups = conn
        .query_row(
            &format!("SELECT count(*) FROM groups g WHERE {ACTIVE}"),
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    summary.memberships = conn
        .query_row("SELECT count(*) FROM members", [], |r| r.get(0))
        .map_err(sql)?;
    summary.disk_bytes = disk_bytes(&conn)?;
    summary.elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    if summary.disk_bytes > limits.max_disk_bytes || summary.memberships > limits.max_memberships {
        return Err(invalid(
            "relationship finalized disk/membership budget exceeded; no complete index published",
        ));
    }
    if case.info()?.revision != info.revision {
        return Err(invalid(
            "case changed before relationship index publication; rebuild",
        ));
    }
    if summary.indexed_records != total {
        return Err(invalid(
            "relationship query coverage changed; no complete index published",
        ));
    }
    control.checkpoint()?;
    if started.elapsed().as_millis() > u128::from(limits.max_wall_time_ms) {
        return Err(invalid(
            "relationship index publication exceeded its deadline; no complete index published",
        ));
    }
    summary.complete = true;
    Ok(RelationshipIndex {
        conn,
        _file: file,
        source_path: case.path().to_owned(),
        summary,
        limits,
    })
}

impl RelationshipIndex {
    pub fn summary(&self) -> &IndexSummary {
        &self.summary
    }
    fn current(&self) -> io::Result<()> {
        let case = CaseWorkspace::open(&self.source_path, AccessMode::ReadOnly)?;
        let info = case.info()?;
        if info.case_id != self.summary.case_id || info.revision != self.summary.revision {
            return Err(invalid(
                "case changed since relationship indexing; rebuild before browsing this snapshot",
            ));
        }
        Ok(())
    }
    pub fn files(&self, filter: &str, offset: u64, limit: usize) -> io::Result<Vec<IndexedFile>> {
        self.current()?;
        if !(1..=200).contains(&limit) || filter.len() > 4096 {
            return Err(invalid(
                "relationship file page must contain 1..200 rows and a bounded filter",
            ));
        }
        let mut statement=self.conn.prepare(&format!("SELECT r.id,r.path_json,(SELECT count(*) FROM members m JOIN groups g ON g.id=m.group_id WHERE m.record_id=r.id AND ({ACTIVE})) FROM records r WHERE instr(r.path,?1)>0 ORDER BY r.path,r.id LIMIT ?2 OFFSET ?3")).map_err(sql)?;
        let rows = statement
            .query_map(
                params![
                    filter,
                    limit as i64,
                    i64::try_from(offset).map_err(|_| invalid("page offset too large"))?
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u64>(2)?,
                    ))
                },
            )
            .map_err(sql)?;
        let mut result = Vec::new();
        for row in rows {
            let (id, path, groups) = row.map_err(sql)?;
            result.push(IndexedFile {
                record_id: id,
                path: decoded(&path)?,
                relationship_groups: groups,
            });
        }
        Ok(result)
    }
    pub fn groups(&self, offset: u64, limit: usize) -> io::Result<Vec<IndexedGroup>> {
        self.current()?;
        if !(1..=200).contains(&limit) {
            return Err(invalid("relationship group page must contain 1..200 rows"));
        }
        let mut statement=self.conn.prepare(&format!("SELECT g.id,g.kind,g.basis,g.members FROM groups g WHERE {ACTIVE} ORDER BY g.id LIMIT ?1 OFFSET ?2")).map_err(sql)?;
        let rows = statement
            .query_map(
                params![
                    limit as i64,
                    i64::try_from(offset).map_err(|_| invalid("page offset too large"))?
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                    ))
                },
            )
            .map_err(sql)?;
        let mut result = vec![];
        for row in rows {
            let (id, kind, basis, members) = row.map_err(sql)?;
            let basis: GroupBasis = decoded(&basis)?;
            result.push(IndexedGroup {
                group_id: id,
                kind: match kind {
                    0 => "ContentDigest",
                    1 => "SharedMetadata",
                    2 | 3 => "ExternalMetadata",
                    _ => "RelatedMedia",
                }
                .into(),
                label: {
                    let label = basis.label();
                    if label.chars().count() > 1024 {
                        format!(
                            "{}… [full value retained in indexed evidence]",
                            label.chars().take(1024).collect::<String>()
                        )
                    } else {
                        label
                    }
                },
                members,
            });
        }
        Ok(result)
    }
    pub fn neighborhood(
        &self,
        focus: Focus,
        offset: u64,
        limit: usize,
    ) -> io::Result<Neighborhood> {
        self.current()?;
        if !(3..=200).contains(&limit) {
            return Err(invalid(
                "relationship display page must contain 3..200 nodes",
            ));
        }
        let offset_i64 = i64::try_from(offset).map_err(|_| invalid("page offset too large"))?;
        let mut anchors = vec![];
        let candidate_sql = match focus {
            Focus::All => "SELECT id FROM records".to_owned(),
            Focus::Record(id) => {
                if !self
                    .conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM records WHERE id=?1)",
                        [id],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(sql)?
                {
                    return Err(invalid("record is outside the indexed query scope"));
                }
                anchors.push(id);
                format!(
                    "SELECT DISTINCT b.record_id AS id FROM members a JOIN groups g ON g.id=a.group_id JOIN members b ON b.group_id=g.id WHERE a.record_id={id} AND ({ACTIVE}) AND ({LINK})"
                )
            }
            Focus::Group(id) => {
                let kind = self
                    .conn
                    .query_row(
                        &format!("SELECT kind FROM groups g WHERE g.id=?1 AND ({ACTIVE})"),
                        [id],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(sql)?
                    .ok_or_else(|| {
                        invalid("relationship group is absent or has no eligible relationship")
                    })?;
                if kind < 2 {
                    anchors.push(self.conn.query_row("SELECT m.record_id FROM members m JOIN records r ON r.id=m.record_id WHERE m.group_id=?1 ORDER BY r.path,r.id LIMIT 1",[id],|r|r.get(0)).map_err(sql)?);
                } else {
                    for role in [0, 1] {
                        anchors.push(self.conn.query_row("SELECT m.record_id FROM members m JOIN records r ON r.id=m.record_id WHERE m.group_id=?1 AND m.role=?2 ORDER BY r.path,r.id LIMIT 1",params![id,role],|r|r.get(0)).map_err(sql)?);
                    }
                }
                let skip = anchors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "SELECT DISTINCT record_id AS id FROM members WHERE group_id={id} AND record_id NOT IN({skip})"
                )
            }
        };
        let total: u64 = self
            .conn
            .query_row(&format!("SELECT count(*) FROM({candidate_sql})"), [], |r| {
                r.get(0)
            })
            .map_err(sql)?;
        let anchor_count = anchors.len();
        let slots = limit - anchor_count;
        let mut ids = anchors;
        let mut statement=self.conn.prepare(&format!("SELECT r.id FROM records r JOIN({candidate_sql}) c ON c.id=r.id ORDER BY r.path,r.id LIMIT ?1 OFFSET ?2")).map_err(sql)?;
        let rows = statement
            .query_map(params![slots as i64, offset_i64], |r| r.get::<_, i64>(0))
            .map_err(sql)?;
        for row in rows {
            ids.push(row.map_err(sql)?);
        }
        let page_len = ids.len() - anchor_count;
        let mut files = vec![];
        let mut positions = BTreeMap::new();
        for (index, id) in ids.iter().enumerate() {
            let path: String = self
                .conn
                .query_row("SELECT path_json FROM records WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .map_err(sql)?;
            files.push(decoded(&path)?);
            positions.insert(*id, index);
        }
        let mut graph = RelationshipGraph {
            files,
            edges: vec![],
        };
        let mut evidence = vec![];
        let mut edge_limit_reached = false;
        let mut display_bytes = encoded_size(&graph.files, self.limits.max_display_bytes)?;
        if ids.len() > 1 {
            let selected = ids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            // A temporary <=200-row selection keeps joins bounded to the visible
            // neighborhood. Generic groups use one local anchor; bipartite
            // groups use one local anchor per role, never a complete graph.
            let pair_filter = match focus {
                Focus::Record(id) => format!("a.record_id={id}"),
                _ => format!(
                    "((g.kind<2 AND a.record_id=(SELECT m.record_id FROM members m JOIN records p ON p.id=m.record_id WHERE m.group_id=g.id AND m.record_id IN({selected}) ORDER BY p.path,p.id LIMIT 1)) OR (g.kind>=2 AND a.role=0 AND ((a.record_id=(SELECT m.record_id FROM members m JOIN records p ON p.id=m.record_id WHERE m.group_id=g.id AND m.role=0 AND m.record_id IN({selected}) ORDER BY p.path,p.id LIMIT 1)) OR (b.record_id=(SELECT m.record_id FROM members m JOIN records p ON p.id=m.record_id WHERE m.group_id=g.id AND m.role=1 AND m.record_id IN({selected}) ORDER BY p.path,p.id LIMIT 1)))))"
                ),
            };
            let group_filter = match focus {
                Focus::Group(id) => format!(" AND g.id={id}"),
                _ => String::new(),
            };
            let query = format!(
                "SELECT g.id,g.kind,g.basis,g.sources,a.record_id,b.record_id,a.role,b.role,a.evidence,b.evidence FROM members a JOIN groups g ON g.id=a.group_id JOIN members b ON b.group_id=g.id WHERE a.record_id IN({selected}) AND b.record_id IN({selected}) AND ({ACTIVE}) AND ({LINK}) AND ({pair_filter}){group_filter} ORDER BY g.id,a.record_id,b.record_id LIMIT {}",
                self.limits.max_display_edges.saturating_add(1)
            );
            let mut statement = self.conn.prepare(&query).map_err(sql)?;
            let mut rows = statement.query([]).map_err(sql)?;
            while let Some(row) = rows.next().map_err(sql)? {
                if graph.edges.len() >= self.limits.max_display_edges {
                    edge_limit_reached = true;
                    break;
                }
                let group_id: i64 = row.get(0).map_err(sql)?;
                let basis: GroupBasis = decoded(&row.get::<_, String>(2).map_err(sql)?)?;
                let sources: u64 = row.get(3).map_err(sql)?;
                let mut first_id: i64 = row.get(4).map_err(sql)?;
                let mut second_id: i64 = row.get(5).map_err(sql)?;
                let role: i64 = row.get(6).map_err(sql)?;
                let mut first: MemberEvidence = decoded(&row.get::<_, String>(8).map_err(sql)?)?;
                let mut second: MemberEvidence = decoded(&row.get::<_, String>(9).map_err(sql)?)?;
                if role == 1
                    && !matches!(
                        basis,
                        GroupBasis::Digest { .. } | GroupBasis::Metadata { .. }
                    )
                {
                    std::mem::swap(&mut first_id, &mut second_id);
                    std::mem::swap(&mut first, &mut second);
                }
                let first_index = positions[&first_id];
                let second_index = positions[&second_id];
                let observed = |e: &MemberEvidence| {
                    e.observations.first().copied().ok_or_else(|| {
                        invalid("relationship identifier lacks its original observation reference")
                    })
                };
                let relationship=match basis {
                    GroupBasis::Digest{algorithm,digest}=>RelationshipBasis::ContentDigest{algorithm,digest},
                    GroupBasis::Metadata{key,value}=>RelationshipBasis::SharedMetadata{key,value},
                    GroupBasis::XmpName{..}=>RelationshipBasis::ExternalMetadata{metadata_file:second_index,evidence:crate::associations::AssociationBasis::XmpFilenameCandidate{ambiguous:sources>1}},
                    GroupBasis::XmpId{identifier}=>RelationshipBasis::ExternalMetadata{metadata_file:second_index,evidence:crate::associations::AssociationBasis::XmpDeclaredDocumentIdentifier{identifier,source_observation:observed(&first)?,sidecar_observation:observed(&second)?}},
                    GroupBasis::LiveName{..}=>RelationshipBasis::RelatedMedia{evidence:crate::media_associations::MediaAssociationBasis::LivePhotoFilenameCandidate},
                    GroupBasis::LiveId{identifier}=>RelationshipBasis::RelatedMedia{evidence:crate::media_associations::MediaAssociationBasis::LivePhotoDeclaredIdentifier{identifier,still_observation:observed(&first)?,movie_observation:observed(&second)?}},
                    GroupBasis::Takeout{metadata,..}=>RelationshipBasis::RelatedMedia{evidence:crate::media_associations::MediaAssociationBasis::TakeoutDeclaredTitle{metadata}},
                };
                let edge_bytes = encoded_size(&relationship, self.limits.max_display_bytes);
                let reference_bytes = encoded_size(&first, self.limits.max_display_bytes)?
                    .saturating_add(encoded_size(&second, self.limits.max_display_bytes)?);
                let Ok(edge_bytes) = edge_bytes else {
                    edge_limit_reached = true;
                    break;
                };
                display_bytes = display_bytes
                    .saturating_add(edge_bytes)
                    .saturating_add(reference_bytes);
                if display_bytes > self.limits.max_display_bytes {
                    edge_limit_reached = true;
                    break;
                }
                evidence.push(EdgeEvidence {
                    edge_index: graph.edges.len(),
                    group_id,
                    first_record_id: first_id,
                    second_record_id: second_id,
                    first,
                    second,
                });
                graph.edges.push(Relationship {
                    first: first_index,
                    second: second_index,
                    basis: relationship,
                });
            }
        }
        self.current()?;
        Ok(Neighborhood {
            graph,
            summary: self.summary.clone(),
            record_ids: ids,
            evidence,
            focus,
            offset,
            next_offset: (offset.saturating_add(page_len as u64) < total)
                .then_some(offset + page_len as u64),
            total,
            edge_limit_reached,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metaxtract_storage::SearchExpression;
    fn record(path: &str) -> ExtractionRecord {
        ExtractionRecord::new(SourceDescriptor {
            path: EvidencePath::root(RelativePath::parse(path).unwrap()),
            kind: SourceKind::File,
            identity: FileIdentity {
                size_bytes: 100,
                modified_ns: None,
                created_ns: None,
                stable_id: None,
            },
            declared_media_type: None,
            detected_media_type: None,
        })
    }
    fn claim(record: &mut ExtractionRecord, value: &str) {
        record.claims.push(NormalizedClaim {
            id: ClaimId::new(0),
            key: CanonicalKey::parse("camera.model").unwrap(),
            value: NormalizedValue::Text(value.into()),
            supporting_observations: vec![],
            contradicting_observations: vec![],
            supporting_parsers: vec![],
            dissenting_parsers: vec![],
            confidence: Confidence::new(500, vec![ConfidenceBasis::Heuristic]).unwrap(),
            agreement: AgreementLevel::SingleParser,
            resolution: ClaimResolution::Unresolved,
        });
    }
    fn observe(record: &mut ExtractionRecord, parser: &str, key: &str, value: RawValue) {
        let id = ObservationId::new(record.observations.len() as u64);
        record.observations.push(MetadataObservation {
            id,
            tag: TagIdentity {
                namespace: "test".into(),
                code: TagCode::Text(key.into()),
                name: Some(key.into()),
            },
            raw_value: value,
            interpreted_value: None,
            unit: None,
            provenance: Provenance {
                parser: ParserDescriptor {
                    id: parser.into(),
                    name: parser.into(),
                    version: "fixture".into(),
                    library: None,
                },
                source: record.source.path.clone(),
                stream_id: None,
                source_range: None,
                method: ExtractionMethod::Direct,
                sequence: id.get(),
            },
        });
    }
    fn text(value: &str) -> RawValue {
        RawValue::Text(TextValue {
            text: value.into(),
            original_encoding: None,
            language: None,
            encoded_bytes: None,
            lossless: true,
        })
    }
    fn fixture(
        records: &[ExtractionRecord],
    ) -> (tempfile::TempDir, CaseWorkspace, SearchQuery, Vec<i64>) {
        let dir = tempfile::tempdir().unwrap();
        let case = CaseWorkspace::create(dir.path().join("case.mxcase"), "relationships").unwrap();
        let scan = case.begin_scan("fixture", "tests").unwrap();
        let ids = case.append_records(&scan, records).unwrap();
        let query = SearchQuery::new(scan, SearchExpression::All(vec![]));
        (dir, case, query, ids)
    }
    #[test]
    fn indexes_more_than_ten_thousand_and_finds_records_beyond_display() {
        let dir = tempfile::tempdir().unwrap();
        let case = CaseWorkspace::create(dir.path().join("case.mxcase"), "whole query").unwrap();
        let scan = case.begin_scan("fixture", "tests").unwrap();
        let mut ids = vec![];
        for first in (0..10_050).step_by(128) {
            let mut batch = vec![];
            for i in first..(first + 128).min(10_050) {
                let mut item = record(&format!("files/{i:05}.jpg"));
                claim(&mut item, "shared fixture");
                if i == 0 || i == 10_049 {
                    item.digests.push(ContentDigest {
                        algorithm: DigestAlgorithm::Sha256,
                        bytes: vec![7; 32],
                    });
                }
                batch.push(item);
            }
            ids.extend(case.append_records(&scan, &batch).unwrap());
        }
        let query = SearchQuery::new(scan, SearchExpression::All(vec![]));
        let control = IndexControl::new();
        let before = case.info().unwrap().revision;
        let memory_before = std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
            .collect::<Vec<_>>()
            .join("; ");
        let io_before = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
        let index = build_index(&case, &query, &control, IndexLimits::default()).unwrap();
        assert_eq!(index.summary().indexed_records, 10_050);
        assert_eq!(index.summary().matched_records, 10_050);
        assert!(index.summary().complete);
        assert_eq!(case.info().unwrap().revision, before);
        let first = index.neighborhood(Focus::All, 0, 200).unwrap();
        assert_eq!(first.graph.files.len(), 200);
        assert!(first.graph.edges.len() <= 200);
        assert!(first.next_offset.is_some());
        let last = index
            .neighborhood(Focus::Record(ids[10_049]), 0, 200)
            .unwrap();
        assert!(
            last.graph
                .edges
                .iter()
                .any(|edge| matches!(edge.basis, RelationshipBasis::ContentDigest { .. }))
        );
        assert_eq!(last.total, 10_049);
        assert!(last.graph.files.len() <= 200);
        let next = index
            .neighborhood(Focus::Record(ids[10_049]), last.next_offset.unwrap(), 200)
            .unwrap();
        assert_eq!(next.record_ids.len(), 200);
        assert!(!next.record_ids[1..].contains(&ids[0]));
        let groups = index.groups(0, 200).unwrap();
        let common = groups
            .iter()
            .find(|group| group.kind == "SharedMetadata")
            .unwrap();
        assert_eq!(common.members, 10_050);
        let group = index
            .neighborhood(Focus::Group(common.group_id), 500, 200)
            .unwrap();
        assert_eq!(group.graph.files.len(), 200);
        assert_eq!(group.graph.edges.len(), 199);
        assert!(
            group
                .evidence
                .iter()
                .all(|edge| edge.first.claims == vec![ClaimId::new(0)]
                    && edge.second.claims == vec![ClaimId::new(0)])
        );
        assert_eq!(
            index.files("10049", 0, 50).unwrap()[0].record_id,
            ids[10_049]
        );
        let serialized = serde_json::to_value(&group).unwrap();
        assert!(serialized.get("files").is_some());
        assert!(serialized.get("edges").is_some());
        assert!(serialized.get("graph").is_none());
        eprintln!(
            "relationship benchmark: records={} input_bytes={} disk_bytes={} elapsed_ms={} display_nodes={} display_edges={}",
            index.summary.indexed_records,
            index.summary.input_bytes,
            index.summary.disk_bytes,
            index.summary.elapsed_ms,
            group.graph.files.len(),
            group.graph.edges.len()
        );
        eprintln!(
            "process memory before index: {memory_before}; after: {}",
            std::fs::read_to_string("/proc/self/status")
                .unwrap_or_default()
                .lines()
                .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
                .collect::<Vec<_>>()
                .join("; ")
        );
        eprintln!(
            "process I/O before index: {}; after: {}",
            io_before.replace('\n', "; "),
            std::fs::read_to_string("/proc/self/io")
                .unwrap_or_default()
                .replace('\n', "; ")
        );
        std::thread::scope(|scope| {
            let cancelled = IndexControl::new();
            let cancel = cancelled.clone();
            let workspace = &case;
            let selection = &query;
            let worker = scope
                .spawn(move || build_index(workspace, selection, &cancelled, Default::default()));
            let deadline = Instant::now();
            while cancel.progress().indexed < 128 && deadline.elapsed().as_secs() < 5 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            cancel.cancel();
            assert_eq!(
                worker.join().unwrap().err().unwrap().kind(),
                io::ErrorKind::Interrupted
            );
        });
        std::thread::scope(|scope| {
            let changing = IndexControl::new();
            let progress = changing.clone();
            let workspace = &case;
            let selection = &query;
            let worker = scope
                .spawn(move || build_index(workspace, selection, &changing, Default::default()));
            let deadline = Instant::now();
            while progress.progress().indexed < 128 && deadline.elapsed().as_secs() < 5 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            case.append_record(&query.records.scan_id, &record("revision-changed.txt"))
                .unwrap();
            assert!(
                worker
                    .join()
                    .unwrap()
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("changed")
            );
        });
    }
    #[test]
    fn preserves_xmp_live_photo_takeout_and_claim_evidence() {
        let mut source = record("photos/a.jpg");
        let mut movie = record("photos/a.mov");
        let mut xmp = record("photos/a.xmp");
        let mut export = record("photos/source.json");
        observe(
            &mut source,
            "images.metadata",
            "apple_content_identifier",
            text("ABCD0000-0000-0000-0000-000000000001"),
        );
        observe(
            &mut movie,
            "media.inspect",
            "metadata.com_2eapple_2equicktime_2econtent_2eidentifier",
            text("abcd0000-0000-0000-0000-000000000001"),
        );
        observe(
            &mut source,
            "images.metadata",
            "{http://ns.adobe.com/xap/1.0/mm/}DocumentID",
            text("fixture-id"),
        );
        observe(&mut xmp, "xmp.sidecar", "packet", text("fixture packet"));
        observe(
            &mut xmp,
            "xmp.sidecar",
            "{http://ns.adobe.com/xap/1.0/mm/}DocumentID",
            text("fixture-id"),
        );
        observe(
            &mut export,
            "metadata.export",
            "json_packet",
            RawValue::Bytes(
                br#"{"title":"a.jpg","photoTakenTime":{"timestamp":"1600000000"}}"#.to_vec(),
            ),
        );
        let mut records = (0..225)
            .map(|i| record(&format!("filler/{i:03}.txt")))
            .collect::<Vec<_>>();
        records.extend([source, movie, xmp, export]);
        let (_dir, case, query, ids) = fixture(&records);
        let index = build_index(&case, &query, &IndexControl::new(), Default::default()).unwrap();
        let graph = index.neighborhood(Focus::Record(ids[225]), 0, 200).unwrap();
        assert!(graph.graph.edges.iter().any(|edge|matches!(edge.basis,RelationshipBasis::ExternalMetadata{evidence:crate::associations::AssociationBasis::XmpDeclaredDocumentIdentifier{source_observation,sidecar_observation,..},..} if source_observation==ObservationId::new(1)&&sidecar_observation==ObservationId::new(1))));
        assert!(graph.graph.edges.iter().any(|edge|matches!(edge.basis,RelationshipBasis::RelatedMedia{evidence:crate::media_associations::MediaAssociationBasis::LivePhotoDeclaredIdentifier{..}})));
        assert!(graph.graph.edges.iter().any(|edge|matches!(edge.basis,RelationshipBasis::RelatedMedia{evidence:crate::media_associations::MediaAssociationBasis::TakeoutDeclaredTitle{..}})));
        assert!(!graph.graph.edges.iter().any(|edge| matches!(
            edge.basis,
            RelationshipBasis::RelatedMedia {
                evidence:
                    crate::media_associations::MediaAssociationBasis::LivePhotoFilenameCandidate
            }
        )));
        let legacy = crate::relationships::build(&records, AnalysisLimits::default()).unwrap();
        assert_eq!(legacy.edges.len(), 5);
        assert_eq!(index.summary.relationship_groups, 4);
    }
    #[test]
    fn rejects_conflicting_ids_cancelled_limits_and_changed_cases() {
        let mut still = record("a.jpg");
        let mut movie = record("a.mov");
        observe(
            &mut still,
            "images.metadata",
            "apple_content_identifier",
            text("one"),
        );
        observe(
            &mut movie,
            "media.inspect",
            "metadata.com_2eapple_2equicktime_2econtent_2eidentifier",
            text("other"),
        );
        let (_dir, case, query, ids) = fixture(&[still, movie]);
        let index = build_index(&case, &query, &IndexControl::new(), Default::default()).unwrap();
        assert_eq!(index.summary.relationship_groups, 0);
        assert!(
            index
                .neighborhood(Focus::Record(ids[0]), 0, 200)
                .unwrap()
                .graph
                .edges
                .is_empty()
        );
        let control = IndexControl::new();
        control.cancel();
        assert!(
            build_index(&case, &query, &control, Default::default())
                .err()
                .unwrap()
                .to_string()
                .contains("cancelled")
        );
        assert!(
            build_index(
                &case,
                &query,
                &IndexControl::new(),
                IndexLimits {
                    max_records: 1,
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            build_index(
                &case,
                &query,
                &IndexControl::new(),
                IndexLimits {
                    max_disk_bytes: 1,
                    ..Default::default()
                }
            )
            .is_err()
        );
        case.append_record(&query.records.scan_id, &record("changed.txt"))
            .unwrap();
        assert!(
            index
                .neighborhood(Focus::All, 0, 200)
                .err()
                .unwrap()
                .to_string()
                .contains("changed")
        );
    }
}
