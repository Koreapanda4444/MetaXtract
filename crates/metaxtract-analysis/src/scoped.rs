//! Algorithms over one fixed search scope. Disk membership tables and output
//! pages separate dataset size from display size and resident record storage.
pub use crate::scoped_candidates::{
    ClusterHeader, ContentMatch, Location, SampleMember, TrackHeader, VisualMatch,
};
use crate::{
    invalid,
    jobs::{Builder, JobControl, JobLimits, ScopedJob, SortKey, decode, encode, sql},
    redaction,
    schema::*,
};
use metaxtract_storage::{CaseWorkspace, SearchQuery};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum AnalysisKind {
    Timeline,
    Findings,
    ExactDuplicates,
    VisualSimilarity,
    Geographic,
    ContentSimilarity,
}
impl AnalysisKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Timeline => "timeline",
            Self::Findings => "findings",
            Self::ExactDuplicates => "exact_duplicates",
            Self::VisualSimilarity => "visually_similar",
            Self::Geographic => "geographic",
            Self::ContentSimilarity => "content_similar",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalysisOptions {
    pub redaction: Option<redaction::RedactionProfile>,
    pub visual_hamming_distance: u8,
    pub content_threshold_millis: u16,
    pub cluster_radius_meters: f64,
    pub cluster_min_members: u64,
    pub track_groups: std::collections::BTreeMap<String, String>,
    pub track_max_gap_seconds: u64,
    pub track_max_speed_mps: f64,
}
impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            redaction: None,
            visual_hamming_distance: 8,
            content_threshold_millis: 800,
            cluster_radius_meters: 100.0,
            cluster_min_members: 2,
            track_groups: Default::default(),
            track_max_gap_seconds: 86400,
            track_max_speed_mps: 100.0,
        }
    }
}
impl AnalysisOptions {
    pub fn scope(&self, kind: AnalysisKind) -> Value {
        let mut value = serde_json::json!({"redaction":self.redaction});
        match kind {
            AnalysisKind::VisualSimilarity => {
                value["hamming_distance"] = self.visual_hamming_distance.into()
            }
            AnalysisKind::ContentSimilarity => {
                value["threshold_millis"] = self.content_threshold_millis.into()
            }
            AnalysisKind::Geographic => {
                value["radius_meters"] = self.cluster_radius_meters.into();
                value["min_members"] = self.cluster_min_members.into();
                value["track_groups"] = serde_json::json!(self.track_groups);
                value["track_max_gap_seconds"] = self.track_max_gap_seconds.into();
                value["track_max_speed_mps"] = self.track_max_speed_mps.into();
            }
            _ => {}
        }
        value
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExactHeader {
    pub group: String,
    pub algorithm: DigestAlgorithm,
    pub digest: String,
    pub size_bytes: u64,
    pub member_count: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExactMember {
    pub group: String,
    pub record_id: i64,
    pub path: EvidencePath,
}
pub(crate) fn prepare(
    record: ExtractionRecord,
    ordinal: u64,
    options: &AnalysisOptions,
    limits: crate::AnalysisLimits,
) -> io::Result<ExtractionRecord> {
    let record = if let Some(profile) = &options.redaction {
        let alias = profile.hide_paths.then(|| {
            EvidencePath::root(
                RelativePath::parse(format!("evidence-{}.bin", ordinal + 1))
                    .expect("generated portable alias"),
            )
        });
        redaction::preview(&record, profile, alias, limits)?.record
    } else {
        record
    };
    // Every derived input is the redacted record, never a parallel original.
    crate::reporting::prepare(record, limits).map(|v| v.0)
}
pub fn run(
    case: &CaseWorkspace,
    query: &SearchQuery,
    kind: AnalysisKind,
    options: &AnalysisOptions,
    limits: JobLimits,
    control: JobControl,
) -> io::Result<ScopedJob> {
    run_with_fingerprints(case, query, kind, options, limits, control, |_, _, _| {
        Ok(None)
    })
}
/// Fingerprints must come from caller-opened, identity-verified evidence. The
/// analysis layer never opens paths or fetches external material itself.
pub fn run_with_fingerprints(
    case: &CaseWorkspace,
    query: &SearchQuery,
    kind: AnalysisKind,
    options: &AnalysisOptions,
    limits: JobLimits,
    control: JobControl,
    mut fingerprint: impl FnMut(
        &ExtractionRecord,
        &JobControl,
        u64,
    ) -> io::Result<Option<crate::duplicates::ContentFingerprint>>,
) -> io::Result<ScopedJob> {
    if let Some(profile) = &options.redaction {
        profile.validate()?;
    }
    crate::scoped_candidates::validate(kind, options)?;
    let fingerprint_control = control.clone();
    ScopedJob::build(
        case,
        query,
        kind.name(),
        options.scope(kind),
        limits,
        control,
        |builder| {
            crate::scoped_candidates::initialize(builder, kind)?;
            if kind == AnalysisKind::ExactDuplicates {
                builder.job.conn.execute_batch("CREATE TABLE exact_seen(path TEXT PRIMARY KEY); CREATE TABLE exact_values(algorithm TEXT,digest TEXT,size BLOB,path TEXT,path_json TEXT,record_id INTEGER,PRIMARY KEY(algorithm,digest,path)); CREATE INDEX exact_sizes ON exact_values(algorithm,digest,size,path);").map_err(sql)?;
            }
            builder.records(case, |builder, id, ordinal, record| {
                // Authenticate an externally supplied fingerprint against the
                // original before projecting its permitted derivative inputs.
                let content = if kind == AnalysisKind::ContentSimilarity {
                    let content = if options
                        .redaction
                        .as_ref()
                        .is_some_and(|p| p.omit_digests || p.strip_encoded_payloads)
                    {
                        None
                    } else {
                        fingerprint(
                            &record,
                            &fingerprint_control,
                            builder.remaining_input_bytes(),
                        )?
                    };
                    if content.as_ref().is_some_and(|f| !f.matches_record(&record)) {
                        return Err(invalid(
                            "content fingerprint does not match recorded evidence",
                        ));
                    }
                    content
                } else {
                    None
                };
                let record = prepare(record, ordinal, options, limits.record_limits())?;
                builder.count(&format!("records.{:?}", record.status), 1);
                match kind {
                    AnalysisKind::Timeline => timeline(builder, &record),
                    AnalysisKind::Findings => findings(builder, ordinal, &record),
                    AnalysisKind::ExactDuplicates => exact_input(builder, id, &record),
                    AnalysisKind::VisualSimilarity => {
                        crate::scoped_candidates::visual_input(builder, id, &record, options)
                    }
                    AnalysisKind::Geographic => {
                        crate::scoped_candidates::geo_input(builder, id, &record)
                    }
                    AnalysisKind::ContentSimilarity => crate::scoped_candidates::content_input(
                        builder, id, &record, content, options,
                    ),
                }
            })?;
            if kind == AnalysisKind::ExactDuplicates {
                exact_output(builder)?;
            }
            crate::scoped_candidates::finish(builder, kind, options)?;
            Ok(())
        },
    )
}
fn timeline(builder: &mut Builder, record: &ExtractionRecord) -> io::Result<()> {
    for event in crate::provenance::timeline(
        std::slice::from_ref(record),
        builder.job.summary.limits.record_limits(),
    )? {
        let missing = event.timestamp.unix_seconds.is_none();
        builder.emit(
            "timeline",
            SortKey {
                n0: i64::from(missing),
                n1: event.timestamp.unix_seconds.unwrap_or(0),
                n2: i64::from(event.timestamp.nanosecond.unwrap_or(0)),
                a: if missing {
                    event.timestamp.original.clone()
                } else {
                    String::new()
                },
                b: event.path.to_string(),
                c: event.event.clone(),
            },
            &event,
        )?;
        builder.count("timeline_events", 1);
    }
    Ok(())
}
fn findings(builder: &mut Builder, ordinal: u64, record: &ExtractionRecord) -> io::Result<()> {
    for (index, finding) in
        crate::findings::classify(record, builder.job.summary.limits.record_limits())?
            .iter()
            .enumerate()
    {
        builder.emit(
            "findings",
            SortKey {
                n1: ordinal as i64,
                n2: index as i64,
                ..Default::default()
            },
            finding,
        )?;
        builder.count("findings", 1);
        builder.count(&format!("severity.{:?}", finding.severity), 1);
    }
    Ok(())
}
fn exact_input(builder: &mut Builder, id: i64, record: &ExtractionRecord) -> io::Result<()> {
    let path = record.source.path.to_string();
    if builder
        .job
        .conn
        .execute("INSERT OR IGNORE INTO exact_seen VALUES(?1)", [&path])
        .map_err(sql)?
        == 0
    {
        return Err(invalid(
            "duplicate evidence paths; compare one unambiguous scan scope at a time",
        ));
    }
    let mut eligible = false;
    for digest in &record.digests {
        builder.checkpoint()?;
        if !matches!(
            digest.algorithm,
            DigestAlgorithm::Sha256 | DigestAlgorithm::Blake3
        ) {
            continue;
        }
        if digest.bytes.len() != 32 {
            return Err(invalid("invalid content digest length"));
        }
        eligible = true;
        let algorithm = format!("{:?}", digest.algorithm);
        let value = crate::hex(&digest.bytes);
        let size = record.source.identity.size_bytes.to_be_bytes();
        let previous: Option<Vec<u8>> = builder
            .job
            .conn
            .query_row(
                "SELECT size FROM exact_values WHERE algorithm=?1 AND digest=?2 LIMIT 1",
                params![algorithm, value],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        if previous.is_some_and(|v| v != size) {
            return Err(invalid("same digest has inconsistent evidence sizes"));
        }
        builder
            .job
            .conn
            .execute(
                "INSERT OR IGNORE INTO exact_values VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    algorithm,
                    value,
                    size.as_slice(),
                    path,
                    encode(&record.source.path)?,
                    id
                ],
            )
            .map_err(sql)?;
    }
    builder.count(
        if eligible {
            "digest_records"
        } else {
            "records_without_digest"
        },
        1,
    );
    Ok(())
}
fn exact_output(builder: &mut Builder) -> io::Result<()> {
    let mut last = (String::new(), String::new());
    loop {
        builder.checkpoint()?;
        let group: Option<(String,String,Vec<u8>,u64)> = builder.job.conn.query_row("SELECT algorithm,digest,size,count(*) FROM exact_values WHERE (algorithm,digest)>(?1,?2) GROUP BY algorithm,digest HAVING count(*)>1 ORDER BY algorithm,digest LIMIT 1", params![last.0,last.1], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
        let Some((algorithm, digest, size, members)) = group else {
            break;
        };
        let group_key = format!("{algorithm}:{digest}");
        let header = ExactHeader {
            group: group_key.clone(),
            algorithm: match algorithm.as_str() {
                "Sha256" => DigestAlgorithm::Sha256,
                "Blake3" => DigestAlgorithm::Blake3,
                _ => return Err(invalid("invalid indexed digest algorithm")),
            },
            digest: digest.clone(),
            size_bytes: u64::from_be_bytes(
                size.try_into()
                    .map_err(|_| invalid("invalid indexed size"))?,
            ),
            member_count: members,
        };
        builder.emit(
            "exact_duplicates",
            SortKey {
                a: algorithm.clone(),
                b: digest.clone(),
                ..Default::default()
            },
            &header,
        )?;
        builder.count("exact_groups", 1);
        let mut path = String::new();
        loop {
            builder.checkpoint()?;
            let member: Option<(String,String,i64)> = builder.job.conn.query_row("SELECT path,path_json,record_id FROM exact_values WHERE algorithm=?1 AND digest=?2 AND path>?3 ORDER BY path LIMIT 1", params![algorithm,digest,path], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
            let Some((next, data, id)) = member else {
                break;
            };
            let item = ExactMember {
                group: group_key.clone(),
                record_id: id,
                path: decode(&data)?,
            };
            builder.emit_from(
                "exact_members",
                SortKey {
                    a: group_key.clone(),
                    b: next.clone(),
                    ..Default::default()
                },
                &item,
                Some(id),
            )?;
            builder.count("exact_members", 1);
            path = next;
        }
        last = (algorithm, digest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::JobStatus;
    use metaxtract_storage::{ScanStatus, SearchExpression};
    fn fixture(
        n: usize,
    ) -> (
        tempfile::TempDir,
        CaseWorkspace,
        SearchQuery,
        Vec<ExtractionRecord>,
    ) {
        let root = tempfile::tempdir().unwrap();
        let case = CaseWorkspace::create(root.path().join("case.mxcase"), "Core analyses").unwrap();
        let scan = case.begin_scan("synthetic", "test").unwrap();
        let mut records = vec![];
        for i in 0..n {
            let mut record = ExtractionRecord::new(SourceDescriptor {
                path: EvidencePath::root(
                    RelativePath::parse(format!("private/{i:05}.jpg")).unwrap(),
                ),
                kind: SourceKind::File,
                identity: FileIdentity {
                    size_bytes: 10,
                    created_ns: None,
                    modified_ns: Some(1_700_000_000_000_000_000 + i as i128),
                    stable_id: None,
                },
                declared_media_type: None,
                detected_media_type: Some("image/jpeg".into()),
            });
            record.status = ExtractionStatus::Partial;
            let mut digest = vec![0; 32];
            digest[..8].copy_from_slice(&(if i == n - 1 { 0 } else { i as u64 }).to_le_bytes());
            record.digests.push(ContentDigest {
                algorithm: DigestAlgorithm::Sha256,
                bytes: digest,
            });
            records.push(record);
        }
        for chunk in records.chunks(32) {
            case.append_records(&scan, chunk).unwrap();
        }
        case.finish_scan(&scan, ScanStatus::Completed).unwrap();
        (
            root,
            case,
            SearchQuery::new(scan, SearchExpression::All(vec![])),
            records,
        )
    }
    #[test]
    fn core_pages_match_legacy_algorithms_and_preserve_membership_evidence() {
        let (_root, case, query, records) = fixture(8);
        for kind in [AnalysisKind::Timeline, AnalysisKind::Findings] {
            let job = run(
                &case,
                &query,
                kind,
                &Default::default(),
                JobLimits::default(),
                JobControl::new(),
            )
            .unwrap();
            assert_eq!(
                job.summary().status,
                JobStatus::Complete,
                "{:?}",
                job.summary()
            );
            assert!(job.summary().case_integrity_verified);
            let prepared: Vec<_> = records
                .iter()
                .cloned()
                .enumerate()
                .map(|(i, r)| {
                    prepare(r, i as u64, &Default::default(), Default::default()).unwrap()
                })
                .collect();
            let expected: Vec<Value> = if kind == AnalysisKind::Timeline {
                crate::provenance::timeline(&prepared, Default::default())
                    .unwrap()
                    .iter()
                    .map(|v| serde_json::to_value(v).unwrap())
                    .collect()
            } else {
                prepared
                    .iter()
                    .flat_map(|r| crate::findings::classify(r, Default::default()).unwrap())
                    .map(|v| serde_json::to_value(v).unwrap())
                    .collect()
            };
            assert!(!expected.is_empty());
            let mut actual = vec![];
            let mut offset = 0;
            loop {
                let page = job.page(kind.name(), offset, 3).unwrap();
                assert!(page.record_ids.iter().all(Option::is_some));
                actual.extend(page.items);
                if let Some(next) = page.next_offset {
                    offset = next;
                } else {
                    break;
                }
            }
            assert_eq!(actual, expected);
        }
        let job = run(
            &case,
            &query,
            AnalysisKind::ExactDuplicates,
            &Default::default(),
            JobLimits::default(),
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(
            job.summary().status,
            JobStatus::Complete,
            "{:?}",
            job.summary()
        );
        let headers = job.page("exact_duplicates", 0, 16).unwrap();
        let expected = crate::duplicates::exact(&records, Default::default()).unwrap();
        assert_eq!(headers.total, expected.len() as u64);
        for (value, want) in headers.items.iter().zip(expected) {
            let header: ExactHeader = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(header.digest, want.digest);
            assert_eq!(header.size_bytes, want.size_bytes);
            let first = job
                .page_group("exact_members", Some(&header.group), 0, 1)
                .unwrap();
            let second = job
                .page_group("exact_members", Some(&header.group), 1, 1)
                .unwrap();
            assert_eq!(first.total, header.member_count);
            assert!(first.record_ids[0].is_some());
            assert!(first.next_offset.is_some());
            let paths: Vec<_> = first
                .items
                .into_iter()
                .chain(second.items)
                .map(|v| serde_json::from_value::<ExactMember>(v).unwrap().path)
                .collect();
            assert_eq!(paths, want.paths);
        }
    }
    #[test]
    fn low_memory_disk_aggregation_limits_and_redacted_derivations_are_explicit() {
        let (_root, case, query, _records) = fixture(1100);
        let limits = JobLimits {
            max_working_bytes: 1024 * 1024,
            ..Default::default()
        };
        let job = run(
            &case,
            &query,
            AnalysisKind::ExactDuplicates,
            &Default::default(),
            limits,
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(
            job.summary().status,
            JobStatus::Complete,
            "{:?}",
            job.summary()
        );
        assert_eq!(job.summary().processed_records, 1100);
        assert_eq!(job.page("exact_duplicates", 0, 16).unwrap().total, 1);
        let small = run(
            &case,
            &query,
            AnalysisKind::ExactDuplicates,
            &Default::default(),
            JobLimits {
                max_disk_bytes: 64 * 1024,
                ..limits
            },
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(
            small.summary().status,
            JobStatus::LimitReached,
            "{:?}",
            small.summary()
        );
        let mut profile = redaction::RedactionProfile::privacy();
        profile.hide_paths = true;
        profile.omit_digests = true;
        profile.omit_filesystem_times = true;
        let options = AnalysisOptions {
            redaction: Some(profile),
            ..Default::default()
        };
        let mut selected = query.clone();
        selected.records.path_prefix = Some("private/".into());
        let projected = run(
            &case,
            &selected,
            AnalysisKind::Findings,
            &options,
            limits,
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(
            projected.summary().status,
            JobStatus::Complete,
            "{:?}",
            projected.summary()
        );
        let page = projected.page("findings", 0, 16).unwrap();
        assert!(page.summary.scope.query.is_none());
        assert!(!serde_json::to_string(&page).unwrap().contains("private/"));
        assert_eq!(job.summary().status, JobStatus::Complete);
    }
    #[test]
    fn recorded_hash_size_collision_is_failure_not_an_empty_success() {
        let (_root, case, query, mut records) = fixture(3);
        let scan = case.begin_scan("collision", "test").unwrap();
        records[2].source.identity.size_bytes = 11;
        case.append_records(&scan, &records).unwrap();
        case.finish_scan(&scan, ScanStatus::Completed).unwrap();
        let scope = SearchQuery::new(scan, query.expression);
        let job = run(
            &case,
            &scope,
            AnalysisKind::ExactDuplicates,
            &Default::default(),
            JobLimits::default(),
            JobControl::new(),
        )
        .unwrap();
        assert_eq!(job.summary().status, JobStatus::Failed);
        assert!(job.page("exact_duplicates", 0, 1).is_err());
    }
}
