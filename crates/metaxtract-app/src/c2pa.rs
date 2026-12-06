//! Explicit offline C2PA association. Original files are opened read-only, snapshotted,
//! hashed twice, and checked again before any derived assessment is stored.
use crate::core::c2pa::{C2paPolicySnapshot, C2paSnapshot, ParserLimits};
use crate::{
    analysis,
    core::scan::{
        BundledWorker, ExecutionContext, FileStamp, NativePath, ScanControl, ScanRoot,
        SymlinkPolicy,
    },
    schema::*,
    storage::{CaseWorkspace, ScanStatus},
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct C2paRequest {
    pub manifest: PathBuf,
    pub original: Option<PathBuf>,
    pub trust_pem: Option<PathBuf>,
    pub policy_id: Option<String>,
    pub evaluation_time_unix: Option<i64>,
    pub limits: ParserLimits,
}
impl C2paRequest {
    pub fn new(manifest: PathBuf) -> Self {
        Self {
            manifest,
            original: None,
            trust_pem: None,
            policy_id: None,
            evaluation_time_unix: None,
            limits: ParserLimits::default(),
        }
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct C2paSource {
    pub role: String,
    pub native_path: NativePath,
    pub descriptor: SourceDescriptor,
    pub sha256: String,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct C2paAssessment {
    pub scan_id: String,
    pub record_ids: Vec<i64>,
    pub reports: Vec<analysis::c2pa::C2paEvidence>,
    pub sources: Vec<C2paSource>,
    pub originals_unchanged: bool,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}
struct Snapshot {
    root: Arc<ScanRoot>,
    relative: NativePath,
    stamp: FileStamp,
    temporary: tempfile::NamedTempFile,
    source: C2paSource,
    digest: Vec<u8>,
}
fn digest_file(
    file: &mut File,
    limit: u64,
    control: &ExecutionContext,
    mut destination: Option<&mut File>,
) -> io::Result<(Vec<u8>, u64)> {
    control.checkpoint()?;
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0; 65536];
    loop {
        control.checkpoint()?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| invalid("C2PA input size overflow"))?;
        if total > limit {
            return Err(invalid("C2PA source exceeds the snapshot byte budget"));
        }
        hasher.update(&buffer[..count]);
        if let Some(output) = destination.as_deref_mut() {
            output.write_all(&buffer[..count])?;
        }
    }
    Ok((hasher.finalize().to_vec(), total))
}
fn snapshot(
    path: &Path,
    role: &str,
    limit: u64,
    control: &ExecutionContext,
    directory: Option<&Path>,
) -> io::Result<Snapshot> {
    control.checkpoint()?;
    let root = ScanRoot::open(path, SymlinkPolicy::Skip)?;
    if !root.is_single_file() {
        return Err(invalid("C2PA selection requires a regular file"));
    }
    if root.stamp.size_bytes > limit {
        return Err(invalid("C2PA source exceeds the snapshot byte budget"));
    }
    let absolute = root.original.to_path()?;
    let relative = NativePath::from_path(Path::new(
        absolute
            .file_name()
            .ok_or_else(|| invalid("C2PA source has no filename"))?,
    ));
    let mut opened = root.open_file(&relative, SymlinkPolicy::Skip)?;
    if opened.stamp != root.stamp {
        return Err(invalid("C2PA source changed while opening"));
    }
    let mut temporary = match directory {
        Some(path) => tempfile::NamedTempFile::new_in(path)?,
        None => tempfile::NamedTempFile::new()?,
    };
    let (digest, size) = digest_file(
        &mut opened.file,
        limit,
        control,
        Some(temporary.as_file_mut()),
    )?;
    temporary.as_file_mut().flush()?;
    if FileStamp::read(&opened.file)? != opened.stamp || size != opened.stamp.size_bytes {
        return Err(invalid("C2PA source changed while snapshotting"));
    }
    let evidence = EvidencePath::root(
        RelativePath::parse(format!("{role}/{}", opened.evidence_path.as_str()))
            .map_err(io::Error::other)?,
    );
    let descriptor = SourceDescriptor {
        path: evidence,
        kind: SourceKind::File,
        identity: opened.stamp.identity(),
        declared_media_type: None,
        detected_media_type: None,
    };
    let source = C2paSource {
        role: role.into(),
        native_path: NativePath::from_path(path),
        descriptor,
        sha256: hex(&digest),
    };
    Ok(Snapshot {
        root,
        relative,
        stamp: opened.stamp,
        temporary,
        source,
        digest,
    })
}
fn unchanged(snapshot: &Snapshot, limit: u64, control: &ExecutionContext) -> io::Result<()> {
    control.checkpoint()?;
    // Reopen the explicitly selected pathname as well as the original capability.
    // This catches pathname replacement, source mutation and same-size edits.
    let current = ScanRoot::open(snapshot.source.native_path.to_path()?, SymlinkPolicy::Skip)?;
    if current.stamp != snapshot.stamp {
        return Err(invalid("C2PA source identity changed before saving"));
    }
    let mut opened = snapshot
        .root
        .open_file(&snapshot.relative, SymlinkPolicy::Skip)?;
    if opened.stamp != snapshot.stamp {
        return Err(invalid("C2PA source identity changed before saving"));
    }
    let (digest, size) = digest_file(&mut opened.file, limit, control, None)?;
    if size != snapshot.stamp.size_bytes
        || digest != snapshot.digest
        || FileStamp::read(&opened.file)? != snapshot.stamp
    {
        return Err(invalid("C2PA source bytes changed before saving"));
    }
    Ok(())
}
fn policy(
    request: &C2paRequest,
    control: &ExecutionContext,
    directory: &Path,
) -> io::Result<Option<(C2paPolicySnapshot, Snapshot)>> {
    if request.trust_pem.is_none()
        && request.policy_id.is_none()
        && request.evaluation_time_unix.is_none()
    {
        return Ok(None);
    }
    let path = request
        .trust_pem
        .as_deref()
        .ok_or_else(|| invalid("Explicit trust evaluation requires a PEM anchor file"))?;
    let id = request
        .policy_id
        .as_deref()
        .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control))
        .ok_or_else(|| {
            invalid("Explicit trust evaluation requires a policy ID (1–256 characters)")
        })?;
    let time = request
        .evaluation_time_unix
        .filter(|time| *time >= 0)
        .ok_or_else(|| {
            invalid("Explicit trust evaluation requires a nonnegative Unix evaluation time")
        })?;
    let snapshot = snapshot(
        path,
        "selected-trust-anchors",
        4 * 1024 * 1024,
        control,
        Some(directory),
    )?;
    let policy = C2paPolicySnapshot {
        id: id.into(),
        evaluation_time_unix: time,
        anchors: worker_input(&snapshot),
    };
    Ok(Some((policy, snapshot)))
}
fn worker_input(snapshot: &Snapshot) -> C2paSnapshot {
    C2paSnapshot {
        path: snapshot.temporary.path().to_owned(),
        source: snapshot.source.descriptor.clone(),
        sha256: snapshot.digest.clone(),
    }
}

fn record(snapshot: &Snapshot) -> ExtractionRecord {
    let mut record = ExtractionRecord::new(snapshot.source.descriptor.clone());
    record.digests.push(ContentDigest {
        algorithm: DigestAlgorithm::Sha256,
        bytes: snapshot.digest.clone(),
    });
    record
}
fn association(record: &mut ExtractionRecord, key: &str, value: String) {
    let id = record.observations.len() as u64;
    record.observations.push(MetadataObservation {
        id: ObservationId::new(id),
        tag: TagIdentity {
            namespace: "c2pa.association".into(),
            code: TagCode::Text(key.into()),
            name: Some(key.into()),
        },
        raw_value: RawValue::Text(TextValue {
            text: value,
            original_encoding: Some("UTF-8".into()),
            language: None,
            encoded_bytes: None,
            lossless: true,
        }),
        interpreted_value: None,
        unit: None,
        provenance: Provenance {
            parser: ParserDescriptor {
                id: "c2pa.manifest".into(),
                name: "Explicit offline C2PA association".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                library: None,
            },
            source: record.source.path.clone(),
            stream_id: Some("c2pa.association".into()),
            source_range: None,
            method: ExtractionMethod::NativeLibrary,
            sequence: id,
        },
    });
}
/// Stores a new assessment scan only after all chosen sources match their snapshots.
/// No source name matching, remote retrieval, implicit anchors or implicit time are used.
pub fn assess_and_store(
    case: &CaseWorkspace,
    request: &C2paRequest,
    control: ScanControl,
) -> io::Result<C2paAssessment> {
    assess(case, request, control, None)
}
/// Explicit worker injection for embedding and process-boundary conformance tests.
/// This still requires the bundled-worker protocol; there is no in-process fallback.
#[doc(hidden)]
pub fn assess_and_store_with_worker(
    case: &CaseWorkspace,
    request: &C2paRequest,
    control: ScanControl,
    worker: Arc<BundledWorker>,
) -> io::Result<C2paAssessment> {
    assess(case, request, control, Some(worker))
}
fn assess(
    case: &CaseWorkspace,
    request: &C2paRequest,
    control: ScanControl,
    worker: Option<Arc<BundledWorker>>,
) -> io::Result<C2paAssessment> {
    control.checkpoint()?;
    if request.limits.max_wall_time_ms == 0 {
        return Err(invalid(
            "C2PA assessment requires a positive wall-time budget",
        ));
    }
    let control = control.context(u64::from(request.limits.max_wall_time_ms));
    control.checkpoint()?;
    let directory = tempfile::Builder::new()
        .prefix(".metaxtract-c2pa-")
        .tempdir()?;
    let limit = request.limits.max_source_bytes.min(1024 * 1024 * 1024);
    let manifest = snapshot(
        &request.manifest,
        "selected-manifest",
        limit,
        &control,
        Some(directory.path()),
    )?;
    let original = request
        .original
        .as_deref()
        .map(|path| {
            snapshot(
                path,
                "selected-asset",
                limit,
                &control,
                Some(directory.path()),
            )
        })
        .transpose()?;
    let policy = policy(request, &control, directory.path())?;
    control.checkpoint()?;
    let worker = match worker {
        Some(worker) => worker,
        None => BundledWorker::adjacent()?,
    };
    let manifest_input = worker_input(&manifest);
    let original_input = original.as_ref().map(worker_input);
    // The original parent deadline covers preparation, process launch, native work,
    // and final original rechecks. The supervisor kills/reaps the active worker.
    let extracted = worker.assess_c2pa(
        &manifest_input,
        original_input.as_ref(),
        policy.as_ref().map(|(p, _)| p),
        request.limits,
        &control,
    )?;
    control.checkpoint()?;
    if !extracted
        .record
        .observations
        .iter()
        .any(|o| o.tag.name.as_deref() == Some("store_packet"))
    {
        return Err(invalid(
            "No supported C2PA manifest store was found in the selected file",
        ));
    }
    let mut primary = extracted.record;
    association(
        &mut primary,
        "manifest_sha256",
        manifest.source.sha256.clone(),
    );
    if let Some(original) = &original {
        association(&mut primary, "asset_sha256", original.source.sha256.clone());
    }
    if let Some((_, anchors)) = &policy {
        association(
            &mut primary,
            "trust_anchor_file_sha256",
            anchors.source.sha256.clone(),
        );
        association(
            &mut primary,
            "explicit_trust_anchor_count",
            extracted.trust_anchor_count.to_string(),
        );
    }
    crate::scan::analyze_record(&mut primary)?;
    let mut records = vec![primary];
    if let Some(original) = &original {
        records.push(record(original));
    }
    let reports = analysis::c2pa::extract(&records, analysis::AnalysisLimits::default())?;
    unchanged(&manifest, limit, &control)?;
    if let Some(original) = &original {
        unchanged(original, limit, &control)?;
    }
    if let Some((_, anchors)) = &policy {
        unchanged(anchors, 4 * 1024 * 1024, &control)?;
    }
    control.checkpoint()?;
    let mut sources = vec![manifest.source.clone()];
    if let Some(original) = &original {
        sources.push(original.source.clone());
    }
    let receipt = serde_json::json!({"schema":"metaxtract.c2pa.assessment.v1","sources":sources,"trust_anchor_source":policy.as_ref().map(|(_,snapshot)|&snapshot.source),"policy_id":policy.as_ref().map(|(policy,_)|&policy.id),"evaluation_time_unix":policy.as_ref().map(|(policy,_)|policy.evaluation_time_unix),"explicit_selection":true,"originals_unchanged":true,"remote_retrieval":false});
    let scan = case.begin_scan(
        "Explicit offline C2PA assessment",
        "application.c2pa.explicit",
    )?;
    let ids = match case.append_records_with_receipt(
        &scan,
        &records,
        "application.c2pa.assessment",
        &receipt,
    ) {
        Ok(ids) => ids,
        Err(error) => {
            let _ = case.finish_scan(&scan, ScanStatus::Failed);
            return Err(error);
        }
    };
    case.finish_scan(&scan, ScanStatus::Completed)?;
    Ok(C2paAssessment {
        scan_id: scan,
        record_ids: ids,
        reports,
        sources,
        originals_unchanged: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_assessment_deadline_rejects_before_source_access_or_case_changes() {
        let directory = tempfile::tempdir().unwrap();
        let case =
            CaseWorkspace::create(directory.path().join("budget.mxcase"), "Budget regression")
                .unwrap();
        let revision = case.info().unwrap().revision;
        let mut request = C2paRequest::new(directory.path().join("absent.c2pa"));
        request.limits.max_wall_time_ms = 0;
        let error = assess_and_store(&case, &request, ScanControl::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(case.info().unwrap().revision, revision);
    }
    #[test]
    fn expired_shared_deadline_stops_snapshot_hash_and_final_source_checks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.c2pa");
        std::fs::write(&path, b"unchanged source bytes").unwrap();
        let control = ScanControl::new();
        let source = snapshot(
            &path,
            "selected-manifest",
            65536,
            &control.context(30_000),
            None,
        )
        .unwrap();
        let expired = control.context(0);
        assert_eq!(
            snapshot(
                &directory.path().join("absent.c2pa"),
                "selected-manifest",
                65536,
                &expired,
                None
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::TimedOut
        );
        let mut file = File::open(&path).unwrap();
        file.seek(SeekFrom::Start(3)).unwrap();
        assert_eq!(
            digest_file(&mut file, 65536, &expired, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(file.stream_position().unwrap(), 3);
        assert_eq!(
            unchanged(&source, 65536, &expired).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"unchanged source bytes");
    }
    #[test]
    fn cancellation_and_snapshot_mutation_do_not_publish_assessments() {
        let directory = tempfile::tempdir().unwrap();
        let case = CaseWorkspace::create(
            directory.path().join("credentials.mxcase"),
            "C2PA regression",
        )
        .unwrap();
        let path = directory.path().join("selected.c2pa");
        std::fs::write(&path, b"source before mutation").unwrap();
        let revision = case.info().unwrap().revision;
        let control = ScanControl::new();
        control.cancel();
        assert_eq!(
            assess_and_store(&case, &C2paRequest::new(path.clone()), control)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(case.info().unwrap().revision, revision);
        let control = ScanControl::new().context(30_000);
        let source = snapshot(&path, "selected-manifest", 65536, &control, None).unwrap();
        std::fs::write(&path, b"source after mutation!").unwrap();
        assert!(unchanged(&source, 65536, &control).is_err());
        assert_eq!(case.info().unwrap().revision, revision);
    }
}
