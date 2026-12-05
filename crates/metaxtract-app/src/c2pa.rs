//! Explicit offline C2PA association. Original files are opened read-only, snapshotted,
//! hashed twice, and checked again before any derived assessment is stored.
use crate::core::c2pa::{BoundedInput, C2paTrustPolicy, ParserLimits, inspect_c2pa_association};
use crate::{
    analysis,
    core::scan::{ExecutionContext, FileStamp, NativePath, ScanControl, ScanRoot, SymlinkPolicy},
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
    let mut temporary = tempfile::NamedTempFile::new()?;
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
) -> io::Result<Option<(C2paTrustPolicy, Snapshot)>> {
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
    let snapshot = snapshot(path, "selected-trust-anchors", 4 * 1024 * 1024, control)?;
    let bytes = std::fs::read(snapshot.temporary.path())?;
    let mut rest = std::str::from_utf8(&bytes)
        .map_err(|_| invalid("Trust anchors must contain certificate PEM blocks"))?
        .trim();
    let mut count = 0;
    while !rest.is_empty() {
        rest = rest
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .ok_or_else(|| invalid("Trust anchors must contain only certificate PEM blocks"))?;
        let end = rest
            .find("-----END CERTIFICATE-----")
            .ok_or_else(|| invalid("Unterminated trust anchor PEM block"))?;
        rest = rest[end + "-----END CERTIFICATE-----".len()..].trim();
        count += 1;
        if count > 64 {
            return Err(invalid("At most 64 explicit trust anchors are supported"));
        }
    }
    if count == 0 {
        return Err(invalid("The explicit trust anchor file is empty"));
    }
    let certificates = openssl::x509::X509::stack_from_pem(&bytes)
        .map_err(|_| invalid("Malformed explicit trust anchor PEM"))?;
    if certificates.len() != count {
        return Err(invalid("Malformed explicit trust anchor PEM"));
    }
    let anchors_der = certificates
        .iter()
        .map(|cert| cert.to_der().map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    if anchors_der.iter().any(|der| der.len() > 65536) {
        return Err(invalid("Trust anchor certificate exceeds 64 KiB"));
    }
    Ok(Some((
        C2paTrustPolicy {
            id: id.into(),
            anchors_der,
            evaluation_time_unix: time,
        },
        snapshot,
    )))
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
    control.checkpoint()?;
    if request.limits.max_wall_time_ms == 0 {
        return Err(invalid(
            "C2PA assessment requires a positive wall-time budget",
        ));
    }
    let control = control.context(u64::from(request.limits.max_wall_time_ms));
    control.checkpoint()?;
    let limit = request.limits.max_source_bytes.min(1024 * 1024 * 1024);
    let manifest = snapshot(&request.manifest, "selected-manifest", limit, &control)?;
    let original = request
        .original
        .as_deref()
        .map(|path| snapshot(path, "selected-asset", limit, &control))
        .transpose()?;
    let policy = policy(request, &control)?;
    control.checkpoint()?;
    let input = BoundedInput::from_file(
        File::open(manifest.temporary.path())?,
        request.limits.input_limits(),
    )
    .map_err(io::Error::other)?;
    let asset = original
        .as_ref()
        .map(|source| {
            BoundedInput::from_file(
                File::open(source.temporary.path())?,
                request.limits.input_limits(),
            )
            .map_err(io::Error::other)
        })
        .transpose()?;
    // Snapshotting, policy loading, native verification and final source checks
    // share one deadline. Native work receives only the remaining allowance.
    control.checkpoint()?;
    let mut limits = request.limits;
    limits.max_wall_time_ms = u32::try_from(control.remaining_ms().max(1))
        .unwrap_or(u32::MAX)
        .min(limits.max_wall_time_ms);
    let extracted = inspect_c2pa_association(
        &input,
        asset.as_ref(),
        policy.as_ref().map(|(policy, _)| policy),
        limits,
    )
    .map_err(io::Error::other)?;
    control.checkpoint()?;
    if !extracted
        .observations
        .iter()
        .any(|o| o.key == "store_packet")
    {
        return Err(invalid(
            "No supported C2PA manifest store was found in the selected file",
        ));
    }
    let mut primary = record(&manifest);
    let parser = ParserDescriptor {
        id: "c2pa.manifest".into(),
        name: "Bounded offline Content Credentials assessment".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        library: None,
    };
    primary.observations = extracted
        .observations
        .iter()
        .enumerate()
        .map(|(index, o)| {
            o.to_canonical(
                ObservationId::new(index as u64),
                primary.source.path.clone(),
                parser.clone(),
            )
        })
        .collect();
    if let Some(error) = extracted.error {
        primary.status = ExtractionStatus::Partial;
        primary.diagnostics.push(Diagnostic {
            code: "c2pa.assessment.partial".into(),
            severity: DiagnosticSeverity::Warning,
            stage: DiagnosticStage::Parse,
            message: error.to_string(),
            parser: Some(parser),
            source: primary.source.path.clone(),
            source_range: None,
            related_observations: vec![],
            recoverable: true,
        });
    }
    association(
        &mut primary,
        "manifest_sha256",
        manifest.source.sha256.clone(),
    );
    if let Some(original) = &original {
        association(&mut primary, "asset_sha256", original.source.sha256.clone());
    }
    if let Some((policy, anchors)) = &policy {
        association(
            &mut primary,
            "trust_anchor_file_sha256",
            anchors.source.sha256.clone(),
        );
        association(
            &mut primary,
            "explicit_trust_anchor_count",
            policy.anchors_der.len().to_string(),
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
        let source = snapshot(&path, "selected-manifest", 65536, &control.context(30_000)).unwrap();
        let expired = control.context(0);
        assert_eq!(
            snapshot(
                &directory.path().join("absent.c2pa"),
                "selected-manifest",
                65536,
                &expired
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
    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../conformance/corpus/native-c2pa-expanded.json"
        ))
        .unwrap()
    }
    fn decode(value: &serde_json::Value) -> Vec<u8> {
        openssl::base64::decode_block(value.as_str().unwrap()).unwrap()
    }
    #[test]
    fn explicit_association_persists_identical_analysis_and_keeps_sources_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let case = CaseWorkspace::create(
            directory.path().join("credentials.mxcase"),
            "C2PA regression",
        )
        .unwrap();
        let corpus = fixture();
        let example = &corpus["cases"][0];
        let manifest = directory.path().join("selected.c2pa");
        let asset = directory.path().join("selected.bin");
        let anchors = directory.path().join("selected.pem");
        let manifest_bytes = decode(&example["base64"]);
        let asset_bytes = decode(&example["external_asset_base64"]);
        std::fs::write(&manifest, &manifest_bytes).unwrap();
        std::fs::write(&asset, &asset_bytes).unwrap();
        let trust: C2paTrustPolicy = serde_json::from_value(example["policy"].clone()).unwrap();
        let cert = openssl::x509::X509::from_der(&trust.anchors_der[0]).unwrap();
        std::fs::write(&anchors, cert.to_pem().unwrap()).unwrap();
        let mut request = C2paRequest::new(manifest.clone());
        request.original = Some(asset.clone());
        request.trust_pem = Some(anchors);
        request.policy_id = Some(trust.id);
        request.evaluation_time_unix = Some(trust.evaluation_time_unix);
        let assessment = assess_and_store(&case, &request, ScanControl::new()).unwrap();
        assert!(assessment.originals_unchanged);
        assert_eq!(assessment.record_ids.len(), 2);
        assert_eq!(
            assessment.reports[0].content_binding,
            "valid_for_supported_asset_ranges"
        );
        assert_eq!(
            assessment.reports[0].certificate_trust,
            "chain_valid_for_explicit_anchors_at_evaluation_time"
        );
        let stored = assessment
            .record_ids
            .iter()
            .map(|id| case.record(*id).unwrap().unwrap())
            .collect::<Vec<_>>();
        let reports =
            analysis::c2pa::extract(&stored, analysis::AnalysisLimits::default()).unwrap();
        assert_eq!(
            serde_json::to_value(reports).unwrap(),
            serde_json::to_value(&assessment.reports).unwrap()
        );
        assert_eq!(std::fs::read(&manifest).unwrap(), manifest_bytes);
        assert_eq!(std::fs::read(&asset).unwrap(), asset_bytes);
        assert!(
            case.scan_receipt(&assessment.scan_id, "application.c2pa.assessment")
                .unwrap()
                .is_some()
        );
        std::fs::write(&asset, b"wrong explicitly selected asset").unwrap();
        let changed = assess_and_store(&case, &request, ScanControl::new()).unwrap();
        assert_eq!(changed.reports[0].content_binding, "invalid");
        assert_eq!(
            changed.reports[0].signature_integrity,
            "valid_for_claim_bytes"
        );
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
        let source = snapshot(&path, "selected-manifest", 65536, &control).unwrap();
        std::fs::write(&path, b"source after mutation!").unwrap();
        assert!(unchanged(&source, 65536, &control).is_err());
        assert_eq!(case.info().unwrap().revision, revision);
    }
}
