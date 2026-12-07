use metaxtract_app::{
    self as app,
    analysis::{
        jobs::{JobControl, JobStatus},
        scoped::AnalysisKind,
    },
    analysis_jobs::AnalysisRequest,
    schema::*,
    storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery},
};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    time::{Duration, Instant},
};
fn fixture(
    size: usize,
) -> (
    tempfile::TempDir,
    CaseWorkspace,
    SearchQuery,
    std::path::PathBuf,
) {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("asset.bin");
    let mut file = std::fs::File::create(&source).unwrap();
    let block = vec![17; 65536];
    let mut hash = Sha256::new();
    let mut remaining = size;
    while remaining > 0 {
        let n = remaining.min(block.len());
        file.write_all(&block[..n]).unwrap();
        hash.update(&block[..n]);
        remaining -= n;
    }
    file.sync_all().unwrap();
    let case = CaseWorkspace::create(
        temp.path().join("case.mxcase"),
        "Caller-opened content evidence",
    )
    .unwrap();
    let scan = case
        .begin_scan("synthetic record over real file", "test")
        .unwrap();
    let mut record = ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse("asset.bin").unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: size as u64,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: None,
    });
    record.digests.push(ContentDigest {
        algorithm: DigestAlgorithm::Sha256,
        bytes: hash.finalize().to_vec(),
    });
    case.append_record(&scan, &record).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    (
        temp,
        case,
        SearchQuery::new(scan, SearchExpression::All(vec![])),
        source,
    )
}
#[test]
fn shared_application_path_requires_explicit_verified_sources_and_pins_revision() {
    let (_temp, case, query, source) = fixture(1024 * 1024);
    let mut request = AnalysisRequest::new(&case, query, AnalysisKind::ContentSimilarity).unwrap();
    let absent = app::analysis_jobs::run(&case, &request, JobControl::new()).unwrap();
    assert_eq!(absent.summary().status, JobStatus::NotRun);
    assert_eq!(absent.summary().evidence_input_bytes, 0);
    request.content_source = Some(source.clone());
    let valid = app::analysis_jobs::run(&case, &request, JobControl::new()).unwrap();
    assert_eq!(
        valid.summary().status,
        JobStatus::Complete,
        "{:?}",
        valid.summary()
    );
    assert_eq!(valid.summary().evidence_input_bytes, 1024 * 1024);
    assert_eq!(valid.summary().counts["content_fingerprint_records"], 1);
    assert!(valid.summary().input_bytes > valid.summary().evidence_input_bytes);
    std::fs::write(&source, vec![18; 1024 * 1024]).unwrap();
    let changed = app::analysis_jobs::run(&case, &request, JobControl::new()).unwrap();
    assert_eq!(changed.summary().status, JobStatus::Failed);
    assert_eq!(changed.summary().evidence_input_bytes, 1024 * 1024);
    assert!(changed.page("content_similar", 0, 10).is_err());
    assert_eq!(std::fs::read(&source).unwrap()[0], 18);
    case.begin_scan("later", "test").unwrap();
    assert!(app::analysis_jobs::run(&case, &request, JobControl::new()).is_err());
    assert!(valid.page("content_similar", 0, 10).is_err());
}
#[test]
fn cancellation_after_source_reads_begin_counts_reads_and_cleans_private_index() {
    let (_temp, case, query, source) = fixture(64 * 1024 * 1024);
    let mut request = AnalysisRequest::new(&case, query, AnalysisKind::ContentSimilarity).unwrap();
    request.content_source = Some(source.clone());
    let control = JobControl::new();
    let signal = control.clone();
    let cancel = std::thread::spawn(move || {
        let start = Instant::now();
        while signal.progress().evidence_input_bytes == 0
            && start.elapsed() < Duration::from_secs(15)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            signal.progress().evidence_input_bytes > 0,
            "source reading did not start"
        );
        signal.cancel();
    });
    let job = app::analysis_jobs::run(&case, &request, control).unwrap();
    cancel.join().unwrap();
    assert_eq!(
        job.summary().status,
        JobStatus::Cancelled,
        "{:?}",
        job.summary()
    );
    assert!(
        job.summary().evidence_input_bytes > 0
            && job.summary().evidence_input_bytes < 64 * 1024 * 1024
    );
    assert_eq!(std::fs::metadata(source).unwrap().len(), 64 * 1024 * 1024);
    let path = job.temporary_path().to_owned();
    drop(job);
    assert!(!path.exists());
}
#[test]
fn output_stream_failure_and_source_validation_never_replace_existing_files() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("output.json");
    let result = app::workflows::write_stream(
        &output,
        3,
        |w| {
            w.write_all(b"too long")?;
            Ok(())
        },
        || Ok(()),
    );
    assert!(result.is_err());
    assert!(!output.exists());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    let result = app::workflows::write_stream(
        &output,
        100,
        |w| {
            w.write_all(b"{}")?;
            Ok(())
        },
        || Err(std::io::Error::other("case changed")),
    );
    assert!(result.is_err());
    assert!(!output.exists());
    std::fs::write(&output, b"previous").unwrap();
    assert!(
        app::workflows::write_stream(
            &output,
            100,
            |w| {
                w.write_all(b"{}")?;
                Ok(())
            },
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(std::fs::read(output).unwrap(), b"previous");
}
