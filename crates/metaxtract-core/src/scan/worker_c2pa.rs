//! Operation-specific binding; process management stays in worker.rs.
use super::{BundledWorker, Operation, REQUEST_LIMIT, codec, engine_fingerprint, invalid};
use crate::{
    c2pa::{C2paPolicySnapshot, C2paSnapshot, C2paWorkerAssessment, ParserLimits},
    scan::{ExecutionContext, FileStamp, NativePath, OpenedEvidence, ScanControl, ScanOptions},
    schema::*,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::PathBuf,
    process::Stdio,
};
use tempfile::NamedTempFile;

#[derive(Serialize, Deserialize)]
struct Captured {
    path: PathBuf,
    stamp: FileStamp,
    source: SourceDescriptor,
    sha256: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Policy {
    id: String,
    evaluation_time_unix: i64,
    anchors: Captured,
}
#[derive(Serialize, Deserialize)]
struct Request {
    operation: Operation,
    engine: String,
    request_id: String,
    manifest: Captured,
    original: Option<Captured>,
    policy: Option<Policy>,
    limits: ParserLimits,
    remaining_ms: u64,
}
#[derive(Serialize, Deserialize)]
enum ErrorKind {
    InvalidInput,
    InvalidData,
    Interrupted,
    TimedOut,
    Other,
}
#[derive(Serialize, Deserialize)]
struct Failure {
    kind: ErrorKind,
    message: String,
}
impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        let kind = match error.kind() {
            io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            io::ErrorKind::InvalidData => ErrorKind::InvalidData,
            io::ErrorKind::Interrupted => ErrorKind::Interrupted,
            io::ErrorKind::TimedOut => ErrorKind::TimedOut,
            _ => ErrorKind::Other,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }
}
impl From<Failure> for io::Error {
    fn from(error: Failure) -> Self {
        let kind = match error.kind {
            ErrorKind::InvalidInput => io::ErrorKind::InvalidInput,
            ErrorKind::InvalidData => io::ErrorKind::InvalidData,
            ErrorKind::Interrupted => io::ErrorKind::Interrupted,
            ErrorKind::TimedOut => io::ErrorKind::TimedOut,
            ErrorKind::Other => io::ErrorKind::Other,
        };
        io::Error::new(kind, error.message)
    }
}
#[derive(Serialize, Deserialize)]
struct Response {
    operation: Operation,
    engine: String,
    request_id: String,
    request_sha256: Vec<u8>,
    result: Result<C2paWorkerAssessment, Failure>,
}
fn captured(input: &C2paSnapshot, limit: u64) -> io::Result<(Captured, File)> {
    let metadata = fs::symlink_metadata(&input.path)?;
    if !metadata.is_file()
        || metadata.is_symlink()
        || input.sha256.len() != 32
        || input.source.kind != SourceKind::File
        || input.source.path.depth() != 0
    {
        return Err(invalid("invalid C2PA private snapshot"));
    }
    let file = File::open(&input.path)?;
    let stamp = FileStamp::read(&file)?;
    if stamp.size_bytes > limit || stamp.size_bytes != input.source.identity.size_bytes {
        return Err(invalid("C2PA snapshot size differs"));
    }
    Ok((
        Captured {
            path: input.path.clone(),
            stamp,
            source: input.source.clone(),
            sha256: input.sha256.clone(),
        },
        file,
    ))
}
impl BundledWorker {
    /// Uses the scanner's supervisor and standard memory/result limits.
    pub fn assess_c2pa(
        &self,
        manifest: &C2paSnapshot,
        original: Option<&C2paSnapshot>,
        policy: Option<&C2paPolicySnapshot>,
        limits: ParserLimits,
        context: &ExecutionContext,
    ) -> io::Result<C2paWorkerAssessment> {
        context.checkpoint()?;
        let (manifest, input) = captured(manifest, limits.max_source_bytes)?;
        let original = original
            .map(|value| captured(value, limits.max_source_bytes).map(|v| v.0))
            .transpose()?;
        let policy = policy
            .map(|value| {
                Ok::<_, io::Error>(Policy {
                    id: value.id.clone(),
                    evaluation_time_unix: value.evaluation_time_unix,
                    anchors: captured(&value.anchors, 4 * 1024 * 1024)?.0,
                })
            })
            .transpose()?;
        let mut control = NamedTempFile::new_in(self.snapshots.path())?;
        let request_id = Sha256::digest(codec::encode(
            &NativePath::from_path(control.path()),
            REQUEST_LIMIT,
        )?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
        context.checkpoint()?;
        let request = Request {
            operation: Operation::C2pa,
            engine: engine_fingerprint().into(),
            request_id,
            manifest,
            original,
            policy,
            limits,
            remaining_ms: context.remaining_ms(),
        };
        let bytes = codec::encode(&request, REQUEST_LIMIT)?;
        let options = ScanOptions::default();
        let response: Response = self.exchange(
            &mut control,
            &bytes,
            Stdio::from(input),
            super::ProcessPolicy {
                credential: None,
                max_memory_bytes: options.max_memory_bytes,
                max_wire_bytes: super::wire_limit(options.max_result_bytes),
            },
            context,
        )?;
        context.checkpoint()?;
        if response.operation != Operation::C2pa
            || response.engine != engine_fingerprint()
            || response.request_id != request.request_id
            || response.request_sha256.as_slice() != Sha256::digest(&bytes).as_slice()
        {
            return Err(invalid(
                "C2PA worker operation, engine or request binding differs; rebuild the application and worker together",
            ));
        }
        let result = response.result.map_err(io::Error::from)?;
        if result.record.source != request.manifest.source
            || result.record.digests
                != vec![ContentDigest {
                    algorithm: DigestAlgorithm::Sha256,
                    bytes: request.manifest.sha256.clone(),
                }]
            || result.trust_anchor_count > 64
            || (request.policy.is_none() && result.trust_anchor_count != 0)
            || (request.policy.is_some() && result.trust_anchor_count == 0)
        {
            return Err(invalid("C2PA worker source or policy binding differs"));
        }
        let evidence = OpenedEvidence {
            file: File::open(&request.manifest.path)?,
            relative: NativePath::from_path(std::path::Path::new("manifest")),
            evidence_path: request.manifest.source.path.root_path().clone(),
            stamp: request.manifest.stamp,
        };
        let mut validation = options;
        validation.recursive.parser = limits;
        super::validate_records(std::slice::from_ref(&result.record), &evidence, &validation)?;
        if super::super::memory::record_bytes(&result.record) > validation.max_result_bytes {
            return Err(invalid(
                "C2PA worker result exceeds retained metadata budget",
            ));
        }
        context.checkpoint()?;
        Ok(result)
    }
}
fn verify(file: &mut File, snapshot: &Captured, context: &ExecutionContext) -> io::Result<()> {
    context.checkpoint()?;
    if FileStamp::read(file)? != snapshot.stamp || snapshot.sha256.len() != 32 {
        return Err(invalid("C2PA worker input identity differs"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut digest = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 65536];
    loop {
        context.checkpoint()?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| invalid("C2PA snapshot size overflow"))?;
        if total > snapshot.stamp.size_bytes {
            return Err(invalid("C2PA worker snapshot grew"));
        }
        digest.update(&buffer[..count]);
    }
    if total != snapshot.stamp.size_bytes
        || digest.finalize().as_slice() != snapshot.sha256.as_slice()
        || FileStamp::read(file)? != snapshot.stamp
    {
        return Err(invalid("C2PA worker snapshot bytes differ"));
    }
    Ok(())
}
fn open(snapshot: &Captured, max: u64, context: &ExecutionContext) -> io::Result<File> {
    context.checkpoint()?;
    let metadata = fs::symlink_metadata(&snapshot.path)?;
    if !metadata.is_file() || metadata.is_symlink() || metadata.len() > max {
        return Err(invalid("C2PA worker capture is not a bounded regular file"));
    }
    let mut file = File::open(&snapshot.path)?;
    verify(&mut file, snapshot, context)?;
    Ok(file)
}
fn native_error(error: metaxtract_native::NativeError) -> io::Error {
    io::Error::new(
        if error.code == metaxtract_native::NativeErrorCode::DeadlineExceeded {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::Other
        },
        error,
    )
}
fn assess(
    request: &Request,
    after_carrier_parse: impl FnOnce(),
) -> io::Result<C2paWorkerAssessment> {
    if request.engine != engine_fingerprint()
        || request.remaining_ms == 0
        || request.operation != Operation::C2pa
    {
        return Err(invalid("C2PA worker engine, operation or deadline differs"));
    }
    let options = ScanOptions::default();
    if !metaxtract_native::configure_worker_memory_limit(options.max_memory_bytes) {
        return Err(io::Error::other("could not apply worker memory limit"));
    }
    let context = ScanControl::new().context(
        request
            .remaining_ms
            .min(u64::from(request.limits.max_wall_time_ms)),
    );
    let mut manifest_file = super::stdin_file()?;
    verify(&mut manifest_file, &request.manifest, &context)?;
    let mut original_file = request
        .original
        .as_ref()
        .map(|s| open(s, request.limits.max_source_bytes, &context))
        .transpose()?;
    let mut anchors_file = request
        .policy
        .as_ref()
        .map(|p| open(&p.anchors, 4 * 1024 * 1024, &context))
        .transpose()?;
    let trust = request
        .policy
        .as_ref()
        .map(|policy| {
            let file = anchors_file.as_mut().expect("policy capture");
            file.seek(SeekFrom::Start(0))?;
            let mut bytes = Vec::new();
            file.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            metaxtract_native::C2paTrustPolicy::from_pem(
                policy.id.clone(),
                policy.evaluation_time_unix,
                &bytes,
            )
        })
        .transpose()?;
    context.checkpoint()?;
    let input = metaxtract_native::BoundedInput::from_file(
        manifest_file.try_clone()?,
        request.limits.input_limits(),
    )
    .map_err(native_error)?;
    let asset = original_file
        .as_ref()
        .map(|file| {
            metaxtract_native::BoundedInput::from_file(
                file.try_clone().map_err(io::Error::other)?,
                request.limits.input_limits(),
            )
            .map_err(native_error)
        })
        .transpose()?;
    let mut limits = request.limits;
    limits.max_wall_time_ms = limits
        .max_wall_time_ms
        .min(context.remaining_ms().min(u64::from(u32::MAX)) as u32);
    context.checkpoint()?;
    #[cfg(feature = "conformance")]
    let extracted = metaxtract_native::inspect_c2pa_association_for_conformance(
        &input,
        asset.as_ref(),
        trust.as_ref(),
        limits,
        after_carrier_parse,
    )
    .map_err(native_error)?;
    #[cfg(not(feature = "conformance"))]
    let extracted = {
        let _ = after_carrier_parse;
        metaxtract_native::inspect_c2pa_association(&input, asset.as_ref(), trust.as_ref(), limits)
            .map_err(native_error)?
    };
    context.checkpoint()?;
    if extracted
        .error
        .as_ref()
        .is_some_and(|e| e.code == metaxtract_native::NativeErrorCode::DeadlineExceeded)
    {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "C2PA native assessment deadline exceeded",
        ));
    }
    verify(&mut manifest_file, &request.manifest, &context)?;
    if let (Some(file), Some(snapshot)) = (&mut original_file, &request.original) {
        verify(file, snapshot, &context)?;
    }
    if let (Some(file), Some(policy)) = (&mut anchors_file, &request.policy) {
        verify(file, &policy.anchors, &context)?;
    }
    let mut record = ExtractionRecord::new(request.manifest.source.clone());
    record.digests.push(ContentDigest {
        algorithm: DigestAlgorithm::Sha256,
        bytes: request.manifest.sha256.clone(),
    });
    let parser = ParserDescriptor {
        id: "c2pa.manifest".into(),
        name: "Bounded offline Content Credentials assessment".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        library: None,
    };
    record.observations = extracted
        .observations
        .iter()
        .enumerate()
        .map(|(index, o)| {
            o.to_canonical(
                ObservationId::new(index as u64),
                record.source.path.clone(),
                parser.clone(),
            )
        })
        .collect();
    if let Some(error) = extracted.error {
        record.status = ExtractionStatus::Partial;
        record.diagnostics.push(Diagnostic {
            code: "c2pa.assessment.partial".into(),
            severity: DiagnosticSeverity::Warning,
            stage: DiagnosticStage::Parse,
            message: error.to_string(),
            parser: Some(parser),
            source: record.source.path.clone(),
            source_range: None,
            related_observations: vec![],
            recoverable: true,
        });
    }
    if super::super::memory::record_bytes(&record) > options.max_result_bytes {
        return Err(io::Error::other(
            "C2PA worker result exceeds retained metadata budget",
        ));
    }
    context.checkpoint()?;
    Ok(C2paWorkerAssessment {
        record,
        trust_anchor_count: trust.as_ref().map_or(0, |p| p.anchors_der.len()),
    })
}
pub(super) fn run(
    bytes: &[u8],
    output: impl io::Write,
    after_carrier_parse: impl FnOnce(),
) -> io::Result<()> {
    let request: Request = codec::decode(bytes, REQUEST_LIMIT)?;
    let response = Response {
        operation: Operation::C2pa,
        engine: engine_fingerprint().into(),
        request_id: request.request_id.clone(),
        request_sha256: Sha256::digest(bytes).to_vec(),
        result: assess(&request, after_carrier_parse).map_err(Failure::from),
    };
    super::write_frame(
        output,
        &response,
        super::wire_limit(ScanOptions::default().max_result_bytes),
    )
}
