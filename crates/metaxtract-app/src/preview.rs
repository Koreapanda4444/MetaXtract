//! Evidence previews use an explicitly chosen source, a verified snapshot and the bundled worker.
use crate::{core::scan::ScanControl, schema::*};
use sha2::{Digest, Sha256};
use std::{io, path::Path};
const MAX_SOURCE: usize = 64 * 1024 * 1024;
const MAX_PDF_SOURCE: usize = 1024 * 1024 * 1024;
const MAX_TEXT: usize = 32768;
#[derive(Clone, Debug, serde::Serialize)]
pub struct Preview {
    pub verified: bool,
    pub source: EvidencePath,
    pub source_sha256: String,
    pub pdf_requested_page: Option<u32>,
    pub bytes: u64,
    pub text: String,
    pub hex: Vec<String>,
    pub width: usize,
    pub height: usize,
    pub rgb: Vec<u8>,
    pub notices: Vec<String>,
    pub pdf_page: Option<u32>,
    pub pdf_pages: Option<u32>,
    pub pdf_runs: Vec<PdfTextRun>,
}
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct PdfTextRun {
    pub namespace: String,
    pub text: String,
    pub raw_codes_hex: String,
    pub mapping_status: String,
    pub page_object: String,
    pub content_object: String,
    pub font_object: String,
    pub cmap_object: String,
}
fn name(o: &MetadataObservation) -> &str {
    o.tag.name.as_deref().unwrap_or("")
}
fn raw(o: &MetadataObservation) -> &RawValue {
    o.interpreted_value.as_ref().unwrap_or(&o.raw_value)
}
fn text(v: &RawValue) -> Option<&str> {
    if let RawValue::Text(t) = v {
        Some(t.text.as_str())
    } else {
        None
    }
}
fn number(v: &RawValue) -> Option<usize> {
    match v {
        RawValue::Unsigned(n) => usize::try_from(*n).ok(),
        RawValue::Signed(n) => usize::try_from(*n).ok(),
        _ => None,
    }
}
fn push(out: &mut String, s: &str) {
    for c in s.chars() {
        if out.len() + c.len_utf8() > MAX_TEXT {
            return;
        }
        out.push(c);
    }
    if out.len() < MAX_TEXT {
        out.push('\n');
    }
}
pub fn load(record: &ExtractionRecord, path: &Path) -> io::Result<Preview> {
    load_page(record, path, 1, ScanControl::new())
}
/// Page is one-based. Verification is streaming and cancellable; only the requested PDF page is decoded.
pub fn load_page(
    record: &ExtractionRecord,
    path: &Path,
    page: u32,
    control: ScanControl,
) -> io::Result<Preview> {
    use std::io::{Read, Write};
    if page == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PDF page numbers start at 1",
        ));
    }
    let execution = control.context(30_000);
    execution.checkpoint()?;
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mime = record
        .source
        .detected_media_type
        .as_deref()
        .or(record.source.declared_media_type.as_deref())
        .unwrap_or("");
    let pdf = mime == "application/pdf" || extension == "pdf";
    let source_limit = if pdf { MAX_PDF_SOURCE } else { MAX_SOURCE };
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > source_limit as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "preview requires a regular file within the 1 GiB PDF / 64 MiB other-source limit",
        ));
    }
    let expected = record
        .digests
        .iter()
        .find(|d| d.algorithm == DigestAlgorithm::Sha256 && d.bytes.len() == 32)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "preview requires the recorded SHA-256",
            )
        })?;
    if meta.len() != record.source.identity.size_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "selected source size differs from the recorded source",
        ));
    }
    let directory = tempfile::tempdir()?;
    let mut filename = std::ffi::OsString::from("evidence");
    if let Some(ext) = path.extension() {
        filename.push(".");
        filename.push(ext);
    }
    let source = directory.path().join(filename);
    let mut input = std::fs::File::open(path)?;
    let opened_meta = input.metadata()?;
    if !opened_meta.is_file()
        || opened_meta.len() != meta.len()
        || opened_meta.modified().ok() != meta.modified().ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source changed before preview verification",
        ));
    }
    let mut snapshot = std::fs::File::create(&source)?;
    let mut hasher = Sha256::new();
    let mut bytes = Vec::with_capacity(65536);
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop {
        execution.checkpoint()?;
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("preview source size overflow"))?;
        if total > source_limit as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "preview source read budget exceeded",
            ));
        }
        hasher.update(&buffer[..count]);
        snapshot.write_all(&buffer[..count])?;
        let keep = (65536 - bytes.len()).min(count);
        bytes.extend_from_slice(&buffer[..keep]);
    }
    snapshot.flush()?;
    drop(snapshot);
    let after = input.metadata()?;
    let verified_sha256 = hasher.finalize();
    if total != record.source.identity.size_bytes
        || after.len() != opened_meta.len()
        || after.modified().ok() != opened_meta.modified().ok()
        || verified_sha256.as_slice() != expected.bytes
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "selected source does not match the recorded size and SHA-256, or changed during verification",
        ));
    }
    execution.checkpoint()?;
    let mut preview = Preview { verified: true, source: record.source.path.clone(),
        source_sha256: verified_sha256.iter().map(|byte| format!("{byte:02x}")).collect(),
        pdf_requested_page: pdf.then_some(page),
        bytes: total, text: String::new(), hex: vec![], width: 0, height: 0, rgb: vec![],
        notices: vec!["Source size and SHA-256 verified / 원본 크기·SHA-256 일치".into(), "Bounded preview; originals and case metadata remain unchanged. / 제한된 미리보기이며 원본과 케이스 메타데이터를 변경하지 않습니다.".into()],
        pdf_page: None, pdf_pages: None, pdf_runs: vec![] };
    for (line, chunk) in bytes[..bytes.len().min(65536)].chunks(16).enumerate() {
        preview.hex.push(format!(
            "{:08x}  {:47}  {}",
            line * 16,
            chunk
                .iter()
                .map(|n| format!("{n:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            chunk
                .iter()
                .map(|n| if (32..127).contains(n) {
                    char::from(*n)
                } else {
                    '.'
                })
                .collect::<String>()
        ));
    }
    if total > 65536 {
        preview
            .notices
            .push("Hex shows the first 64 KiB / 16진수는 처음 64 KiB만 표시".into());
    }
    if (mime.starts_with("text/")
        || [
            "txt", "md", "log", "json", "xml", "csv", "yaml", "yml", "toml", "ini", "py", "sh",
            "rs", "cpp",
        ]
        .contains(&extension.as_str()))
        && let Ok(s) = std::str::from_utf8(&bytes)
        && !s.contains('\0')
    {
        push(&mut preview.text, s);
    }
    drop(bytes);
    let case_path = directory.path().join("preview.mxcase");
    let mut request = crate::scan::ScanRequest::new(source, case_path.clone());
    request.workers = 1;
    request.options.scheduling_window = 1;
    request.options.queue_capacity = 1;
    request.options.recursive.preview = true;
    request.options.recursive.preview_only = true;
    request.options.recursive.preview_page = page - 1;
    request.options.recursive.max_depth = 0;
    request.options.recursive.max_nodes = 1;
    request.options.recursive.max_wall_time_ms = 15000;
    request.options.recursive.parser.max_wall_time_ms = 10000;
    request.options.file_wall_time_ms = 20000;
    request.options.recursive.parser.max_source_bytes = source_limit as u64;
    // The verified root remains file-backed. This budget covers retained virtual
    // members, not the source file's streaming size, and must fit the worker's
    // conservative reservation alongside decoding, result and hash buffers.
    request.options.recursive.max_total_input_bytes = 32 * 1024 * 1024;
    request.options.recursive.parser.max_allocation_bytes = 256 * 1024 * 1024;
    request.options.recursive.parser.max_read_bytes = 64 * 1024 * 1024;
    request.options.recursive.parser.max_decoded_bytes = 32 * 1024 * 1024;
    request.options.recursive.parser.max_entries = 10000;
    request.options.recursive.parser.max_observations = 30000;
    request.options.max_result_bytes = 32 * 1024 * 1024;
    request.options.max_memory_bytes = 512 * 1024 * 1024;
    let outcome = match crate::scan::run(&request, control.clone(), |_| execution.checkpoint()) {
        Ok(out) => out,
        Err(error) => {
            control.checkpoint()?;
            preview.notices.push(format!(
                "Native preview unavailable / 네이티브 미리보기 사용 불가: {error}"
            ));
            return Ok(preview);
        }
    };
    control.checkpoint()?;
    let case = crate::open_case(&case_path, false)?;
    preview.notices.extend(
        outcome
            .errors
            .iter()
            .take(8)
            .map(|e| format!("{}: {}", e.path, e.message)),
    );
    let records = crate::collect(
        &case,
        &crate::analysis::search::parse(&outcome.scan_id, "")?,
    )?;
    for record in records {
        control.checkpoint()?;
        let mut runs = std::collections::BTreeMap::<String, PdfTextRun>::new();
        for o in &record.observations {
            if o.provenance.parser.id == "pdf.preview" {
                if name(o) == "preview_page_loaded" {
                    preview.pdf_page = number(raw(o)).and_then(|n| n.try_into().ok());
                }
                if name(o) == "preview_declared_page_count" {
                    preview.pdf_pages = number(raw(o)).and_then(|n| n.try_into().ok());
                }
                if o.tag.namespace.contains(".run") && runs.len() < 4096 {
                    let run = runs
                        .entry(o.tag.namespace.clone())
                        .or_insert_with(|| PdfTextRun {
                            namespace: o.tag.namespace.clone(),
                            ..Default::default()
                        });
                    let rendered = text(raw(o)).unwrap_or("").to_owned();
                    match name(o) {
                        "preview_raw_codes" => {
                            if let RawValue::Bytes(bytes) = raw(o) {
                                run.raw_codes_hex =
                                    bytes.iter().map(|v| format!("{v:02x}")).collect();
                            }
                        }
                        "preview_run_text" => run.text = rendered,
                        "preview_mapping_status" => run.mapping_status = rendered,
                        "preview_page_object" => run.page_object = rendered,
                        "preview_content_object" => run.content_object = rendered,
                        "preview_font_object" => run.font_object = rendered,
                        "preview_cmap_object" => run.cmap_object = rendered,
                        _ => {}
                    }
                }
            }
            if name(o) == "preview_pixels" && preview.rgb.is_empty() {
                let find = |field: &str| {
                    record.observations.iter().find(|p| {
                        name(p) == field
                            && p.tag.namespace == o.tag.namespace
                            && p.provenance.parser.id == o.provenance.parser.id
                            && p.provenance.stream_id == o.provenance.stream_id
                    })
                };
                let width = find("preview_width")
                    .and_then(|p| number(raw(p)))
                    .unwrap_or(0);
                let height = find("preview_height")
                    .and_then(|p| number(raw(p)))
                    .unwrap_or(0);
                if let RawValue::Bytes(rgb) = raw(o)
                    && width > 0
                    && height > 0
                    && width <= 4096
                    && height <= 4096
                    && width.checked_mul(height).and_then(|n| n.checked_mul(3)) == Some(rgb.len())
                    && rgb.len() <= 8 * 1024 * 1024
                    && find("preview_format").and_then(|p| text(raw(p))) == Some("RGB24")
                {
                    preview.width = width;
                    preview.height = height;
                    preview.rgb = rgb.clone();
                }
            }
            if name(o) == "preview_text"
                && let Some(s) = text(raw(o))
            {
                push(&mut preview.text, s);
            }
            if name(o) == "preview_note"
                && let Some(s) = text(raw(o))
            {
                preview.notices.push(s.to_owned());
            }
            if name(o).starts_with("sample_")
                || name(o).starts_with("frame_")
                || name(o).starts_with("decoded_")
            {
                let rendered = match raw(o) {
                    RawValue::Text(t) => Some(t.text.clone()),
                    RawValue::Unsigned(n) => Some(n.to_string()),
                    RawValue::Signed(n) => Some(n.to_string()),
                    _ => None,
                };
                if let Some(s) = rendered {
                    push(&mut preview.text, &format!("{}: {s}", name(o)));
                }
            }
        }
        preview.pdf_runs.extend(runs.into_values());
        for diagnostic in record.diagnostics.iter().take(12) {
            preview
                .notices
                .push(format!("{}: {}", diagnostic.code, diagnostic.message));
        }
    }
    if preview.text.len() >= MAX_TEXT {
        preview
            .notices
            .push("Text preview reached 32 KiB / 텍스트 미리보기 32 KiB 한도 도달".into());
    }
    if pdf && preview.pdf_page.is_none() {
        preview.notices.push("Requested PDF page was not available within the preview limits / 요청한 PDF 페이지를 미리보기 한도 내에서 불러오지 못했습니다.".into());
    }
    if preview.rgb.is_empty() && !pdf {
        preview.notices.push("No supported RGB preview was available; text/hex remain available. / 지원되는 RGB 미리보기가 없어 텍스트·16진수로 표시합니다.".into());
    }
    if !preview.rgb.is_empty() {
        preview.notices.push("First decoded frame; embedded display transforms may remain unapplied. / 첫 디코딩 프레임이며 내장된 표시 변환이 적용되지 않을 수 있습니다.".into());
    }
    preview.notices.truncate(40);
    Ok(preview)
}

pub fn source_candidate(
    case: &crate::storage::CaseWorkspace,
    scan: &str,
    record: &ExtractionRecord,
) -> io::Result<std::path::PathBuf> {
    if record.source.path.depth() != 0 || record.source.kind != SourceKind::File {
        return Err(io::Error::other(
            "embedded evidence requires an independently extracted matching source",
        ));
    }
    let receipt = case
        .scan_receipt(scan, "application.session")?
        .ok_or_else(|| io::Error::other("scan has no native source receipt"))?;
    let root: crate::core::scan::NativePath =
        serde_json::from_value(receipt["root"].clone()).map_err(io::Error::other)?;
    let root = root.to_path()?;
    if std::fs::symlink_metadata(&root)?.is_file() {
        return Ok(root);
    }
    let mut path = root;
    for component in record.source.path.root_path().as_str().split('/') {
        path.push(component);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(bytes: &[u8]) -> ExtractionRecord {
        let mut record = ExtractionRecord::new(SourceDescriptor {
            path: EvidencePath::root(RelativePath::parse("source.pdf").unwrap()),
            kind: SourceKind::File,
            identity: FileIdentity {
                size_bytes: bytes.len() as u64,
                modified_ns: None,
                created_ns: None,
                stable_id: None,
            },
            declared_media_type: None,
            detected_media_type: Some("application/pdf".into()),
        });
        record.digests.push(ContentDigest {
            algorithm: DigestAlgorithm::Sha256,
            bytes: Sha256::digest(bytes).to_vec(),
        });
        record
    }
    #[test]
    fn cancellation_and_invalid_page_stop_before_source_access() {
        let source = Path::new("nonexistent-preview-source.pdf");
        let r = record(b"fixture");
        let error = load_page(&r, source, 0, ScanControl::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let control = ScanControl::new();
        control.cancel();
        let error = load_page(&r, source, 1, control).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }
    #[test]
    fn same_size_wrong_source_is_rejected_before_worker_and_remains_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.pdf");
        std::fs::write(&path, b"changed").unwrap();
        let error = load_page(&record(b"fixture"), &path, 1, ScanControl::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(path).unwrap(), b"changed");
    }
    #[test]
    fn oversized_pdf_is_rejected_without_reading_or_allocating_its_contents() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.pdf");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_PDF_SOURCE as u64 + 1).unwrap();
        let error = load_page(&record(b""), &path, 1, ScanControl::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    #[cfg(unix)]
    #[test]
    fn chosen_symlink_is_not_accepted_as_the_original_source() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original.pdf");
        let link = directory.path().join("linked.pdf");
        std::fs::write(&original, b"fixture").unwrap();
        std::os::unix::fs::symlink(&original, &link).unwrap();
        let error = load_page(&record(b"fixture"), &link, 1, ScanControl::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
