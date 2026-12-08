use metaxtract_analysis::{self as analysis, AnalysisLimits};
use metaxtract_schema::*;
use metaxtract_storage::{
    CaseWorkspace, ScanStatus, SearchExpression, SearchField, SearchOperator, SearchPredicate,
    SearchQuery,
};

fn text(value: &str) -> RawValue {
    RawValue::Text(TextValue {
        text: value.into(),
        original_encoding: Some("ASCII".into()),
        language: None,
        encoded_bytes: Some(value.as_bytes().to_vec()),
        lossless: true,
    })
}
fn record() -> ExtractionRecord {
    ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse("camera.jpg").unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 2000,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("image/jpeg".into()),
    })
}
fn observe(
    record: &mut ExtractionRecord,
    namespace: &str,
    name: &str,
    value: RawValue,
) -> ObservationId {
    let id = ObservationId::new(record.observations.len() as u64);
    record.observations.push(MetadataObservation {
        id,
        tag: TagIdentity {
            namespace: namespace.into(),
            code: TagCode::Text(name.into()),
            name: Some(name.into()),
        },
        raw_value: value,
        interpreted_value: None,
        unit: None,
        provenance: Provenance {
            parser: ParserDescriptor {
                id: "images.metadata".into(),
                name: "native image metadata".into(),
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
    id
}
fn normalize(record: &mut ExtractionRecord) {
    record.claims.extend(
        analysis::normalize::normalize(record, AnalysisLimits::default())
            .unwrap()
            .claims,
    );
    record.claims = analysis::validation::reconcile(record, AnalysisLimits::default())
        .unwrap()
        .claims;
}

#[test]
fn vendor_and_standard_alternatives_keep_links_and_do_not_invent_independent_agreement() {
    let mut r = record();
    let standard = observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0",
        "lens_model",
        text("Standard lens"),
    );
    let vendor = observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.canon",
        "lens_model",
        text("Vendor lens"),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0",
        "body_serial_number",
        text("123456"),
    );
    let serial = observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.canon",
        "body_serial_number",
        RawValue::Unsigned(123456),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.canon",
        "iso_setting_code",
        RawValue::Unsigned(17),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0",
        "iso",
        RawValue::Unsigned(100),
    );
    normalize(&mut r);
    let lenses = r
        .claims
        .iter()
        .filter(|c| c.key.as_str() == "metadata.lens_model")
        .collect::<Vec<_>>();
    assert_eq!(lenses.len(), 2);
    for c in lenses {
        assert_eq!(c.agreement, AgreementLevel::Disputed);
        assert_eq!(c.resolution, ClaimResolution::Unresolved);
        assert!(
            c.supporting_observations.contains(&standard)
                || c.supporting_observations.contains(&vendor)
        );
    }
    let serials = r
        .claims
        .iter()
        .filter(|c| c.key.as_str() == "metadata.device_serial")
        .collect::<Vec<_>>();
    assert_eq!(serials.len(), 2);
    assert!(
        serials
            .iter()
            .all(|c| c.value == NormalizedValue::Text("123456".into())
                && c.agreement == AgreementLevel::SingleParser
                && c.supporting_observations.contains(&serial))
    );
    assert_eq!(
        r.claims
            .iter()
            .filter(|c| c.key.as_str() == "camera.iso")
            .count(),
        2
    );
    assert!(
        r.claims
            .iter()
            .filter(|c| c.key.as_str() == "camera.iso")
            .all(|c| c.agreement == AgreementLevel::SingleParser)
    );
    assert_eq!(r.observations.len(), 6);
}

#[test]
fn unknown_codes_are_searchable_and_scoped_but_never_guess_a_lens_or_timezone() {
    let mut r = record();
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.sony",
        "lens_type_code",
        RawValue::Unsigned(u64::MAX),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.sony",
        "white_balance_code",
        RawValue::Unsigned(999),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0",
        "datetime_original",
        text("2026:12:08 09:30:00"),
    );
    normalize(&mut r);
    assert!(
        r.claims
            .iter()
            .any(|c| c.key.as_str() == "camera.sony.lens_type_code"
                && c.value == NormalizedValue::Unsigned(u64::MAX))
    );
    assert!(!r.claims.iter().any(|c| matches!(
        c.key.as_str(),
        "metadata.lens_model" | "camera.white_balance"
    )));
    let timeline = analysis::provenance::timeline(&[r.clone()], AnalysisLimits::default()).unwrap();
    assert_eq!(timeline.len(), 1);
    assert_eq!(timeline[0].timestamp.utc_offset_minutes, None);
    assert_eq!(timeline[0].timestamp.unix_seconds, None);
    let tmp = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(tmp.path().join("camera.mxcase"), "Camera").unwrap();
    let scan = case
        .begin_scan("synthetic-camera", "vendor-regression")
        .unwrap();
    case.append_record(&scan, &r).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let query = SearchQuery::new(
        &scan,
        SearchExpression::Predicate(SearchPredicate {
            field: SearchField::Claim(CanonicalKey::parse("camera.sony.lens_type_code").unwrap()),
            operator: SearchOperator::Exists,
            value: String::new(),
        }),
    );
    assert_eq!(
        case.search_records(&query, None, 100).unwrap().items.len(),
        1
    );
}

#[test]
fn owner_and_serial_cannot_reappear_from_vendor_raw_aliases_in_privacy_derivatives() {
    let mut r = record();
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.canon",
        "owner_name",
        text("PRIVATE_OWNER"),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.canon",
        "tag_0x9",
        RawValue::Bytes(b"PRIVATE_OWNER".to_vec()),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0",
        "maker_note",
        RawValue::Bytes(b"PRIVATE_OWNER PRIVATE_SERIAL".to_vec()),
    );
    observe(
        &mut r,
        "image.jpeg.exif.ifd0.exif0.maker_note.canon",
        "body_serial_number",
        text("PRIVATE_SERIAL"),
    );
    normalize(&mut r);
    let result = analysis::redaction::preview(
        &r,
        &analysis::redaction::RedactionProfile::privacy(),
        None,
        AnalysisLimits::default(),
    )
    .unwrap();
    let bytes = serde_json::to_vec(&result.record).unwrap();
    let rendered = String::from_utf8(bytes).unwrap();
    assert!(!rendered.contains("PRIVATE_OWNER"));
    assert!(!rendered.contains("PRIVATE_SERIAL"));
    assert!(r.observations.len() == 4);
}

#[test]
fn libraw_whole_image_identity_joins_the_original_image_without_losing_packet_provenance() {
    let mut r = record();
    observe(
        &mut r,
        "image.raw.original.ifd0.exif0",
        "lens_model",
        text("Original lens"),
    );
    let id = observe(&mut r, "image.raw", "lens_model", text("Library lens"));
    let o = r.observations.last_mut().unwrap();
    o.provenance.parser.id = "images.raw".into();
    o.provenance.stream_id = Some("raw".into());
    o.provenance.method = ExtractionMethod::NativeLibrary;
    normalize(&mut r);
    let lens = r
        .claims
        .iter()
        .filter(|c| c.key.as_str() == "metadata.lens_model")
        .collect::<Vec<_>>();
    assert_eq!(lens.len(), 2);
    assert!(lens.iter().all(|c| c.agreement == AgreementLevel::Disputed));
    assert_eq!(
        r.observations
            .iter()
            .find(|o| o.id == id)
            .unwrap()
            .provenance
            .stream_id
            .as_deref(),
        Some("raw")
    );
}

#[test]
fn imported_unknown_vendor_names_remain_raw_without_breaking_normalization() {
    let mut r = record();
    observe(
        &mut r,
        "image.tiff.ifd0.exif0.maker_note.canon",
        "unknown/field",
        RawValue::Unsigned(42),
    );
    observe(
        &mut r,
        "image.tiff.ifd0.exif0.maker_note.fujifilm",
        "미확인",
        text("original"),
    );
    let before = r.observations.clone();
    normalize(&mut r);
    assert!(r.claims.is_empty());
    assert_eq!(r.observations, before);
}
