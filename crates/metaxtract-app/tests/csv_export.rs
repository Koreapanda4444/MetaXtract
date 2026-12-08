use metaxtract_app::{
    self as app,
    analysis::export::CsvColumnConfig,
    csv_export::{self, CsvExportRequest},
    schema::*,
    storage::{CaseWorkspace, ScanStatus, SearchExpression, SearchQuery},
};
#[test]
fn shared_csv_preset_roundtrip_preview_export_and_stale_request() {
    let dir = tempfile::tempdir().unwrap();
    let case = CaseWorkspace::create(dir.path().join("csv.mxcase"), "Shared CSV workflow").unwrap();
    let scan = case.begin_scan("csv-api-fixture", "test").unwrap();
    let record = ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse("한글.jpg").unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 18446744073709551615,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: Some("image/jpeg".into()),
    });
    case.append_record(&scan, &record).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    let query = SearchQuery::new(scan, SearchExpression::All(vec![]));
    for (name, bytes) in [
        (
            "photo",
            include_bytes!("../../../docs/examples/csv-photo-columns.json").as_slice(),
        ),
        (
            "document",
            include_bytes!("../../../docs/examples/csv-document-columns.json").as_slice(),
        ),
    ] {
        let columns = CsvColumnConfig::from_json(bytes).unwrap();
        let preset = dir.path().join(format!("{name}.json"));
        app::workflows::write_json(&preset, &columns).unwrap();
        let restored = csv_export::read_columns(&preset).unwrap();
        assert_eq!(restored, columns);
        let request = CsvExportRequest::new(&case, query.clone(), restored).unwrap();
        let preview = csv_export::preview(&case, &request, 5).unwrap();
        assert_eq!(preview.rows.len(), 1);
        assert!(!preview.more);
        assert_eq!(preview.rows[0][0].values[0], "한글.jpg");
        let output = dir.path().join(format!("{name}.csv"));
        let receipt = csv_export::create(&case, &request, &output).unwrap();
        assert_eq!(receipt.records, 1);
        assert_eq!(receipt.bytes, std::fs::metadata(&output).unwrap().len());
    }
    let stale = CsvExportRequest::new(&case, query, Default::default()).unwrap();
    case.begin_scan("later", "test").unwrap();
    assert!(csv_export::preview(&case, &stale, 5).is_err());
    let output = dir.path().join("stale.csv");
    assert!(csv_export::create(&case, &stale, &output).is_err());
    assert!(!output.exists());
}
