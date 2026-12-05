//! Original synthetic PDF fixtures (CC0) and an embedded DejaVu font subset (bundled license).
//! No fixture is claimed to render text visually; expected Unicode is independently declared.
use metaxtract_native::{
    BoundedInput, ExtractionResult, InputLimits, ParserLimits, extract_parser_page,
};
use metaxtract_schema::RawValue;
use std::collections::BTreeMap;
fn object(out: &mut Vec<u8>, id: u32, data: &[u8]) -> usize {
    let at = out.len();
    out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\nendobj\n");
    at
}
fn stream(data: &[u8], dict: &str) -> Vec<u8> {
    let mut out = format!("<< /Length {} {dict} >>\nstream\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\nendstream");
    out
}
fn table(
    out: &mut Vec<u8>,
    slots: &BTreeMap<u32, usize>,
    size: u32,
    prev: Option<usize>,
    info: bool,
) -> usize {
    let at = out.len();
    out.extend_from_slice(b"xref\n");
    if prev.is_none() {
        out.extend_from_slice(b"0 1\n0000000000 65535 f \n");
    }
    for (id, offset) in slots {
        out.extend_from_slice(format!("{id} 1\n{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root 1 0 R {} {} >>\nstartxref\n{at}\n%%EOF\n",
            if info { "/Info 4 0 R" } else { "" },
            prev.map(|p| format!("/Prev {p}")).unwrap_or_default()
        )
        .as_bytes(),
    );
    at
}
fn run(bytes: Vec<u8>, parser: &str, page: u32) -> ExtractionResult {
    let input = BoundedInput::from_bytes(bytes, InputLimits::default()).unwrap();
    extract_parser_page(&input, parser, ParserLimits::default(), None, page).unwrap()
}
fn values<'a>(r: &'a ExtractionResult, key: &str) -> Vec<&'a RawValue> {
    r.observations
        .iter()
        .filter(|o| o.key == key)
        .map(|o| &o.value)
        .collect()
}
fn texts(r: &ExtractionResult, key: &str) -> Vec<String> {
    values(r, key)
        .into_iter()
        .filter_map(|v| {
            if let RawValue::Text(t) = v {
                Some(t.text.clone())
            } else {
                None
            }
        })
        .collect()
}
fn all_bytes(r: &ExtractionResult, key: &str) -> Vec<Vec<u8>> {
    values(r, key)
        .into_iter()
        .filter_map(|v| {
            if let RawValue::Bytes(b) = v {
                Some(b.clone())
            } else {
                None
            }
        })
        .collect()
}
fn cmap(body: &str) -> Vec<u8> {
    format!("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def /CMapName /Fixture def /CMapType 2 def {body} endcmap CMapName currentdict /CMap defineresource pop end end").into_bytes()
}
fn preview(cmap_data: &[u8], text: &[u8], embedded: bool, pages: u32, bad_first: bool) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut slots = BTreeMap::new();
    let kids = (0..pages)
        .map(|p| format!("{} 0 R", 10 + p * 2))
        .collect::<Vec<_>>()
        .join(" ");
    slots.insert(1, object(&mut out, 1, b"<< /Type /Catalog /Pages 2 0 R >>"));
    slots.insert(2,object(&mut out,2,format!("<< /Type /Pages /Count {pages} /Kids [{kids}] /MediaBox [0 0 300 400] /Resources << /Font << /F1 3 0 R >> >> >>").as_bytes()));
    let font = if embedded {
        let widths = (65..=105)
            .map(|n| match n {
                65 => "684",
                102 => "352",
                105 => "278",
                _ => "0",
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "<< /Type /Font /Subtype /TrueType /BaseFont /ABCDEF+DejaVuSans /Encoding /WinAnsiEncoding /ToUnicode 5 0 R /FontDescriptor 6 0 R /FirstChar 65 /LastChar 105 /Widths [{widths}] >>"
        )
    } else {
        "<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEF+KoreanFixture /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 5 0 R >>".into()
    };
    slots.insert(3, object(&mut out, 3, font.as_bytes()));
    slots.insert(5, object(&mut out, 5, &stream(cmap_data, "")));
    if embedded {
        slots.insert(6,object(&mut out,6,b"<< /Type /FontDescriptor /FontName /ABCDEF+DejaVuSans /Flags 32 /FontBBox [-1021 -463 1793 1232] /ItalicAngle 0 /Ascent 928 /Descent -236 /CapHeight 729 /StemV 80 /FontFile2 7 0 R >>"));
        slots.insert(
            7,
            object(
                &mut out,
                7,
                &stream(
                    include_bytes!("fixtures/pdf/dejavu-subset.ttf"),
                    &format!(
                        "/Length1 {}",
                        include_bytes!("fixtures/pdf/dejavu-subset.ttf").len()
                    ),
                ),
            ),
        );
    } else {
        slots.insert(6,object(&mut out,6,b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /ABCDEF+KoreanFixture /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>"));
    }
    let codes = text.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for p in 0..pages {
        let id = 10 + p * 2;
        slots.insert(
            id,
            object(
                &mut out,
                id,
                format!("<< /Type /Page /Parent 2 0 R /Contents {} 0 R >>", id + 1).as_bytes(),
            ),
        );
        let content = if bad_first && p == 0 {
            stream(b"malformed-flate", "/Filter /FlateDecode")
        } else {
            stream(format!("BT /F1 12 Tf <{codes}> Tj ET").as_bytes(), "")
        };
        slots.insert(id + 1, object(&mut out, id + 1, &content));
    }
    table(&mut out, &slots, 10 + pages * 2, None, false);
    out
}
#[test]
fn composite_korean_mixed_ligature_surrogate_and_bfrange_are_verified() {
    let map = cmap(
        "1 begincodespacerange <0000> <ffff> endcodespacerange 3 beginbfchar <0001> <d55c> <0002> <ae00> <0003> <d83dde00> endbfchar 2 beginbfrange <0004> <0005> [<00660069> <0041>] <0006> <0007> <0062> endbfrange",
    );
    let r = run(
        preview(
            &map,
            &[0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7],
            false,
            1,
            false,
        ),
        "pdf.preview",
        0,
    );
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(texts(&r, "preview_text"), ["한글😀fiAbc\n"]);
    assert_eq!(
        texts(&r, "preview_mapping_status"),
        ["verified_tounicode_utf16be"]
    );
    assert_eq!(
        all_bytes(&r, "preview_raw_codes"),
        [vec![0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7]]
    );
    assert_eq!(texts(&r, "preview_page_object"), ["pdf.object.10.0"]);
    assert_eq!(texts(&r, "preview_content_object"), ["pdf.object.11.0"]);
    assert_eq!(texts(&r, "preview_font_object"), ["pdf.object.3.0"]);
    assert_eq!(texts(&r, "preview_cmap_object"), ["pdf.object.5.0"]);
}
#[test]
fn actual_embedded_licensed_subset_uses_verified_mapping() {
    let map = cmap(
        "1 begincodespacerange <00> <ff> endcodespacerange 3 beginbfchar <41> <0041> <66> <0066> <69> <0069> endbfchar",
    );
    let bytes = preview(&map, b"Afi", true, 1, false);
    let before = bytes.clone();
    let r = run(bytes.clone(), "pdf.preview", 0);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(texts(&r, "preview_text"), ["Afi\n"]);
    assert_eq!(bytes, before);
}
#[test]
fn malformed_cmaps_never_guess_and_keep_original_codes() {
    for (body, reason) in [
        (
            "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <d800> endbfchar",
            "unpaired_utf16_surrogate",
        ),
        (
            "2 begincodespacerange <00> <ff> <0000> <ffff> endcodespacerange 1 beginbfchar <01> <0041> endbfchar",
            "overlapping_or_ambiguous_codespaces",
        ),
        (
            "1 begincodespacerange <00> <ff> endcodespacerange /Adobe-Identity-UCS usecmap",
            "unsupported_cmap_inheritance_or_mapping_operator",
        ),
        (
            "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfrange <01> <02> <00ff> endbfrange",
            "bfrange_destination_overflow",
        ),
        (
            "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <0041> endbfchar eviloperator",
            "unsupported_cmap_operator",
        ),
    ] {
        let r = run(
            preview(&cmap(body), &[1], false, 1, false),
            "pdf.preview",
            0,
        );
        assert!(r.error.is_none(), "{body}: {:?}", r.error);
        assert_eq!(texts(&r, "preview_text"), [""]);
        assert!(
            texts(&r, "preview_mapping_status")[0].contains(reason),
            "{:?}",
            texts(&r, "preview_mapping_status")
        );
        assert_eq!(all_bytes(&r, "preview_raw_codes"), [vec![1]]);
    }
}
#[test]
fn unmapped_codes_do_not_leak_a_partial_guess() {
    let map = cmap(
        "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <0041> endbfchar",
    );
    let r = run(preview(&map, &[1, 2], false, 1, false), "pdf.preview", 0);
    assert!(r.error.is_none());
    assert_eq!(texts(&r, "preview_text"), [""]);
    assert_eq!(
        texts(&r, "preview_mapping_status"),
        ["unmapped_character_code"]
    );
    assert_eq!(all_bytes(&r, "preview_raw_codes"), [vec![1, 2]]);
}
#[test]
fn requested_ninth_page_skips_corrupt_first_page_and_unrequested_content() {
    let map = cmap(
        "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <d55c> endbfchar",
    );
    let doc = preview(&map, &[1], false, 12, true);
    let r = run(doc.clone(), "pdf.preview", 8);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(texts(&r, "preview_text"), ["한\n"]);
    assert!(
        r.observations
            .iter()
            .filter(|o| o.key == "preview_page_loaded")
            .all(|o| o.value == RawValue::Signed(9))
    );
    assert_eq!(texts(&r, "preview_content_object"), ["pdf.object.27.0"]);
    assert!(run(doc, "pdf.preview", 0).error.is_some());
}
fn history() -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut slots = BTreeMap::new();
    for (id, data) in [
        (
            1,
            b"<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R /Names << /EmbeddedFiles 6 0 R >> >>"
                .to_vec(),
        ),
        (2, b"<< /Type /Pages /Count 0 /Kids [] >>".to_vec()),
        (
            4,
            b"<< /Author <FEFFD55CAE00> /Title (Before) /Custom (removed) >>".to_vec(),
        ),
        (5, stream(b"<old/>", "/Type /Metadata /Subtype /XML")),
        (6, b"<< /Names [(note.txt) 7 0 R] >>".to_vec()),
        (
            7,
            b"<< /Type /Filespec /F (note.txt) /EF << /F 8 0 R >> >>".to_vec(),
        ),
        (8, stream(b"before attachment", "/Type /EmbeddedFile")),
    ] {
        slots.insert(id, object(&mut out, id, &data));
    }
    let prev = table(&mut out, &slots, 9, None, true);
    let mut update = BTreeMap::new();
    for (id, data) in [
        (
            4,
            b"<< /Author <FEFFD55CAE00> /Title (After) /Added (new) >>".to_vec(),
        ),
        (5, stream(b"<new/>", "/Type /Metadata /Subtype /XML")),
        (8, stream(b"after attachment", "/Type /EmbeddedFile")),
    ] {
        update.insert(id, object(&mut out, id, &data));
    }
    table(&mut out, &update, 9, Some(prev), true);
    out
}
#[test]
fn historical_info_xmp_attachments_keep_original_objects_offsets_and_bytes() {
    let r = run(history(), "pdf.metadata", 0);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(texts(&r, "Title"), ["After"]);
    assert_eq!(
        texts(&r, "history_snapshot_status"),
        ["complete", "complete"]
    );
    let fields = all_bytes(&r, "history_field_value");
    for expected in [
        b"Before".as_slice(),
        b"After",
        b"removed",
        b"new",
        b"<old/>",
        b"<new/>",
        b"before attachment",
        b"after attachment",
        &[0xfe, 0xff, 0xd5, 0x5c, 0xae, 0x00],
    ] {
        assert!(fields.iter().any(|b| b == expected), "missing {expected:?}");
    }
    assert!(
        r.observations
            .iter()
            .any(|o| o.key == "history_object_offset")
    );
    assert!(r.observations.iter().any(|o| o.key == "history_eof_end"));
}
fn compressed(hybrid: bool) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let a = object(&mut out, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    let b = object(&mut out, 2, b"<< /Type /Pages /Count 0 /Kids [] >>");
    let c = object(
        &mut out,
        3,
        &stream(
            b"4 0 << /Title (Compressed) >>",
            "/Type /ObjStm /N 1 /First 4",
        ),
    );
    let previous = if hybrid {
        let at = out.len();
        out.extend_from_slice(format!("xref\n0 5\n0000000000 65535 f \n{a:010} 00000 n \n{b:010} 00000 n \n{c:010} 00000 n \n0000000000 65535 f \ntrailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n").as_bytes());
        Some(at)
    } else {
        None
    };
    let xref = out.len();
    let mut rows = Vec::new();
    for (t, a, b) in [
        (0, 0, 65535),
        (1, a as u32, 0),
        (1, b as u32, 0),
        (1, c as u32, 0),
        (2, 3, 0),
        (1, xref as u32, 0),
    ] {
        rows.push(t);
        rows.extend_from_slice(&a.to_be_bytes());
        rows.extend_from_slice(&(b as u16).to_be_bytes());
    }
    object(
        &mut out,
        5,
        &stream(
            &rows,
            "/Type /XRef /Size 6 /W [1 4 2] /Root 1 0 R /Info 4 0 R",
        ),
    );
    if hybrid {
        let table = out.len();
        out.extend_from_slice(format!("xref\n0 1\n0000000000 65535 f \n1 1\n{a:010} 00000 n \n2 1\n{b:010} 00000 n \n3 1\n{c:010} 00000 n \n5 1\n{xref:010} 00000 n \ntrailer\n<< /Size 6 /Root 1 0 R /Info 4 0 R /XRefStm {xref} /Prev {} >>\nstartxref\n{table}\n%%EOF\n",previous.unwrap()).as_bytes());
    } else {
        out.extend_from_slice(format!("startxref\n{xref}\n%%EOF\n").as_bytes());
    }
    out
}
#[test]
fn xref_stream_object_stream_and_hybrid_snapshots_are_reconstructed() {
    for hybrid in [false, true] {
        let r = run(compressed(hybrid), "pdf.metadata", 0);
        assert!(r.error.is_none(), "hybrid {hybrid}: {:?}", r.error);
        assert_eq!(
            texts(&r, "history_snapshot_status"),
            vec!["complete"; if hybrid { 2 } else { 1 }]
        );
        assert_eq!(texts(&r, "Title"), ["Compressed"]);
        assert!(all_bytes(&r, "history_field_value").contains(&b"Compressed".to_vec()));
        assert!(
            r.observations
                .iter()
                .any(|o| o.key == "history_object_stream" && o.value == RawValue::Signed(3))
        );
        assert!(
            r.observations
                .iter()
                .any(|o| o.key == "history_object_stream_offset")
        );
    }
}
#[test]
fn broken_prev_is_explicit_and_never_recovered_as_a_complete_history() {
    let mut doc = history();
    let at = doc.windows(6).rposition(|w| w == b"/Prev ").unwrap() + 6;
    while doc[at].is_ascii_digit() {
        doc.remove(at);
    }
    doc.splice(at..at, b"99999999".iter().copied());
    let r = run(doc, "pdf.metadata", 0);
    assert!(r.error.is_some());
    assert!(
        texts(&r, "history_chain_status")
            .iter()
            .any(|s| s.starts_with("partial"))
    );
}
#[test]
fn native_read_and_decode_budgets_are_enforced() {
    let map = cmap(
        "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <0041> endbfchar",
    );
    for limits in [
        ParserLimits {
            max_read_bytes: 1,
            ..Default::default()
        },
        ParserLimits {
            max_decoded_bytes: 8,
            ..Default::default()
        },
    ] {
        let input =
            BoundedInput::from_bytes(preview(&map, &[1], false, 1, false), InputLimits::default())
                .unwrap();
        let r = extract_parser_page(&input, "pdf.preview", limits, None, 0).unwrap();
        assert!(r.error.is_some());
    }
}
#[test]
fn cmap_later_mapping_overrides_and_codespace_bounds_are_per_byte() {
    let map = cmap(
        "1 begincodespacerange <00> <ff> endcodespacerange 2 beginbfchar <01> <0041> <01> <0042> endbfchar",
    );
    let r = run(preview(&map, &[1], false, 1, false), "pdf.preview", 0);
    assert!(r.error.is_none());
    assert_eq!(texts(&r, "preview_text"), ["B\n"]);
    let map = cmap(
        "1 begincodespacerange <8140> <9ffc> endcodespacerange 1 beginbfchar <8240> <0041> endbfchar",
    );
    let r = run(preview(&map, &[0x82, 0], false, 1, false), "pdf.preview", 0);
    assert!(r.error.is_none());
    assert_eq!(
        texts(&r, "preview_mapping_status"),
        ["character_code_outside_codespace"]
    );
    let map = cmap(
        "1 begincodespacerange <8140> <9ffc> endcodespacerange 1 beginbfchar <8200> <0041> endbfchar",
    );
    let r = run(preview(&map, &[0x82, 0], false, 1, false), "pdf.preview", 0);
    assert!(r.error.is_none());
    assert!(texts(&r, "preview_mapping_status")[0].contains("mapping_outside_codespace"));
}
#[test]
fn standard_encoding_quotes_are_not_guessed_as_ascii_unicode() {
    let map = cmap("1 begincodespacerange <00> <ff> endcodespacerange");
    let mut doc = preview(&map, b"", false, 1, false);
    // Rewrite only via a genuine incremental update and a fresh xref.
    let old_xref = String::from_utf8_lossy(&doc)
        .rsplit("startxref\n")
        .next()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let mut slots = BTreeMap::new();
    slots.insert(
        3,
        object(
            &mut doc,
            3,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
    );
    slots.insert(
        11,
        object(&mut doc, 11, &stream(b"BT /F1 12 Tf <2760> Tj ET", "")),
    );
    table(&mut doc, &slots, 12, Some(old_xref), false);
    let r = run(doc, "pdf.preview", 0);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(texts(&r, "preview_text"), ["’‘\n"]);
}
#[test]
fn hybrid_current_free_entry_does_not_resurrect_a_compressed_object() {
    let mut doc = compressed(true);
    let previous = String::from_utf8_lossy(&doc)
        .rsplit("startxref\n")
        .next()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let mut row = vec![2];
    row.extend_from_slice(&3u32.to_be_bytes());
    row.extend_from_slice(&0u16.to_be_bytes());
    let supplement = object(
        &mut doc,
        6,
        &stream(
            &row,
            "/Type /XRef /Size 7 /Index [4 1] /W [1 4 2] /Root 1 0 R /Info 4 0 R",
        ),
    );
    let xref = doc.len();
    doc.extend_from_slice(format!("xref\n4 1\n0000000000 00001 f \n6 1\n{supplement:010} 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Info 4 0 R /Prev {previous} /XRefStm {supplement} >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());
    let r = run(doc, "pdf.metadata", 0);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert!(texts(&r, "Title").is_empty());
    assert_eq!(
        texts(&r, "history_snapshot_status")
            .last()
            .map(String::as_str),
        Some("partial_hybrid_xref_conflict")
    );
    assert!(
        r.observations
            .iter()
            .all(|o| !o.namespace.starts_with("pdf.history.revision0.field"))
    );
    assert!(
        all_bytes(&r, "history_field_value").contains(&b"Compressed".to_vec()),
        "older validated snapshot must retain the formerly active metadata"
    );
    assert!(
        r.observations
            .iter()
            .any(|o| o.namespace == "pdf.history.revision0.xref4"
                && o.key == "history_xref_type"
                && o.value == RawValue::Signed(0))
    );
    assert!(
        !r.observations
            .iter()
            .any(|o| o.namespace == "pdf.history.revision0.xref4"
                && o.key == "history_object_stream")
    );
}
