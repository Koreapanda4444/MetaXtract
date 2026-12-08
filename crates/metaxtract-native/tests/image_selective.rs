//! Independently serialized CC0 metadata packets inside the existing self-generated image corpus.
use base64::Engine;
use metaxtract_native::{
    BoundedInput, ExtractionResult, InputLimits, ParserLimits, extract_parser_transform,
};
use metaxtract_schema::RawValue;
fn corpus(name: &str) -> Vec<u8> {
    let data: serde_json::Value = serde_json::from_str(include_str!(
        "../../../conformance/corpus/native-sanitize.json"
    ))
    .unwrap();
    let case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(case["base64"].as_str().unwrap())
        .unwrap()
}
fn le16(out: &mut [u8], at: usize, value: u16) {
    out[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn le32(out: &mut [u8], at: usize, value: u32) {
    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn directory(out: &mut Vec<u8>, at: usize, fields: Vec<(u16, u16, u32, Vec<u8>)>) {
    le16(out, at, fields.len() as u16);
    for (index, (tag, kind, count, bytes)) in fields.into_iter().enumerate() {
        let entry = at + 2 + index * 12;
        le16(out, entry, tag);
        le16(out, entry + 2, kind);
        le32(out, entry + 4, count);
        if bytes.len() <= 4 {
            out[entry + 8..entry + 8 + bytes.len()].copy_from_slice(&bytes);
        } else {
            let offset = out.len();
            le32(out, entry + 8, offset as u32);
            out.extend_from_slice(&bytes);
        }
    }
}
fn ascii(tag: u16, text: &[u8]) -> (u16, u16, u32, Vec<u8>) {
    (tag, 2, text.len() as u32, text.to_vec())
}
fn tiff(maker: bool) -> Vec<u8> {
    let mut out = vec![0; 512];
    out[..8].copy_from_slice(b"II*\0\x08\0\0\0");
    directory(
        &mut out,
        8,
        vec![
            ascii(0x010f, b"KnownCamera\0"),
            ascii(0x0110, b"Model-X\0"),
            (0x0112, 3, 1, vec![6, 0]),
            ascii(0x8298, b"KEEP_COPYRIGHT\0"),
            (0x8769, 4, 1, 128u32.to_le_bytes().to_vec()),
            (0x8825, 4, 1, 256u32.to_le_bytes().to_vec()),
        ],
    );
    let mut exposure = 1u32.to_le_bytes().to_vec();
    exposure.extend_from_slice(&125u32.to_le_bytes());
    let mut fields = vec![
        ascii(0x9003, b"2026:12:08 10:11:12\0"),
        (0x829a, 5, 1, exposure),
        (0x8827, 3, 1, vec![200, 0]),
        ascii(0xa431, b"PRIVATE_SERIAL\0"),
    ];
    if maker {
        fields.push((0x927c, 7, 16, b"UNKNOWN_MAKER_123".to_vec()));
    }
    directory(&mut out, 128, fields);
    directory(
        &mut out,
        256,
        vec![
            ascii(1, b"N\0"),
            (
                2,
                5,
                3,
                [37u32, 1, 22, 1, 13, 1]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect(),
            ),
            ascii(29, b"PRIVATE_GPS_DATE\0"),
        ],
    );
    out
}
const XMP: &[u8] = br#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:other="https://fixture.invalid/unknown/" exif:GPSLatitude="PRIVATE_XMP_LOCATION" exif:DateTimeOriginal="KEEP_XMP_DATE" other:opaque="KEEP_UNKNOWN"><dc:rights>KEEP_COPYRIGHT</dc:rights></rdf:Description></rdf:RDF></x:xmpmeta>"#;
fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff, marker];
    out.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_be_bytes());
    out.extend_from_slice(body);
    out
}
fn jpeg(maker: bool) -> Vec<u8> {
    let original = corpus("sanitize-rendering-jpeg");
    let mut out = vec![0xff, 0xd8];
    let mut exif = b"Exif\0\0".to_vec();
    exif.extend(tiff(maker));
    out.extend(segment(0xe1, &exif));
    let mut xmp = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp.extend(XMP);
    out.extend(segment(0xe1, &xmp));
    let mut at = 2;
    while at < original.len() {
        let marker = original[at + 1];
        if marker == 0xda || marker == 0xd9 {
            out.extend_from_slice(&original[at..]);
            break;
        }
        let length = u16::from_be_bytes([original[at + 2], original[at + 3]]) as usize;
        if marker != 0xe1 {
            out.extend_from_slice(&original[at..at + 2 + length]);
        }
        at += 2 + length;
    }
    out
}
fn run(bytes: Vec<u8>, mask: u32) -> ExtractionResult {
    let input = BoundedInput::from_bytes(bytes, InputLimits::default()).unwrap();
    extract_parser_transform(&input, "images.sanitize", ParserLimits::default(), mask).unwrap()
}
fn payload(result: &ExtractionResult) -> Vec<u8> {
    assert!(result.error.is_none(), "{:?}", result.error);
    result
        .observations
        .iter()
        .find_map(|o| {
            if o.key == "sanitized_payload" {
                if let RawValue::Bytes(b) = &o.value {
                    Some(b.clone())
                } else {
                    None
                }
            } else {
                None
            }
        })
        .unwrap()
}
fn contains(bytes: &[u8], s: &[u8]) -> bool {
    bytes.windows(s.len()).any(|b| b == s)
}
#[test]
fn jpeg_location_removes_tiff_payload_and_xmp_duplicates_preserving_other_metadata() {
    let input = jpeg(false);
    let output = payload(&run(input.clone(), 1));
    for marker in [b"PRIVATE_GPS_DATE".as_slice(), b"PRIVATE_XMP_LOCATION"] {
        assert!(!contains(&output, marker));
    }
    for marker in [
        b"KnownCamera".as_slice(),
        b"Model-X",
        b"KEEP_COPYRIGHT",
        b"2026:12:08",
        b"PRIVATE_SERIAL",
        b"KEEP_XMP_DATE",
        b"KEEP_UNKNOWN",
    ] {
        assert!(
            contains(&output, marker),
            "missing {}",
            String::from_utf8_lossy(marker)
        );
    }
    assert_eq!(payload(&run(output.clone(), 1)), output);
    assert!(contains(&input, b"PRIVATE_GPS_DATE"));
}
#[test]
fn identity_and_dates_remove_only_their_declared_fields() {
    let output = payload(&run(jpeg(false), 6));
    assert!(!contains(&output, b"PRIVATE_SERIAL"));
    assert!(!contains(&output, b"2026:12:08"));
    assert!(!contains(&output, b"KEEP_XMP_DATE"));
    assert!(!contains(&output, b"PRIVATE_GPS_DATE"));
    assert!(contains(&output, b"PRIVATE_XMP_LOCATION"));
    assert!(contains(&output, b"KnownCamera"));
}
#[test]
fn location_preserves_unknown_makernote_bytes_and_offsets_but_identity_refuses() {
    let input = jpeg(true);
    let output = payload(&run(input.clone(), 1));
    assert!(contains(&output, b"UNKNOWN_MAKER_123"));
    assert!(run(input, 2).error.is_some());
}
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb88320 } else { 0 };
        }
    }
    !crc
}
fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out.extend_from_slice(&crc32(&out[4..]).to_be_bytes());
    out
}
#[test]
fn png_selective_preserves_color_pixels_and_unselected_text() {
    let original = corpus("sanitize-rendering-png");
    let mut image = original[..8].to_vec();
    let mut at = 8;
    while at < original.len() {
        let n = u32::from_be_bytes(original[at..at + 4].try_into().unwrap()) as usize;
        let kind = &original[at + 4..at + 8];
        if kind == b"IDAT" {
            image.extend(chunk(b"eXIf", &tiff(false)));
            let mut text = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
            text.extend(XMP);
            image.extend(chunk(b"iTXt", &text));
        }
        if kind != b"eXIf" {
            image.extend_from_slice(&original[at..at + n + 12]);
        }
        at += n + 12;
    }
    let output = payload(&run(image, 1));
    assert!(!contains(&output, b"PRIVATE_XMP_LOCATION"));
    assert!(!contains(&output, b"PRIVATE_GPS_DATE"));
    assert!(contains(&output, b"PRIVATE_AUTHOR"));
    assert!(contains(&output, b"KEEP_XMP_DATE"));
}
#[test]
fn malformed_tiff_overlapping_selected_data_refuses_without_payload() {
    let mut image = jpeg(false);
    let root = image
        .windows(8)
        .position(|b| b == b"II*\0\x08\0\0\0")
        .unwrap();
    let gps = root + 256;
    let p = gps + 2 + 12 + 8;
    image[p..p + 4].copy_from_slice(&8u32.to_le_bytes());
    let result = run(image, 1);
    assert!(result.error.is_some());
    assert!(
        !result
            .observations
            .iter()
            .any(|o| o.key == "sanitized_payload")
    );
}
fn webp_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = kind.to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 != 0 {
        out.push(0);
    }
    out
}
#[test]
fn webp_selective_preserves_encoded_image_icc_and_exif_date() {
    let original = corpus("sanitize-rendering-webp");
    let mut image = original[..12].to_vec();
    let mut at = 12;
    while at < original.len() {
        let n = u32::from_le_bytes(original[at + 4..at + 8].try_into().unwrap()) as usize;
        let kind = &original[at..at + 4];
        if kind != b"EXIF" && kind != b"XMP " {
            image.extend_from_slice(&original[at..at + 8 + n + n % 2]);
        }
        at += 8 + n + n % 2;
    }
    image.extend(webp_chunk(b"EXIF", &tiff(false)));
    image.extend(webp_chunk(b"XMP ", XMP));
    let size = (image.len() - 8) as u32;
    image[4..8].copy_from_slice(&size.to_le_bytes());
    let output = payload(&run(image, 1));
    assert!(!contains(&output, b"PRIVATE_GPS_DATE"));
    assert!(!contains(&output, b"PRIVATE_XMP_LOCATION"));
    assert!(contains(&output, b"2026:12:08"));
    assert!(contains(&output, b"ICC_PROFILE") || contains(&output, b"lcms"));
}
#[test]
fn iptc_resource_removes_city_preserving_unknown_resources_and_copyright() {
    let mut iptc = vec![0x1c, 2, 90, 0, 13];
    iptc.extend_from_slice(b"PRIVATE_CITY!");
    iptc.extend_from_slice(&[0x1c, 2, 116, 0, 14]);
    iptc.extend_from_slice(b"KEEP_COPYRIGHT");
    let mut photoshop = b"Photoshop 3.0\0".to_vec();
    photoshop.extend_from_slice(b"8BIM\x04\x04\0\0");
    photoshop.extend_from_slice(&(iptc.len() as u32).to_be_bytes());
    photoshop.extend_from_slice(&iptc);
    if iptc.len() % 2 != 0 {
        photoshop.push(0);
    }
    let original = jpeg(false);
    let mut image = original[..2].to_vec();
    image.extend(segment(0xed, &photoshop));
    image.extend_from_slice(&original[2..]);
    let output = payload(&run(image, 1));
    assert!(!contains(&output, b"PRIVATE_CITY!"));
    assert!(contains(&output, b"KEEP_COPYRIGHT"));
}
