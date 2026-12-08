use crate::{AnalysisLimits, check_record, invalid, schema::*, timestamp};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct NormalizationIssue {
    pub observation: ObservationId,
    pub reason: String,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EncodingInfo {
    pub observation: ObservationId,
    pub label: Option<String>,
    pub lossless: bool,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Normalization {
    pub claims: Vec<NormalizedClaim>,
    pub issues: Vec<NormalizationIssue>,
    pub encodings: Vec<EncodingInfo>,
}

pub fn identity_comparison_key(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
pub fn canonical_encoding(value: &str) -> String {
    let s = value.trim().to_ascii_lowercase().replace('_', "-");
    match s.as_str() {
        "utf8" | "utf-8" => "UTF-8".into(),
        "utf16" | "utf-16" => "UTF-16".into(),
        "utf16le" | "utf-16le" => "UTF-16LE".into(),
        "utf16be" | "utf-16be" => "UTF-16BE".into(),
        "ascii" | "us-ascii" => "US-ASCII".into(),
        "latin1" | "latin-1" | "iso-8859-1" => "ISO-8859-1".into(),
        _ => s,
    }
}
pub(crate) fn raw(o: &MetadataObservation) -> &RawValue {
    o.interpreted_value.as_ref().unwrap_or(&o.raw_value)
}
pub(crate) fn raw_text(v: &RawValue) -> Option<&str> {
    if let RawValue::Text(v) = v {
        Some(&v.text)
    } else {
        None
    }
}
pub(crate) fn number(v: &RawValue) -> Option<f64> {
    let n = match v {
        RawValue::Signed(v) => *v as f64,
        RawValue::Unsigned(v) => *v as f64,
        RawValue::Float(v) => *v,
        RawValue::Rational(v) if v.denominator != 0 => v.numerator as f64 / v.denominator as f64,
        RawValue::Text(v) => v.text.trim().parse().ok()?,
        _ => return None,
    };
    n.is_finite().then_some(n)
}
fn integer(v: &RawValue) -> Option<i128> {
    match v {
        RawValue::Signed(v) => Some(i128::from(*v)),
        RawValue::Unsigned(v) => Some(i128::from(*v)),
        RawValue::Text(v) => v.text.trim().parse().ok(),
        _ => None,
    }
}
fn gps_namespace(namespace: &str) -> bool {
    let leaf = namespace.rsplit('.').next().unwrap_or("");
    leaf == "gps"
        || leaf
            .strip_prefix("gps")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}
pub(crate) fn field(o: &MetadataObservation) -> String {
    if gps_namespace(&o.tag.namespace)
        && let TagCode::Numeric(code) = o.tag.code
        && let Some(name) = match code {
            1 => Some("latitude_ref"),
            2 => Some("latitude"),
            3 => Some("longitude_ref"),
            4 => Some("longitude"),
            5 => Some("altitude_ref"),
            6 => Some("altitude"),
            _ => None,
        }
    {
        return name.into();
    }
    let name = o
        .tag
        .name
        .as_deref()
        .or_else(|| {
            if let TagCode::Text(v) = &o.tag.code {
                Some(v)
            } else {
                None
            }
        })
        .unwrap_or("")
        .rsplit('}')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if o.tag.namespace == "legacy.python" {
        for prefix in ["exif_", "pdf_", "docx_"] {
            if let Some(name) = name.strip_prefix(prefix) {
                return name.to_owned();
            }
        }
    }
    if o.tag.namespace.starts_with("pdf.info") {
        name.trim_start_matches('/').to_owned()
    } else {
        name
    }
}
pub(crate) fn scope(o: &MetadataObservation) -> String {
    let mut s = String::new();
    let root_libraw = o.tag.namespace == "image.raw"
        && o.provenance.parser.id == "images.raw"
        && o.provenance.method == ExtractionMethod::NativeLibrary
        && o.provenance.stream_id.as_deref() == Some("raw");
    if let Some(stream) = &o.provenance.stream_id
        && !root_libraw
    {
        s.push_str("streams.");
        // Hex is injective: punctuation and case cannot merge separate streams.
        s.push_str(&crate::hex(stream.as_bytes()));
        s.push('.');
    }
    for part in o.tag.namespace.split('.') {
        if part
            .strip_prefix("item")
            .or_else(|| part.strip_prefix("page"))
            .or_else(|| part.strip_prefix("frame"))
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        {
            s.push_str(part);
            s.push('.');
        }
    }
    s
}
fn claim(
    id: u64,
    key: String,
    value: NormalizedValue,
    observations: Vec<&MetadataObservation>,
) -> io::Result<NormalizedClaim> {
    let mut parsers: Vec<_> = observations
        .iter()
        .map(|o| o.provenance.parser.id.clone())
        .collect();
    parsers.sort();
    parsers.dedup();
    Ok(NormalizedClaim {
        id: ClaimId::new(id),
        key: CanonicalKey::parse(key).map_err(io::Error::other)?,
        value,
        supporting_observations: observations.iter().map(|o| o.id).collect(),
        contradicting_observations: vec![],
        supporting_parsers: parsers,
        dissenting_parsers: vec![],
        confidence: Confidence::new(850, vec![ConfidenceBasis::DirectTag])
            .ok_or_else(|| invalid("invalid confidence"))?,
        agreement: AgreementLevel::SingleParser,
        resolution: ClaimResolution::Unresolved,
    })
}

// RFC 5322 numeric-zone dates. Unsupported obsolete zones and comments remain
// raw; -0000 retains an unknown zone rather than becoming UTC.
fn mail_timestamp(original: &str) -> Option<TimestampValue> {
    let mut parts = original.split_whitespace().collect::<Vec<_>>();
    if parts.first().is_some_and(|v| v.ends_with(',')) {
        parts.remove(0);
    }
    if parts.len() != 5 || parts[2].len() != 4 {
        return None;
    }
    let month = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|v| *v == parts[1].to_ascii_lowercase())?
        + 1;
    let day = parts[0].parse::<u32>().ok()?;
    let zone = parts[4];
    if zone.len() != 5
        || !matches!(zone.as_bytes()[0], b'+' | b'-')
        || !zone.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let value = format!(
        "{}-{month:02}-{day:02}T{}{}:{}",
        parts[2],
        parts[3],
        &zone[..3],
        &zone[3..]
    );
    let mut parsed = timestamp::parse_timestamp(&value, None)?;
    parsed.original = original.to_owned();
    Some(parsed)
}

/// Derive additional claims without altering raw observations or existing claims.
fn camera_vendor(o: &MetadataObservation) -> Option<&str> {
    let (prefix, vendor) = o.tag.namespace.rsplit_once(".maker_note.")?;
    if prefix.starts_with("diagnostic.") {
        return None;
    }
    matches!(vendor, "canon" | "sony" | "fujifilm").then_some(vendor)
}

fn vendor_candidate(o: &MetadataObservation, name: &str) -> Option<(String, NormalizedValue)> {
    let vendor = camera_vendor(o)?;
    if name.is_empty()
        || name.starts_with("tag_")
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let value = match raw(o) {
        RawValue::Unsigned(value) => NormalizedValue::Unsigned(*value),
        RawValue::Signed(value) => NormalizedValue::Signed(*value),
        RawValue::Text(value) if value.lossless => {
            NormalizedValue::Text(value.text.trim().to_owned())
        }
        // Keep ratios exact. The raw numerator/denominator and encoded source
        // bytes remain linked; no floating-point value or unit is guessed.
        RawValue::Rational(value) if value.denominator != 0 => {
            NormalizedValue::Text(format!("{}/{}", value.numerator, value.denominator))
        }
        _ => return None,
    };
    Some((format!("{}camera.{vendor}.{name}", scope(o)), value))
}

fn camera_semantic(o: &MetadataObservation, name: &str) -> Option<(String, NormalizedValue)> {
    let vendor = camera_vendor(o);
    let iso = if name == "iso" && o.tag.namespace.starts_with("image.") {
        match raw(o) {
            RawValue::Unsigned(value) => Some(*value),
            RawValue::Float(value)
                if value.is_finite()
                    && *value > 0.0
                    && *value <= f64::from(u32::MAX)
                    && value.fract() == 0.0 =>
            {
                Some(*value as u64)
            }
            _ => None,
        }
    } else if vendor == Some("canon") && name == "iso_setting_code" {
        match integer(raw(o))? {
            16 => Some(50),
            17 => Some(100),
            18 => Some(200),
            19 => Some(400),
            // Auto/use-standard-EXIF sentinels are not ISO measurements.
            _ => None,
        }
    } else {
        None
    };
    if let Some(iso) = iso.filter(|iso| *iso > 0) {
        return Some((
            format!("{}camera.iso", scope(o)),
            NormalizedValue::Unsigned(iso),
        ));
    }
    if vendor.is_some() && name == "white_balance_code" && integer(raw(o)) == Some(0) {
        return Some((
            format!("{}camera.white_balance", scope(o)),
            NormalizedValue::Text("auto".into()),
        ));
    }
    None
}

pub fn normalize(record: &ExtractionRecord, limits: AnalysisLimits) -> io::Result<Normalization> {
    check_record(record, limits)?;
    let mut out = Normalization {
        claims: vec![],
        issues: vec![],
        encodings: vec![],
    };
    let mut next = record
        .claims
        .iter()
        .map(|c| c.id.get())
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| invalid("claim ID exhausted"))?;
    type Group = (String, Option<String>, String);
    let mut gps: BTreeMap<Group, Vec<&MetadataObservation>> = BTreeMap::new();
    let mut offsets: BTreeMap<(String, Option<String>, String, String), Vec<&MetadataObservation>> =
        BTreeMap::new();
    for o in &record.observations {
        let name = field(o);
        if matches!(
            name.as_str(),
            "offset_time" | "offset_time_original" | "offset_time_digitized"
        ) {
            offsets
                .entry((
                    o.tag.namespace.clone(),
                    o.provenance.stream_id.clone(),
                    o.provenance.parser.id.clone(),
                    name,
                ))
                .or_default()
                .push(o);
        }
    }
    let signature = |c: &NormalizedClaim| {
        serde_json::to_vec(&(&c.key, &c.value, &c.supporting_observations))
            .map_err(io::Error::other)
    };
    let mut existing = BTreeSet::new();
    for c in &record.claims {
        existing.insert(signature(c)?);
    }
    let mut work = 0usize;
    for o in &record.observations {
        work = work.saturating_add(1);
        if work > limits.max_comparisons {
            return Err(invalid("normalization comparison budget exceeded"));
        }
        if let RawValue::Text(t) = raw(o) {
            out.encodings.push(EncodingInfo {
                observation: o.id,
                label: t.original_encoding.as_deref().map(canonical_encoding),
                lossless: t.lossless,
            });
            if !t.lossless {
                out.issues.push(NormalizationIssue {
                    observation: o.id,
                    reason: "text decoding was lossy; original bytes remain in the observation"
                        .into(),
                });
            }
        }
        let name = field(o);
        let prefix = scope(o);
        if name.contains("latitude")
            || name.contains("longitude")
            || name.contains("altitude")
            || gps_namespace(&o.tag.namespace)
        {
            gps.entry((
                o.tag.namespace.clone(),
                o.provenance.stream_id.clone(),
                o.provenance.parser.id.clone(),
            ))
            .or_default()
            .push(o);
        }
        let legacy_mtime = o.tag.namespace == "legacy.python" && name == "mtime";
        let role = match name.as_str() {
            "mtime" if legacy_mtime => Some("modified"),
            "created" | "creationdate" | "creation_date" | "creation_time" | "created_filetime" => {
                Some("created")
            }
            "modified" | "moddate" | "modification_date" | "timestamp" | "last_saved_filetime" => {
                Some("modified")
            }
            "datetime_original" | "datetimeoriginal" => Some("captured"),
            "datetime_digitized" | "datetimedigitized" => Some("digitized"),
            "lastprinted" | "last_printed" => Some("printed"),
            "submitted_filetime" | "header.date" => Some("submitted"),
            "delivered_filetime" => Some("delivered"),
            _ => None,
        };
        let candidate = if let Some(role) = role {
            let value = if legacy_mtime {
                number(raw(o)).and_then(|seconds| {
                    let micros = (seconds * 1_000_000.0).round();
                    if !micros.is_finite() || micros.abs() > i64::MAX as f64 {
                        return None;
                    }
                    let mut value =
                        timestamp::from_unix_nanoseconds((micros as i128).checked_mul(1000)?)?;
                    value.original = seconds.to_string();
                    if value.nanosecond == Some(0) {
                        value.precision = TimestampPrecision::Second;
                    }
                    Some(value)
                })
            } else if name == "header.date" {
                raw_text(raw(o)).and_then(mail_timestamp)
            } else if name.ends_with("filetime") {
                integer(raw(o))
                    .and_then(|v| v.checked_sub(116_444_736_000_000_000))
                    .and_then(|v| v.checked_mul(100))
                    .and_then(timestamp::from_unix_nanoseconds)
            } else {
                let offset_name = if role == "captured" {
                    "offset_time_original"
                } else if role == "digitized" {
                    "offset_time_digitized"
                } else {
                    "offset_time"
                };
                let companions = offsets.get(&(
                    o.tag.namespace.clone(),
                    o.provenance.stream_id.clone(),
                    o.provenance.parser.id.clone(),
                    offset_name.into(),
                ));
                let zone = companions
                    .filter(|v| v.len() == 1)
                    .and_then(|v| raw_text(raw(v[0])));
                raw_text(raw(o)).and_then(|v| timestamp::parse_timestamp(v, zone))
            };
            if value.is_none() {
                out.issues.push(NormalizationIssue {
                    observation: o.id,
                    reason: "unrecognized or invalid timestamp; raw value retained".into(),
                });
            }
            value.map(|v| {
                (
                    if legacy_mtime {
                        format!("{prefix}filesystem.modified")
                    } else if matches!(role, "submitted" | "delivered") {
                        format!("{prefix}email.{role}")
                    } else {
                        format!("{prefix}metadata.{role}")
                    },
                    NormalizedValue::Timestamp(v),
                )
            })
        } else {
            let mail_key =
                if o.tag.namespace.starts_with("email.") || o.tag.namespace.contains(".msg.") {
                    match name.as_str() {
                        "header.message-id" => Some("email.message_id"),
                        "header.subject" => Some("email.subject"),
                        "header.from" | "sender_smtp_address" => Some("email.sender"),
                        "header.to" | "header.cc" | "header.bcc" | "recipient_address"
                        | "smtp_address" => Some("email.recipient"),
                        "message_class"
                            if raw_text(raw(o))
                                .is_some_and(|s| s == "IPM.Note" || s.starts_with("IPM.Note.")) =>
                        {
                            Some("email.message_class")
                        }
                        _ => None,
                    }
                } else {
                    None
                };
            let identity = match name.as_str() {
                "author" | "creator" | "artist" => Some("author"),
                "lastmodifiedby" | "last_modified_by" => Some("last_editor"),
                "software" | "producer" | "application" => Some("software"),
                "body_serial_number" => Some("device_serial"),
                "owner_name" => Some("owner"),
                "lens_model" => Some("lens_model"),
                "firmware_version" => Some("firmware"),
                "lens_serial_number" => Some("lens_serial"),
                "model" => Some("device_model"),
                "make" => Some("device_make"),
                "title" => Some("title"),
                _ => None,
            };
            if let Some(key) = mail_key {
                raw_text(raw(o)).map(|v| {
                    (
                        key.to_owned(),
                        NormalizedValue::Text(v.trim().trim_end_matches('\0').to_owned()),
                    )
                })
            } else if let Some(key) = identity {
                let identity = raw_text(raw(o))
                    .map(|v| v.trim().trim_end_matches('\0').to_owned())
                    .or_else(|| {
                        matches!(key, "device_serial" | "lens_serial")
                            .then(|| integer(raw(o)).map(|v| v.to_string()))
                            .flatten()
                    });
                identity
                    .filter(|v| !v.is_empty())
                    .map(|v| (format!("{prefix}metadata.{key}"), NormalizedValue::Text(v)))
            } else if let Some(multiplier) = match name.as_str() {
                "duration_ms" => Some(1_000_000i128),
                "duration_us" => Some(1000),
                "duration_ns" => Some(1),
                _ => None,
            } {
                integer(raw(o))
                    .and_then(|v| v.checked_mul(multiplier))
                    .filter(|v| *v >= 0)
                    .map(|v| {
                        (
                            format!("{prefix}media.duration"),
                            NormalizedValue::DurationNanoseconds(v),
                        )
                    })
            } else if name == "bitrate_kbps" {
                integer(raw(o))
                    .and_then(|v| v.checked_mul(1000))
                    .and_then(|v| u64::try_from(v).ok())
                    .map(|v| {
                        (
                            format!("{prefix}media.bitrate_bps"),
                            NormalizedValue::Unsigned(v),
                        )
                    })
            } else {
                vendor_candidate(o, &name)
            }
        };
        for (key, value) in candidate.into_iter().chain(camera_semantic(o, &name)) {
            let new = claim(next, key, value, vec![o])?;
            if existing.insert(signature(&new)?) {
                out.claims.push(new);
                next = next
                    .checked_add(1)
                    .ok_or_else(|| invalid("claim ID exhausted"))?;
            }
        }
    }
    for observations in gps.values() {
        let find = |names: &[&str]| {
            let mut matches = observations
                .iter()
                .copied()
                .filter(|o| names.contains(&field(o).as_str()));
            let first = matches.next()?;
            if matches.next().is_some() {
                None
            } else {
                Some(first)
            }
        };
        let lat = find(&["gps_latitude", "latitude"]);
        let lon = find(&["gps_longitude", "longitude"]);
        if let (Some(lat), Some(lon)) = (lat, lon) {
            let coordinate =
                |o: &MetadataObservation, reference: Option<&MetadataObservation>| -> Option<f64> {
                    let mut v = if let RawValue::Sequence(values) = raw(o) {
                        if values.len() != 3 {
                            return None;
                        }
                        let d = number(&values[0])?;
                        let m = number(&values[1])?;
                        let s = number(&values[2])?;
                        if d < 0.0 || !(0.0..60.0).contains(&m) || !(0.0..60.0).contains(&s) {
                            return None;
                        }
                        d + m / 60.0 + s / 3600.0
                    } else {
                        number(raw(o))?
                    };
                    if let Some(reference) = reference {
                        match raw_text(raw(reference))?
                            .trim_end_matches('\0')
                            .to_ascii_uppercase()
                            .as_str()
                        {
                            "S" | "W" => v = -v.abs(),
                            "N" | "E" => v = v.abs(),
                            _ => return None,
                        }
                    }
                    Some(v)
                };
            let lat_ref = find(&["gps_latitude_ref", "latitude_ref"]);
            let lon_ref = find(&["gps_longitude_ref", "longitude_ref"]);
            let altitude = find(&["gps_altitude", "altitude"]);
            let altitude_ref = find(&["gps_altitude_ref", "altitude_ref"]);
            let point = coordinate(lat, lat_ref).zip(coordinate(lon, lon_ref)).map(
                |(latitude, longitude)| GeoPoint {
                    latitude,
                    longitude,
                    altitude_meters: altitude.and_then(|o| number(raw(o))).map(|v| {
                        if altitude_ref.and_then(|o| number(raw(o))) == Some(1.0) {
                            -v.abs()
                        } else {
                            v
                        }
                    }),
                    horizontal_accuracy_meters: None,
                },
            );
            if let Some(point) = point.filter(|p| p.is_valid()) {
                let mut support = vec![lat, lon];
                support.extend(
                    [lat_ref, lon_ref, altitude, altitude_ref]
                        .into_iter()
                        .flatten(),
                );
                let new = claim(
                    next,
                    format!("{}location.gps", scope(lat)),
                    NormalizedValue::GeoPoint(point),
                    support,
                )?;
                if existing.insert(signature(&new)?) {
                    out.claims.push(new);
                    next = next
                        .checked_add(1)
                        .ok_or_else(|| invalid("claim ID exhausted"))?;
                }
            } else {
                out.issues.push(NormalizationIssue {
                    observation: lat.id,
                    reason: "invalid GPS coordinates or reference".into(),
                });
            }
        }
    }
    if out
        .claims
        .len()
        .saturating_add(out.issues.len())
        .saturating_add(out.encodings.len())
        > limits.max_results
    {
        return Err(invalid("normalization result budget exceeded"));
    }
    Ok(out)
}

#[cfg(test)]
mod mail_tests {
    use super::*;

    #[test]
    fn numeric_mail_dates_keep_original_precision_and_unknown_zone() {
        let original = "Mon, 12 Oct 2026 12:34:56 +0900";
        let value = mail_timestamp(original).unwrap();
        assert_eq!(value.original, original);
        assert_eq!(value.utc_offset_minutes, Some(540));
        assert_eq!(value.precision, TimestampPrecision::Second);
        assert_eq!(
            value.unix_seconds,
            timestamp::parse_timestamp("2026-10-12T03:34:56Z", None)
                .unwrap()
                .unix_seconds
        );
        let value = mail_timestamp("12 Oct 2026 12:34 -0000").unwrap();
        assert_eq!(value.utc_offset_minutes, None);
        assert_eq!(value.unix_seconds, None);
        assert_eq!(value.precision, TimestampPrecision::Minute);
        assert!(mail_timestamp("12 Foo 2026 12:34:56 +0000").is_none());
        assert!(mail_timestamp("31 Feb 2026 12:34:56 +0000").is_none());
        assert!(mail_timestamp("12 Oct 2026 12:34:56 EST").is_none());
    }
}
