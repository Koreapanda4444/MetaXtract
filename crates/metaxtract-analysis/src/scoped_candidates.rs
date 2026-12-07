//! Exact candidate indexes. Buckets only discard provably ineligible pairs;
//! the existing Hamming, Jaccard and spherical distance predicates decide matches.
use crate::{
    duplicates::{ContentFingerprint, SimilarityMatch, VisualFingerprint},
    geo::{GeoSample, distance_meters},
    invalid,
    jobs::{Builder, SortKey, decode, encode, limited, sql},
    schema::*,
    scoped::{AnalysisKind, AnalysisOptions},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::io;

pub(crate) fn validate(kind: AnalysisKind, o: &AnalysisOptions) -> io::Result<()> {
    let valid = match kind {
        AnalysisKind::VisualSimilarity => o.visual_hamming_distance <= 64,
        AnalysisKind::ContentSimilarity => o.content_threshold_millis <= 1000,
        AnalysisKind::Geographic => {
            o.cluster_radius_meters.is_finite()
                && o.cluster_radius_meters >= 0.0
                && o.cluster_min_members > 0
                && o.track_max_gap_seconds > 0
                && o.track_max_speed_mps.is_finite()
                && o.track_max_speed_mps > 0.0
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(invalid("invalid indexed analysis options"))
    }
}
pub(crate) fn initialize(b: &mut Builder, kind: AnalysisKind) -> io::Result<()> {
    let ddl = match kind {
        AnalysisKind::VisualSimilarity => {
            "CREATE TABLE visual(id INTEGER PRIMARY KEY,record_id INTEGER,payload TEXT); CREATE TABLE visual_parts(part INTEGER,value BLOB,id INTEGER,PRIMARY KEY(part,value,id));"
        }
        AnalysisKind::Geographic => {
            "CREATE TABLE geo_raw(path TEXT,claim BLOB,source_order INTEGER PRIMARY KEY,record_id INTEGER,payload TEXT); CREATE INDEX geo_order ON geo_raw(path,claim,source_order); CREATE TABLE geo(id INTEGER PRIMARY KEY,record_id INTEGER,payload TEXT,parent INTEGER,root INTEGER,cell_x INTEGER,cell_y INTEGER,cell_z INTEGER,track_group TEXT,seconds INTEGER,nanos INTEGER); CREATE INDEX geo_cells ON geo(cell_x,cell_y,cell_z,id); CREATE INDEX geo_roots ON geo(root,id); CREATE INDEX geo_tracks ON geo(track_group,seconds,nanos,id); CREATE TABLE geo_edges(i INTEGER,j INTEGER,PRIMARY KEY(i,j));"
        }
        AnalysisKind::ContentSimilarity => {
            "CREATE TABLE content(id INTEGER PRIMARY KEY,record_id INTEGER,payload TEXT); CREATE TABLE content_chunks(chunk BLOB,id INTEGER,PRIMARY KEY(chunk,id)); CREATE TABLE content_candidates(id INTEGER PRIMARY KEY);"
        }
        _ => return Ok(()),
    };
    b.job.conn.execute_batch(ddl).map_err(sql)
}
fn next_id(b: &Builder, table: &str) -> io::Result<i64> {
    // table names are internal constants, never user input.
    b.job
        .conn
        .query_row(
            &format!("SELECT coalesce(max(id),-1)+1 FROM {table}"),
            [],
            |r| r.get(0),
        )
        .map_err(sql)
}
fn bound_value(b: &Builder, value: &impl Serialize) -> io::Result<String> {
    crate::encoded_size(value, b.job.summary.limits.record_limits().max_bytes)?;
    encode(value)
}
fn fingerprint_limit(b: &Builder, id: i64) -> io::Result<()> {
    if id as u64 >= b.job.summary.limits.max_records {
        Err(limited(
            "analysis fingerprint or sample count limit reached",
        ))
    } else {
        b.checkpoint()
    }
}
/// Partition into t+1 disjoint bit ranges. At distance <=t at least one
/// partition is identical. Full 64-bit values use a blob, without signed casts.
fn part(hash: u64, count: usize, p: usize) -> [u8; 8] {
    let start = p * 64 / count;
    let end = (p + 1) * 64 / count;
    let mask = if end - start == 64 {
        u64::MAX
    } else {
        (1u64 << (end - start)) - 1
    };
    ((hash >> start) & mask).to_be_bytes()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VisualMatch {
    #[serde(flatten)]
    pub similarity: SimilarityMatch,
    pub first_record_id: i64,
    pub second_record_id: i64,
    pub first_stream: Option<String>,
    pub second_stream: Option<String>,
    pub first_observation: ObservationId,
    pub second_observation: ObservationId,
}
fn visual_pair(
    b: &mut Builder,
    first_ids: (i64, i64),
    a: &VisualFingerprint,
    j: i64,
    record_id: i64,
    f: &VisualFingerprint,
    threshold: u8,
) -> io::Result<()> {
    let (a_id, a_record) = first_ids;
    b.compare(1)?;
    if a.path == f.path {
        return Ok(());
    }
    let distance = (a.dhash ^ f.dhash).count_ones();
    if distance <= u32::from(threshold) {
        let value = VisualMatch {
            similarity: SimilarityMatch {
                first: a.path.clone(),
                second: f.path.clone(),
                score_millis: ((64 - distance) * 1000 / 64) as u16,
                method: "rgb24-nearest-oriented-dhash64-v1".into(),
                heuristic: true,
            },
            first_record_id: a_record,
            second_record_id: record_id,
            first_stream: a.stream.clone(),
            second_stream: f.stream.clone(),
            first_observation: a.observation,
            second_observation: f.observation,
        };
        b.emit_from(
            "visually_similar",
            SortKey {
                n0: -i64::from(value.similarity.score_millis),
                n1: a_id,
                n2: j,
                ..Default::default()
            },
            &value,
            Some(record_id),
        )?;
        b.count("visual_matches", 1);
    }
    Ok(())
}
pub(crate) fn visual_input(
    b: &mut Builder,
    record_id: i64,
    record: &ExtractionRecord,
    o: &AnalysisOptions,
) -> io::Result<()> {
    if o.redaction
        .as_ref()
        .is_some_and(|p| p.strip_encoded_payloads)
    {
        b.count("visual_unavailable_records", 1);
        return Ok(());
    }
    let values = crate::duplicates::record_visual_fingerprints(
        record,
        b.job.summary.limits.record_limits(),
    )?;
    b.count(
        if values.is_empty() {
            "visual_unavailable_records"
        } else {
            "visual_records_with_previews"
        },
        1,
    );
    for f in values {
        let j = next_id(b, "visual")?;
        fingerprint_limit(b, j)?;
        if o.visual_hamming_distance == 64 {
            let mut previous = -1;
            loop {
                let row: Option<(i64, i64, String)> = b
                    .job
                    .conn
                    .query_row(
                        "SELECT id,record_id,payload FROM visual WHERE id>?1 ORDER BY id LIMIT 1",
                        [previous],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(sql)?;
                let Some((i, r, payload)) = row else {
                    break;
                };
                previous = i;
                visual_pair(b, (i, r), &decode(&payload)?, j, record_id, &f, 64)?;
            }
        } else {
            let count = usize::from(o.visual_hamming_distance) + 1;
            for p in 0..count {
                let bucket = part(f.dhash, count, p);
                let mut previous = -1;
                loop {
                    b.checkpoint()?;
                    let row:Option<(i64,i64,String)>=b.job.conn.query_row("SELECT v.id,v.record_id,v.payload FROM visual_parts p JOIN visual v ON v.id=p.id WHERE p.part=?1 AND p.value=?2 AND p.id>?3 ORDER BY p.id LIMIT 1",params![p,bucket.as_slice(),previous],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
                    let Some((i, r, payload)) = row else {
                        break;
                    };
                    previous = i;
                    let a: VisualFingerprint = decode(&payload)?;
                    // Charge duplicate-bucket inspection too; it is real work.
                    b.compare(1)?;
                    if (0..p).any(|q| part(a.dhash, count, q) == part(f.dhash, count, q)) {
                        continue;
                    }
                    visual_pair(b, (i, r), &a, j, record_id, &f, o.visual_hamming_distance)?;
                }
            }
            for p in 0..count {
                b.job
                    .conn
                    .execute(
                        "INSERT INTO visual_parts VALUES(?1,?2,?3)",
                        params![p, part(f.dhash, count, p).as_slice(), j],
                    )
                    .map_err(sql)?;
            }
        }
        b.job
            .conn
            .execute(
                "INSERT INTO visual VALUES(?1,?2,?3)",
                params![j, record_id, bound_value(b, &f)?],
            )
            .map_err(sql)?;
        b.count("visual_fingerprints", 1);
    }
    Ok(())
}
pub(crate) fn content_input(
    b: &mut Builder,
    record_id: i64,
    record: &ExtractionRecord,
    content: Option<ContentFingerprint>,
    o: &AnalysisOptions,
) -> io::Result<()> {
    let Some(mut f) = content else {
        b.count("content_fingerprints_unavailable", 1);
        return Ok(());
    };
    if o.redaction
        .as_ref()
        .is_some_and(|p| p.omit_digests || p.strip_encoded_payloads)
    {
        b.count("content_fingerprints_withheld", 1);
        return Ok(());
    }
    f.path = record.source.path.clone();
    let j = next_id(b, "content")?;
    fingerprint_limit(b, j)?;
    bound_value(b, &f)?;
    b.job
        .conn
        .execute("DELETE FROM content_candidates", [])
        .map_err(sql)?;
    if o.content_threshold_millis == 0 {
        b.job
            .conn
            .execute("INSERT INTO content_candidates SELECT id FROM content", [])
            .map_err(sql)?;
    } else {
        for chunk in &f.chunks {
            b.checkpoint()?;
            b.job.conn.execute("INSERT OR IGNORE INTO content_candidates SELECT id FROM content_chunks WHERE chunk=?1",[chunk.as_slice()]).map_err(sql)?;
        }
    }
    let mut previous = -1;
    loop {
        b.checkpoint()?;
        let row:Option<(i64,i64,String)>=b.job.conn.query_row("SELECT c.id,c.record_id,c.payload FROM content_candidates p JOIN content c ON c.id=p.id WHERE p.id>?1 ORDER BY p.id LIMIT 1",[previous],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let Some((i, r, payload)) = row else {
            break;
        };
        previous = i;
        let a: ContentFingerprint = decode(&payload)?;
        b.compare(a.chunks.len().saturating_add(f.chunks.len()).max(1) as u64)?;
        if a.sha256 == f.sha256 || a.path == f.path {
            continue;
        }
        let intersection = a.chunks.intersection(&f.chunks).count();
        let union = a.chunks.len() + f.chunks.len() - intersection;
        let score = if union == 0 {
            0
        } else {
            (intersection * 1000 / union) as u16
        };
        if score >= o.content_threshold_millis {
            let value = ContentMatch {
                similarity: SimilarityMatch {
                    first: a.path,
                    second: f.path.clone(),
                    score_millis: score,
                    method: "content-defined-sha256-chunks-v1-jaccard".into(),
                    heuristic: true,
                },
                first_record_id: r,
                second_record_id: record_id,
            };
            b.emit_from(
                "content_similar",
                SortKey {
                    n0: -i64::from(score),
                    a: value.similarity.first.to_string(),
                    b: format!("{i:020}"),
                    c: format!("{j:020}"),
                    ..Default::default()
                },
                &value,
                Some(record_id),
            )?;
            b.count("content_matches", 1);
        }
    }
    for chunk in &f.chunks {
        b.checkpoint()?;
        b.job
            .conn
            .execute(
                "INSERT INTO content_chunks VALUES(?1,?2)",
                params![chunk.as_slice(), j],
            )
            .map_err(sql)?;
    }
    b.job
        .conn
        .execute(
            "INSERT INTO content VALUES(?1,?2,?3)",
            params![j, record_id, encode(&f)?],
        )
        .map_err(sql)?;
    b.count("content_fingerprint_records", 1);
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContentMatch {
    #[serde(flatten)]
    pub similarity: SimilarityMatch,
    pub first_record_id: i64,
    pub second_record_id: i64,
}
pub(crate) fn geo_input(
    b: &mut Builder,
    record_id: i64,
    record: &ExtractionRecord,
) -> io::Result<()> {
    let values = crate::geo::location_analysis(
        std::slice::from_ref(record),
        b.job.summary.limits.record_limits(),
    )?;
    for issue in values.issues {
        b.emit("geo_issues", SortKey::default(), &issue)?;
        b.count("invalid_locations", 1);
    }
    for sample in values.samples {
        b.checkpoint()?;
        let ordinal = b
            .job
            .summary
            .counts
            .get("location_samples")
            .copied()
            .unwrap_or(0);
        fingerprint_limit(
            b,
            i64::try_from(ordinal).map_err(|_| invalid("sample ordinal overflow"))?,
        )?;
        b.job
            .conn
            .execute(
                "INSERT INTO geo_raw VALUES(?1,?2,?3,?4,?5)",
                params![
                    sample.path.to_string(),
                    sample.claim.get().to_be_bytes().as_slice(),
                    ordinal,
                    record_id,
                    bound_value(b, &sample)?
                ],
            )
            .map_err(sql)?;
        b.count("location_samples", 1);
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Location {
    pub sample_index: u64,
    #[serde(flatten)]
    pub sample: GeoSample,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterHeader {
    pub group: String,
    pub member_count: u64,
    pub centroid: Option<GeoPoint>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SampleMember {
    pub group: String,
    pub sample_index: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrackHeader {
    pub group: String,
    pub name: String,
    pub member_count: u64,
    pub distance_meters: f64,
    pub speed_outlier_count: u64,
}
fn sphere(p: GeoPoint) -> (f64, f64, f64) {
    let lat = p.latitude.to_radians();
    let lon = p.longitude.to_radians();
    (lat.cos() * lon.cos(), lat.cos() * lon.sin(), lat.sin())
}
fn width(radius: f64) -> f64 {
    (2.0 * ((radius / 6_371_008.8).min(std::f64::consts::PI) * 0.5).sin() + 1e-12).max(1e-9)
}
fn cell(p: GeoPoint, width: f64) -> (i64, i64, i64) {
    let (x, y, z) = sphere(p);
    (
        (x / width).floor() as i64,
        (y / width).floor() as i64,
        (z / width).floor() as i64,
    )
}
fn root(b: &mut Builder, mut i: i64) -> io::Result<i64> {
    let start = i;
    let mut hops = 0;
    let count = b
        .job
        .summary
        .counts
        .get("location_samples")
        .copied()
        .unwrap_or(0);
    loop {
        b.checkpoint()?;
        let parent: i64 = b
            .job
            .conn
            .query_row("SELECT parent FROM geo WHERE id=?1", [i], |r| r.get(0))
            .map_err(sql)?;
        if parent == i {
            break;
        }
        hops += 1;
        if parent < 0 || parent as u64 >= count || hops > count {
            return Err(invalid("invalid disk component reference"));
        }
        i = parent;
    }
    if i != start {
        b.job
            .conn
            .execute("UPDATE geo SET parent=?1 WHERE id=?2", params![i, start])
            .map_err(sql)?;
    }
    Ok(i)
}
fn geo_finish(b: &mut Builder, o: &AnalysisOptions) -> io::Result<()> {
    let mut last: Option<(String, Vec<u8>, i64)> = None;
    let mut j = 0i64;
    let cell_width = width(o.cluster_radius_meters);
    loop {
        b.checkpoint()?;
        let (path, claim, order) = last.clone().unwrap_or((String::new(), vec![], -1));
        let row:Option<(String,Vec<u8>,i64,i64,String)>=b.job.conn.query_row("SELECT path,claim,source_order,record_id,payload FROM geo_raw WHERE (path,claim,source_order)>(?1,?2,?3) ORDER BY path,claim,source_order LIMIT 1",params![path,claim,order],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(sql)?;
        let Some((path, claim, order, record_id, payload)) = row else {
            break;
        };
        last = Some((path, claim, order));
        let sample: GeoSample = decode(&payload)?;
        let (x, y, z) = cell(sample.point, cell_width);
        let group = o
            .track_groups
            .get(&sample.path.to_string())
            .cloned()
            .unwrap_or_else(|| sample.path.to_string());
        let time = sample.timestamp.as_ref().filter(|_| !sample.ambiguous_time);
        b.job
            .conn
            .execute(
                "INSERT INTO geo VALUES(?1,?2,?3,?1,NULL,?4,?5,?6,?7,?8,?9)",
                params![
                    j,
                    record_id,
                    payload,
                    x,
                    y,
                    z,
                    group,
                    time.and_then(|t| t.unix_seconds),
                    time.map(|t| t.nanosecond.unwrap_or(0))
                ],
            )
            .map_err(sql)?;
        b.emit_from(
            "locations",
            SortKey {
                n1: j,
                ..Default::default()
            },
            &Location {
                sample_index: j as u64,
                sample: sample.clone(),
            },
            Some(record_id),
        )?;
        for dx in -1..=1 {
            for dy in -1..=1 {
                for dz in -1..=1 {
                    let mut previous = -1;
                    loop {
                        b.checkpoint()?;
                        let candidate:Option<(i64,String)>=b.job.conn.query_row("SELECT id,payload FROM geo WHERE cell_x=?1 AND cell_y=?2 AND cell_z=?3 AND id>?4 AND id<?5 ORDER BY id LIMIT 1",params![x+dx,y+dy,z+dz,previous,j],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
                        let Some((i, data)) = candidate else {
                            break;
                        };
                        previous = i;
                        b.compare(1)?;
                        let a: GeoSample = decode(&data)?;
                        if distance_meters(a.point, sample.point)? <= o.cluster_radius_meters {
                            b.job
                                .conn
                                .execute("INSERT INTO geo_edges VALUES(?1,?2)", params![i, j])
                                .map_err(sql)?;
                        }
                    }
                }
            }
        }
        j += 1;
    }
    // Legacy i/j union order also retains component and centroid ordering.
    let mut edge = (-1i64, -1i64);
    loop {
        b.checkpoint()?;
        let next: Option<(i64, i64)> = b
            .job
            .conn
            .query_row(
                "SELECT i,j FROM geo_edges WHERE (i,j)>(?1,?2) ORDER BY i,j LIMIT 1",
                params![edge.0, edge.1],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        let Some((i, j)) = next else {
            break;
        };
        edge = (i, j);
        let a = root(b, i)?;
        let c = root(b, j)?;
        if a != c {
            b.job
                .conn
                .execute("UPDATE geo SET parent=?1 WHERE id=?2", params![a, c])
                .map_err(sql)?;
        }
    }
    for i in 0..j {
        let root = root(b, i)?;
        b.job
            .conn
            .execute("UPDATE geo SET root=?1 WHERE id=?2", params![root, i])
            .map_err(sql)?;
    }
    let mut previous = -1;
    loop {
        b.checkpoint()?;
        let row:Option<(i64,u64)>=b.job.conn.query_row("SELECT root,count(*) FROM geo WHERE root>?1 GROUP BY root HAVING count(*)>=?2 ORDER BY root LIMIT 1",params![previous,o.cluster_min_members],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
        let Some((root, n)) = row else {
            break;
        };
        previous = root;
        let group = format!("cluster-{root}");
        let (mut x, mut y, mut z) = (0.0, 0.0, 0.0);
        let mut i = -1;
        loop {
            b.checkpoint()?;
            let row:Option<(i64,i64,String)>=b.job.conn.query_row("SELECT id,record_id,payload FROM geo WHERE root=?1 AND id>?2 ORDER BY id LIMIT 1",params![root,i],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
            let Some((id, record, data)) = row else {
                break;
            };
            i = id;
            let a: GeoSample = decode(&data)?;
            let (sx, sy, sz) = sphere(a.point);
            x += sx;
            y += sy;
            z += sz;
            b.emit_from(
                "cluster_members",
                SortKey {
                    a: group.clone(),
                    n1: id,
                    ..Default::default()
                },
                &SampleMember {
                    group: group.clone(),
                    sample_index: id as u64,
                },
                Some(record),
            )?;
        }
        let centroid = if x * x + y * y + z * z < 1e-20 {
            None
        } else {
            Some(GeoPoint {
                latitude: z.atan2(x.hypot(y)).to_degrees(),
                longitude: y.atan2(x).to_degrees(),
                altitude_meters: None,
                horizontal_accuracy_meters: None,
            })
        };
        b.emit_from(
            "clusters",
            SortKey {
                n1: root,
                ..Default::default()
            },
            &ClusterHeader {
                group,
                member_count: n,
                centroid,
            },
            None,
        )?;
        b.count("clusters", 1);
    }
    tracks(b, o)
}
fn tracks(b: &mut Builder, o: &AnalysisOptions) -> io::Result<()> {
    let mut unresolved = -1;
    loop {
        b.checkpoint()?;
        let row: Option<(i64, i64)> = b
            .job
            .conn
            .query_row(
                "SELECT id,record_id FROM geo WHERE seconds IS NULL AND id>?1 ORDER BY id LIMIT 1",
                [unresolved],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        let Some((i, r)) = row else {
            break;
        };
        unresolved = i;
        b.emit_from(
            "track_unresolved",
            SortKey {
                n1: i,
                ..Default::default()
            },
            &(i as u64),
            Some(r),
        )?;
        b.count("track_unresolved", 1);
    }
    let mut last: Option<(String, i64, u32, i64)> = None;
    let mut current: Option<TrackHeader> = None;
    let mut previous: Option<(i64, i128, GeoPoint)> = None;
    let mut segment = 0i64;
    loop {
        b.checkpoint()?;
        let (name, sec, nano, i) = last.clone().unwrap_or((String::new(), i64::MIN, 0, -1));
        let row:Option<(String,i64,u32,i64,i64,String)>=b.job.conn.query_row("SELECT track_group,seconds,nanos,id,record_id,payload FROM geo WHERE seconds IS NOT NULL AND (track_group,seconds,nanos,id)>(?1,?2,?3,?4) ORDER BY track_group,seconds,nanos,id LIMIT 1",params![name,sec,nano,i],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional().map_err(sql)?;
        let Some((name, seconds, nanos, id, record_id, payload)) = row else {
            break;
        };
        last = Some((name.clone(), seconds, nanos, id));
        let sample: GeoSample = decode(&payload)?;
        let instant = i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
        let split = current.as_ref().is_some_and(|c| c.name != name)
            || previous.as_ref().is_some_and(|p| {
                instant - p.1 > i128::from(o.track_max_gap_seconds) * 1_000_000_000
            });
        if split {
            if let Some(c) = current.take() {
                b.emit_from(
                    "tracks",
                    SortKey {
                        a: c.name.clone(),
                        n1: segment,
                        ..Default::default()
                    },
                    &c,
                    None,
                )?;
                b.count("track_segments", 1);
                segment += 1;
            }
            previous = None;
        }
        let c = current.get_or_insert_with(|| TrackHeader {
            group: format!("track-{segment}"),
            name: name.clone(),
            member_count: 0,
            distance_meters: 0.0,
            speed_outlier_count: 0,
        });
        if let Some((pid, time, point)) = previous {
            b.compare(1)?;
            let dt = instant - time;
            let d = distance_meters(point, sample.point)?;
            c.distance_meters += d;
            if (dt == 0 && d > 0.0) || (dt > 0 && d / (dt as f64 / 1e9) > o.track_max_speed_mps) {
                b.emit_from(
                    "track_outliers",
                    SortKey {
                        a: c.group.clone(),
                        n1: pid,
                        n2: id,
                        ..Default::default()
                    },
                    &(pid as u64, id as u64),
                    Some(record_id),
                )?;
                c.speed_outlier_count += 1;
            }
        }
        b.emit_from(
            "track_members",
            SortKey {
                a: c.group.clone(),
                n1: seconds,
                n2: i64::from(nanos),
                b: format!("{id:020}"),
                ..Default::default()
            },
            &SampleMember {
                group: c.group.clone(),
                sample_index: id as u64,
            },
            Some(record_id),
        )?;
        c.member_count += 1;
        previous = Some((id, instant, sample.point));
    }
    if let Some(c) = current {
        b.emit_from(
            "tracks",
            SortKey {
                a: c.name.clone(),
                n1: segment,
                ..Default::default()
            },
            &c,
            None,
        )?;
        b.count("track_segments", 1);
    }
    Ok(())
}
pub(crate) fn finish(b: &mut Builder, kind: AnalysisKind, o: &AnalysisOptions) -> io::Result<()> {
    match kind {
        AnalysisKind::Geographic => geo_finish(b, o),
        AnalysisKind::ContentSimilarity
            if b.job
                .summary
                .counts
                .get("content_fingerprint_records")
                .copied()
                .unwrap_or(0)
                == 0 =>
        {
            b.not_run("no permitted verified content fingerprints were supplied");
            Ok(())
        }
        _ => Ok(()),
    }
}
