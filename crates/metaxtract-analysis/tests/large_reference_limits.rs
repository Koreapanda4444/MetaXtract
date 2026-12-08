//! The retained reference APIs keep their original budgets and all-pairs semantics.
//! This is the same sparse 4100-sample subset as large_workflows.rs, not a speed SLA.
use metaxtract_analysis::{
    AnalysisLimits,
    duplicates::{self, VisualFingerprint},
    geo::{self, GeoSample},
    scoped::AnalysisOptions,
};
use metaxtract_schema::{ClaimId, EvidencePath, GeoPoint, ObservationId, RelativePath};
use std::time::Instant;

fn random_hash(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

#[test]
fn retained_all_pairs_defaults_reject_the_sparse_4100_sample_subset() {
    let limits = AnalysisLimits::default();
    assert_eq!(limits.max_comparisons, 5_000_000);
    let options = AnalysisOptions::default();
    let mut visual = Vec::new();
    let mut geographic = Vec::new();
    // large_workflows.rs creates fingerprints and points for records 0..4098
    // and records 10048/10049. Both tail records deliberately repeat source4097.
    for i in (0..4098).chain([10048, 10049]) {
        let source = if i >= 10048 { 4097 } else { i };
        let path = EvidencePath::root(RelativePath::parse(format!("scale/{i:05}.jpg")).unwrap());
        visual.push(VisualFingerprint {
            path: path.clone(),
            stream: None,
            observation: ObservationId::new(3),
            dhash: random_hash(source as u64),
            orientation: 1,
        });
        geographic.push(GeoSample {
            path,
            claim: ClaimId::new(0),
            point: GeoPoint {
                latitude: -60.0 + (source / 100) as f64,
                longitude: -170.0 + (source % 100) as f64 * 3.0,
                altitude_meters: None,
                horizontal_accuracy_meters: None,
            },
            observations: vec![ObservationId::new(4)],
            timestamp: None,
            ambiguous_time: false,
        });
    }
    assert_eq!(visual.len(), 4100);
    assert_eq!(geographic.len(), 4100);
    assert_eq!(visual[4097].dhash, visual[4098].dhash);
    assert_eq!(visual[4098].dhash, visual[4099].dhash);
    assert_eq!(geographic[4097].point, geographic[4098].point);
    assert_eq!(geographic[4098].point, geographic[4099].point);
    let exhaustive_pairs = visual.len() * (visual.len() - 1) / 2;
    assert_eq!(exhaustive_pairs, 8_402_950);

    let started = Instant::now();
    let visual_error =
        duplicates::visually_similar(&visual, options.visual_hamming_distance, limits)
            .expect_err("the retained all-pairs API must not silently publish incomplete matches");
    let visual_seconds = started.elapsed().as_secs_f64();
    assert_eq!(visual_error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        visual_error.to_string(),
        "visual comparison budget exceeded"
    );

    let started = Instant::now();
    let geographic_error = geo::clusters(
        &geographic,
        options.cluster_radius_meters,
        usize::try_from(options.cluster_min_members).unwrap(),
        limits,
    )
    .expect_err("the retained radius-components API must not publish incomplete clusters");
    let geographic_seconds = started.elapsed().as_secs_f64();
    assert_eq!(geographic_error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        geographic_error.to_string(),
        "geographic comparison budget exceeded"
    );

    println!(
        "legacy_reference_limits={}",
        serde_json::json!({
            "input_scope": "same 4100 sparse samples from large_workflows.rs",
            "sample_count": visual.len(),
            "exhaustive_pair_count": exhaustive_pairs,
            "unchanged_default_max_comparisons": limits.max_comparisons,
            "visual_hamming_distance": options.visual_hamming_distance,
            "visual_error": visual_error.to_string(),
            "visual_elapsed_seconds": visual_seconds,
            "cluster_radius_meters": options.cluster_radius_meters,
            "geographic_error": geographic_error.to_string(),
            "geographic_elapsed_seconds": geographic_seconds,
            "measurement_scope": "retained reference calls only; not the disk-index run or a universal performance SLA",
        })
    );
}
