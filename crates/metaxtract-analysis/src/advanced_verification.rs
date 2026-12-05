//! Report projections of the same assessments consumed by the desktop and CLI.
//! Call only after applying the requested metadata redaction profile.
use crate::{AnalysisLimits, c2pa, pdf_revisions, pdf_signatures, schema::*};
use std::{collections::BTreeSet, io};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PdfSignatureSummary {
    #[serde(flatten)]
    pub assessment: pdf_signatures::PdfSignatureAssessment,
    pub applied_revision: Option<u64>,
    pub applied_revision_status: String,
    pub changes_after_signed_range: Option<bool>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct C2paSummary {
    pub source: EvidencePath,
    pub signature_integrity: String,
    pub assertion_integrity: String,
    pub content_binding: String,
    pub certificate_trust: String,
    pub ingredient_integrity: String,
    pub provenance_integrity: String,
    pub verifications: Vec<c2pa::C2paVerification>,
    pub issues: Vec<String>,
    pub supporting_observations: Vec<ObservationId>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AdvancedVerification {
    pub record_ordinal: u64,
    pub source: EvidencePath,
    pub redaction_applied: bool,
    pub pdf_signatures: Vec<PdfSignatureSummary>,
    pub c2pa: Vec<C2paSummary>,
    pub pdf_revisions: Vec<pdf_revisions::PdfRevisionReport>,
    pub interpretation_scope: String,
}
impl AdvancedVerification {
    pub fn has_evidence(&self) -> bool {
        !self.pdf_signatures.is_empty() || !self.c2pa.is_empty() || !self.pdf_revisions.is_empty()
    }
}
pub fn assess(
    record: &ExtractionRecord,
    ordinal: u64,
    profile: Option<&crate::redaction::RedactionProfile>,
    limits: AnalysisLimits,
) -> io::Result<AdvancedVerification> {
    let records = std::slice::from_ref(record);
    let revisions = pdf_revisions::assess(records, limits)?;
    let mut signatures = Vec::new();
    for assessment in pdf_signatures::assess(records, limits)? {
        // A nearby EOF, an edit time, or an xref order is not an authenticated
        // revision assignment. Require an exact independently parsed boundary.
        let mut matches = BTreeSet::new();
        for report in &revisions {
            for revision in &report.revisions {
                if revision.signature_ranges.iter().any(|range| {
                    range.signature == assessment.signature
                        && matches!(
                            range.relation_to_eof.as_str(),
                            "ends_at_revision_eof_marker" | "ends_at_revision_eof_line"
                        )
                }) {
                    matches.insert(revision.index);
                }
            }
        }
        let applied_revision = (matches.len() == 1).then(|| *matches.first().expect("one match"));
        let authenticated = assessment.integrity == "valid_for_signed_revision";
        let changes_after_signed_range = authenticated
            .then(|| assessment.unsigned_tail_bytes.map(|bytes| bytes != 0))
            .flatten();
        signatures.push(PdfSignatureSummary {
            assessment,
            applied_revision,
            applied_revision_status: if applied_revision.is_some() {
                "exact_declared_signed_range_revision_boundary"
            } else {
                "unverified_no_unique_exact_revision_boundary"
            }
            .into(),
            changes_after_signed_range,
        });
    }
    let credentials = c2pa::extract(records, limits)?
        .into_iter()
        .map(|evidence| {
            let support: BTreeSet<_> = evidence
                .boxes
                .iter()
                .flat_map(|entry| entry.supporting_observations.iter().copied())
                .chain(
                    evidence
                        .verifications
                        .iter()
                        .flat_map(|entry| entry.supporting_observations.iter().copied()),
                )
                .collect();
            C2paSummary {
                source: evidence.source,
                signature_integrity: evidence.signature_integrity,
                assertion_integrity: evidence.assertion_integrity,
                content_binding: evidence.content_binding,
                certificate_trust: evidence.certificate_trust,
                ingredient_integrity: evidence.ingredient_integrity,
                provenance_integrity: evidence.provenance_integrity,
                verifications: evidence.verifications,
                issues: if profile.is_some_and(|p| p.omit_unstructured_context) {
                    Vec::new()
                } else {
                    evidence.issues
                },
                supporting_observations: support.into_iter().collect(),
            }
        })
        .collect();
    Ok(AdvancedVerification {
        record_ordinal: ordinal,
        source: record.source.path.clone(),
        redaction_applied: profile.is_some(),
        pdf_signatures: signatures,
        c2pa: credentials,
        pdf_revisions: revisions,
        interpretation_scope: if profile.is_some() {
            "Retained observations after metadata redaction; withheld evidence is not reverified. / 비식별화 후 남은 관찰값의 요약이며 감춘 근거를 재검증하지 않습니다."
        } else {
            "Stored, evidence-linked evaluator results; signature, assertion, content binding, certificate policy and provenance are independent. No content truth or author identity is inferred. / 보관된 근거 연결 검증 결과입니다. 서명·assertion·내용 결합·인증서 정책·출처 관계는 별개이며 내용의 진실이나 작성자 신원을 추론하지 않습니다."
        }.into(),
    })
}
