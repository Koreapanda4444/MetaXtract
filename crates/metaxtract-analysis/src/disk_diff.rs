//! Paged scan comparison. Only two bounded records are resident during a field
//! comparison; the complete path/hash/size join and result membership are on disk.
use crate::{
    diff, encoded_size, hex, invalid,
    jobs::{
        Builder, JobControl, JobLimits, JobSummary, ResultPage, ScopedJob, SortKey, decode, encode,
        limited, sql,
    },
    redaction::{self, RedactionProfile},
    schema::*,
};
use metaxtract_storage::{CaseWorkspace, SearchQuery};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{io, time::Instant};
type RelocationRow = (Vec<u8>, Vec<u8>, String, String, i64, i64);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ComparisonOptions {
    pub redaction: Option<RedactionProfile>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    #[serde(default)]
    pub detail_input_bytes: u64,
    pub before_path: EvidencePath,
    pub after_path: EvidencePath,
    pub before_record_id: i64,
    pub after_record_id: i64,
    pub content_changed: Option<bool>,
    pub field_count: u64,
    pub claim_count: u64,
    pub relocated: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PathEntry {
    pub path: EvidencePath,
    pub record_id: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Moved {
    #[serde(flatten)]
    pub relocation: diff::Relocation,
    pub before_record_id: i64,
    pub after_record_id: i64,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum DetailSection {
    Fields,
    Claims,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DetailPage {
    pub change: Change,
    pub section: DetailSection,
    pub offset: u64,
    pub next_offset: Option<u64>,
    pub total: u64,
    pub items: Vec<Value>,
    pub input_bytes: u64,
    pub comparisons: u64,
    pub elapsed_ms: u64,
}
pub struct Comparison {
    job: ScopedJob,
    options: ComparisonOptions,
}
impl Comparison {
    pub fn summary(&self) -> &JobSummary {
        self.job.summary()
    }
    pub fn public_summary(&self) -> JobSummary {
        self.job.public_summary()
    }
    pub fn current(&self) -> io::Result<()> {
        self.job.current()
    }
    pub fn temporary_path(&self) -> &std::path::Path {
        self.job.temporary_path()
    }
    pub(crate) fn source_current(&self) -> io::Result<()> {
        self.job.source_current()
    }
    pub fn compact_cache(&self) -> io::Result<()> {
        self.job.compact_cache()
    }
    pub fn page(&self, section: &str, offset: u64, limit: usize) -> io::Result<ResultPage> {
        self.job.page(section, offset, limit)
    }
    /// Re-read the exact accepted pair only when requested. Source revision and
    /// record checksums are checked again; details must reproduce the indexed hash.
    pub fn detail(
        &self,
        before_id: i64,
        after_id: i64,
        section: DetailSection,
        offset: u64,
        limit: usize,
        control: JobControl,
    ) -> io::Result<DetailPage> {
        self.current()?;
        if limit == 0 || limit > 128 {
            return Err(invalid("invalid comparison detail page"));
        }
        let started = Instant::now();
        let limits = self.summary().limits;
        let row: Option<(String, String)> = self
            .job
            .conn
            .query_row(
                "SELECT payload,detail_sha256 FROM diff_pairs WHERE before_id=?1 AND after_id=?2",
                params![before_id, after_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        let (data, expected) =
            row.ok_or_else(|| invalid("pair is not an accepted changed result"))?;
        let change: Change = decode(&data)?;
        let mut comparisons = 0u64;
        let mut checkpoint = || {
            control.checkpoint_with_limits(limits)?;
            if started.elapsed().as_millis() >= u128::from(limits.max_wall_time_ms) {
                return Err(limited("comparison detail deadline reached"));
            }
            if comparisons >= limits.max_comparisons {
                return Err(limited("comparison detail comparison budget reached"));
            }
            comparisons += 1;
            Ok(())
        };
        checkpoint()?;
        if change.detail_input_bytes > limits.max_input_bytes {
            return Err(limited("comparison detail input byte budget reached"));
        }
        let (before, before_bytes) = self
            .job
            .source_reader
            .record_bounded_with_size(
                before_id,
                limits
                    .record_limits()
                    .max_bytes
                    .min(limits.max_input_bytes.min(usize::MAX as u64) as usize),
            )?
            .ok_or_else(|| invalid("comparison source disappeared"))?;
        checkpoint()?;
        let (after, after_bytes) = self
            .job
            .source_reader
            .record_bounded_with_size(
                after_id,
                limits.record_limits().max_bytes.min(
                    limits
                        .max_input_bytes
                        .saturating_sub(before_bytes as u64)
                        .min(usize::MAX as u64) as usize,
                ),
            )?
            .ok_or_else(|| invalid("comparison source disappeared"))?;
        encoded_size(&before, limits.record_limits().max_bytes)?;
        encoded_size(&after, limits.record_limits().max_bytes)?;
        let input_bytes = (before_bytes + after_bytes) as u64;
        if input_bytes > limits.max_input_bytes {
            return Err(limited("comparison detail input byte budget reached"));
        }
        let before = project(before, &self.options, change.before_path.clone(), limits)?;
        let after = project(after, &self.options, change.after_path.clone(), limits)?;
        let detail = diff::compare_records_controlled(
            &before,
            &after,
            limits.record_limits(),
            &mut checkpoint,
        )?;
        if detail_hash(&detail)? != expected {
            return Err(invalid("comparison details differ from indexed evidence"));
        }
        let total = match section {
            DetailSection::Fields => detail.fields.len(),
            DetailSection::Claims => detail.claims.len(),
        } as u64;
        if offset > total {
            return Err(invalid("comparison detail offset exceeds result"));
        }
        let mut items = vec![];
        let mut bytes = 0;
        for index in offset..total.min(offset.saturating_add(limit as u64)) {
            checkpoint()?;
            let item = match section {
                DetailSection::Fields => {
                    let field = &detail.fields[index as usize];
                    // Option<Value>::None and Some(Null) have the same legacy
                    // JSON representation. Explicit states preserve the distinction.
                    let state = |v: &Option<Value>| match v {
                        None => "Missing",
                        Some(Value::Null) => "Null",
                        Some(_) => "Value",
                    };
                    let mut item = serde_json::to_value(field).map_err(io::Error::other)?;
                    item["before_state"] = state(&field.before).into();
                    item["after_state"] = state(&field.after).into();
                    item
                }
                DetailSection::Claims => serde_json::to_value(&detail.claims[index as usize])
                    .map_err(io::Error::other)?,
            };
            let size = encoded_size(&item, limits.record_limits().max_bytes)?;
            if size > limits.max_page_bytes.saturating_sub(bytes) {
                if items.is_empty() {
                    return Err(limited("one comparison detail exceeds page budget"));
                }
                break;
            }
            bytes += size;
            items.push(item);
        }
        checkpoint()?;
        self.current()?;
        let next = offset + items.len() as u64;
        Ok(DetailPage {
            change,
            section,
            offset,
            next_offset: (next < total).then_some(next),
            total,
            items,
            input_bytes,
            comparisons,
            elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        })
    }
}
fn project(
    record: ExtractionRecord,
    options: &ComparisonOptions,
    alias: EvidencePath,
    limits: JobLimits,
) -> io::Result<ExtractionRecord> {
    match &options.redaction {
        Some(profile) => {
            Ok(redaction::preview(&record, profile, Some(alias), limits.record_limits())?.record)
        }
        None => Ok(record),
    }
}
pub fn compare(
    case: &CaseWorkspace,
    before: &SearchQuery,
    after: &SearchQuery,
    options: &ComparisonOptions,
    limits: JobLimits,
    control: JobControl,
) -> io::Result<Comparison> {
    before.validate()?;
    after.validate()?;
    if let Some(profile) = &options.redaction {
        profile.validate()?;
    }
    let job = ScopedJob::build(
        case,
        after,
        "scan_comparison",
        serde_json::json!({"before":before,"redaction":options.redaction}),
        limits,
        control,
        |b| {
            b.include_query(before)?;
            b.job.conn.execute_batch("CREATE TABLE diff_alias(path TEXT PRIMARY KEY,id INTEGER UNIQUE); CREATE TABLE diff_entries(side INTEGER,path TEXT,record_id INTEGER,alias TEXT,sha BLOB,size BLOB,presentation TEXT,unmatched INTEGER DEFAULT 0,moved INTEGER DEFAULT 0,PRIMARY KEY(side,path)); CREATE INDEX diff_hash ON diff_entries(side,unmatched,sha,size,path); CREATE TABLE diff_groups(side INTEGER,sha BLOB,size BLOB,n INTEGER,path TEXT,record_id INTEGER,PRIMARY KEY(side,sha,size)); CREATE TABLE diff_pairs(before_id INTEGER,after_id INTEGER,payload TEXT,detail_sha256 TEXT,PRIMARY KEY(before_id,after_id));").map_err(sql)?;
            b.records_query(case, after, |b, id, _, record| {
                input(b, 1, id, record, options)
            })?;
            b.records_query(case, before, |b, id, _, record| {
                input(b, 0, id, record, options)
            })?;
            common(b, options)?;
            b.job.conn.execute("UPDATE diff_entries AS e SET unmatched=NOT EXISTS(SELECT 1 FROM diff_entries other WHERE other.side=1-e.side AND other.path=e.path)",[]).map_err(sql)?;
            b.job.conn.execute("INSERT INTO diff_groups SELECT side,sha,size,count(*),min(path),min(record_id) FROM diff_entries WHERE unmatched=1 AND sha IS NOT NULL GROUP BY side,sha,size",[]).map_err(sql)?;
            relocated(b, options)?;
            paths(b, 0, "removed")?;
            paths(b, 1, "added")?;
            Ok(())
        },
    )?;
    Ok(Comparison {
        job,
        options: options.clone(),
    })
}
fn input(
    b: &mut Builder,
    side: i64,
    id: i64,
    record: ExtractionRecord,
    options: &ComparisonOptions,
) -> io::Result<()> {
    let path = record.source.path.to_string();
    let alias_id: Option<i64> = b
        .job
        .conn
        .query_row("SELECT id FROM diff_alias WHERE path=?1", [&path], |r| {
            r.get(0)
        })
        .optional()
        .map_err(sql)?;
    let alias_id = if let Some(id) = alias_id {
        id
    } else {
        let id: i64 = b
            .job
            .conn
            .query_row("SELECT coalesce(max(id),0)+1 FROM diff_alias", [], |r| {
                r.get(0)
            })
            .map_err(sql)?;
        b.job
            .conn
            .execute("INSERT INTO diff_alias VALUES(?1,?2)", params![path, id])
            .map_err(sql)?;
        id
    };
    let alias = if options.redaction.as_ref().is_some_and(|p| p.hide_paths) {
        EvidencePath::root(
            RelativePath::parse(format!("evidence-{alias_id}.bin")).map_err(io::Error::other)?,
        )
    } else {
        record.source.path.clone()
    };
    let projected = project(record, options, alias.clone(), b.job.summary.limits)?;
    let sha = projected
        .digests
        .iter()
        .find(|d| d.algorithm == DigestAlgorithm::Sha256 && d.bytes.len() == 32)
        .map(|d| d.bytes.as_slice());
    let presentation = hex(&Sha256::digest(
        encode(&(diff::view(&projected), &projected.claims))?.as_bytes(),
    ));
    if b.job.conn.execute("INSERT OR IGNORE INTO diff_entries(side,path,record_id,alias,sha,size,presentation)VALUES(?1,?2,?3,?4,?5,?6,?7)",params![side,path,id,encode(&alias)?,sha,projected.source.identity.size_bytes.to_be_bytes().as_slice(),presentation]).map_err(sql)?==0{
        return Err(invalid("duplicate path in scan comparison"));
    }
    b.count(
        if side == 0 {
            "before_records"
        } else {
            "after_records"
        },
        1,
    );
    Ok(())
}
fn load(b: &mut Builder, id: i64) -> io::Result<(ExtractionRecord, usize)> {
    b.checkpoint()?;
    let limits = b.job.summary.limits;
    let (r, bytes) = b
        .job
        .source_reader
        .record_bounded_with_size(
            id,
            limits
                .record_limits()
                .max_bytes
                .min(b.remaining_input_bytes().min(usize::MAX as u64) as usize),
        )?
        .ok_or_else(|| invalid("comparison source disappeared"))?;
    b.job.summary.input_bytes += bytes as u64;
    encoded_size(&r, limits.record_limits().max_bytes)?;
    Ok((r, bytes))
}
fn detail_hash(detail: &diff::RecordDiff) -> io::Result<String> {
    // Hash explicit presence bits as well as the compatible legacy representation.
    Ok(hex(&Sha256::digest(
        encode(&(
            detail,
            detail
                .fields
                .iter()
                .map(|f| (f.before.is_some(), f.after.is_some()))
                .collect::<Vec<_>>(),
        ))?
        .as_bytes(),
    )))
}
fn changed(
    b: &mut Builder,
    ids: (i64, i64),
    aliases: (String, String),
    options: &ComparisonOptions,
    sort: SortKey,
    relocated: bool,
) -> io::Result<()> {
    let limits = b.job.summary.limits;
    let (original_before, before_bytes) = load(b, ids.0)?;
    let (original_after, after_bytes) = load(b, ids.1)?;
    let detail_input_bytes = (before_bytes + after_bytes) as u64;
    let before = project(original_before, options, decode(&aliases.0)?, limits)?;
    let after = project(original_after, options, decode(&aliases.1)?, limits)?;
    let detail =
        diff::compare_records_controlled(&before, &after, limits.record_limits(), || b.compare(1))?;
    if detail.fields.is_empty() && detail.claims.is_empty() {
        return Ok(());
    }
    let change = Change {
        detail_input_bytes,
        before_path: detail.before_path.clone(),
        after_path: detail.after_path.clone(),
        before_record_id: ids.0,
        after_record_id: ids.1,
        content_changed: detail.content_changed,
        field_count: detail.fields.len() as u64,
        claim_count: detail.claims.len() as u64,
        relocated,
    };
    let data = encode(&change)?;
    b.job
        .conn
        .execute(
            "INSERT INTO diff_pairs VALUES(?1,?2,?3,?4)",
            params![ids.0, ids.1, data, detail_hash(&detail)?],
        )
        .map_err(sql)?;
    b.emit_from("changed", sort, &change, Some(ids.1))?;
    b.count("changed", 1);
    Ok(())
}
fn common(b: &mut Builder, options: &ComparisonOptions) -> io::Result<()> {
    let mut last = String::new();
    loop {
        b.checkpoint()?;
        let row:Option<(String,i64,i64,String,String,String,String)>=b.job.conn.query_row("SELECT a.path,a.record_id,c.record_id,a.alias,c.alias,a.presentation,c.presentation FROM diff_entries a JOIN diff_entries c ON c.side=1 AND c.path=a.path WHERE a.side=0 AND a.path>?1 ORDER BY a.path LIMIT 1",[&last],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional().map_err(sql)?;
        let Some((path, a, c, aa, ca, ah, ch)) = row else {
            break;
        };
        last = path.clone();
        b.compare(1)?;
        if ah != ch {
            changed(
                b,
                (a, c),
                (aa, ca),
                options,
                SortKey {
                    a: path,
                    ..Default::default()
                },
                false,
            )?;
        } else {
            b.count("unchanged", 1);
        }
    }
    Ok(())
}
fn relocated(b: &mut Builder, options: &ComparisonOptions) -> io::Result<()> {
    let mut previous = (vec![], vec![]);
    loop {
        b.checkpoint()?;
        let row:Option<RelocationRow>=b.job.conn.query_row("SELECT a.sha,a.size,a.path,c.path,a.record_id,c.record_id FROM diff_groups a JOIN diff_groups c ON c.side=1 AND c.sha=a.sha AND c.size=a.size AND c.n=1 WHERE a.side=0 AND a.n=1 AND (a.sha,a.size)>(?1,?2) ORDER BY a.sha,a.size LIMIT 1",params![previous.0,previous.1],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional().map_err(sql)?;
        let Some((sha, size, ap, cp, a, c)) = row else {
            break;
        };
        previous = (sha.clone(), size.clone());
        b.compare(1)?;
        let aa: String = b
            .job
            .conn
            .query_row(
                "SELECT alias FROM diff_entries WHERE side=0 AND path=?1",
                [&ap],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let ca: String = b
            .job
            .conn
            .query_row(
                "SELECT alias FROM diff_entries WHERE side=1 AND path=?1",
                [&cp],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let digest = hex(&sha);
        b.emit_from(
            "relocations",
            SortKey {
                a: digest.clone(),
                b: hex(&size),
                ..Default::default()
            },
            &Moved {
                relocation: diff::Relocation {
                    before: decode(&aa)?,
                    after: decode(&ca)?,
                    sha256: digest.clone(),
                },
                before_record_id: a,
                after_record_id: c,
            },
            Some(c),
        )?;
        b.job
            .conn
            .execute(
                "UPDATE diff_entries SET moved=1 WHERE (side=0 AND path=?1)OR(side=1 AND path=?2)",
                params![ap, cp],
            )
            .map_err(sql)?;
        b.count("relocations", 1);
        changed(
            b,
            (a, c),
            (aa, ca),
            options,
            SortKey {
                n0: 1,
                a: digest,
                b: hex(&size),
                ..Default::default()
            },
            true,
        )?;
    }
    Ok(())
}
fn paths(b: &mut Builder, side: i64, section: &str) -> io::Result<()> {
    let mut last = String::new();
    loop {
        b.checkpoint()?;
        let row:Option<(String,String,i64)>=b.job.conn.query_row("SELECT path,alias,record_id FROM diff_entries WHERE side=?1 AND unmatched=1 AND moved=0 AND path>?2 ORDER BY path LIMIT 1",params![side,last],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let Some((path, alias, id)) = row else {
            break;
        };
        last = path.clone();
        b.emit_from(
            section,
            SortKey {
                a: path,
                ..Default::default()
            },
            &PathEntry {
                path: decode(&alias)?,
                record_id: id,
            },
            Some(id),
        )?;
        b.count(section, 1);
    }
    Ok(())
}
