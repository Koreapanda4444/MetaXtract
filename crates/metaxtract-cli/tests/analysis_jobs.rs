use metaxtract_app::{
    schema::*,
    storage::{CaseWorkspace, ScanStatus},
};
use serde_json::Value;
use std::process::{Command, Output};

#[cfg(unix)]
#[test]
fn actual_sigint_after_content_reading_reaps_the_cli_and_removes_job_files() {
    use sha2::{Digest, Sha256};
    use std::io::{BufRead, Write};
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source.bin");
    let mut file = std::fs::File::create(&source).unwrap();
    let block = vec![17; 65536];
    let mut hash = Sha256::new();
    for _ in 0..1024 {
        file.write_all(&block).unwrap();
        hash.update(&block);
    }
    file.sync_all().unwrap();
    drop(file);
    let case_path = temp.path().join("case.mxcase");
    let case = CaseWorkspace::create(&case_path, "Actual CLI SIGINT").unwrap();
    let scan = case
        .begin_scan("synthetic record over real source", "test")
        .unwrap();
    let mut record = ExtractionRecord::new(SourceDescriptor {
        path: EvidencePath::root(RelativePath::parse("source.bin").unwrap()),
        kind: SourceKind::File,
        identity: FileIdentity {
            size_bytes: 64 * 1024 * 1024,
            created_ns: None,
            modified_ns: None,
            stable_id: None,
        },
        declared_media_type: None,
        detected_media_type: None,
    });
    record.digests.push(ContentDigest {
        algorithm: DigestAlgorithm::Sha256,
        bytes: hash.finalize().to_vec(),
    });
    case.append_record(&scan, &record).unwrap();
    case.finish_scan(&scan, ScanStatus::Completed).unwrap();
    drop(case);
    let original_case = std::fs::read(&case_path).unwrap();
    let scratch = temp.path().join("job-temp");
    std::fs::create_dir(&scratch).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_metaxtract"))
        .arg("analyze")
        .arg(&case_path)
        .arg(&scan)
        .args(["--view", "content", "--progress", "--source-root"])
        .arg(&source)
        .env("TMPDIR", &scratch)
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v.pointer("/progress/evidence_input_bytes")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0)
            {
                let _ = tx.send(());
            }
        }
    });
    if rx.recv_timeout(std::time::Duration::from_secs(20)).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        reader.join().unwrap();
        panic!("CLI content reading did not start");
    }
    assert!(
        Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let output = child.wait_with_output().unwrap();
    reader.join().unwrap();
    assert_eq!(output.status.code(), Some(130));
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["result"]["summary"]["status"], "Cancelled");
    assert!(
        v["result"]["summary"]["evidence_input_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(std::fs::read(&case_path).unwrap(), original_case);
    assert_eq!(std::fs::metadata(source).unwrap().len(), 64 * 1024 * 1024);
    assert_eq!(std::fs::read_dir(scratch).unwrap().count(), 0);
}
fn invoke(case: &std::path::Path, scan: &str, flags: &[&str]) -> (Output, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_metaxtract"))
        .arg("analyze")
        .arg(case)
        .arg(scan)
        .args(flags)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "CLI did not produce JSON: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output, value)
}
fn fixture() -> (tempfile::TempDir, std::path::PathBuf, String, String) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("case.mxcase");
    let case = CaseWorkspace::create(&path, "CLI scope acceptance").unwrap();
    let mut records = vec![];
    for i in 0..80 {
        let mut r = ExtractionRecord::new(SourceDescriptor {
            path: EvidencePath::root(RelativePath::parse(format!("r{i:05}.bin")).unwrap()),
            kind: SourceKind::File,
            identity: FileIdentity {
                size_bytes: 1,
                created_ns: None,
                modified_ns: Some(1_700_000_000_000_000_000 + i),
                stable_id: None,
            },
            declared_media_type: None,
            detected_media_type: None,
        });
        r.digests.push(ContentDigest {
            algorithm: DigestAlgorithm::Sha256,
            bytes: vec![if i == 79 { 78 } else { i as u8 }; 32],
        });
        records.push(r);
    }
    let before = case.begin_scan("synthetic API records", "test").unwrap();
    case.append_records(&before, &records).unwrap();
    case.finish_scan(&before, ScanStatus::Completed).unwrap();
    records[79].source.path = EvidencePath::root(RelativePath::parse("renamed-tail.bin").unwrap());
    records[76].source.identity.modified_ns = Some(2_000_000_000_000_000_000);
    let after = case.begin_scan("synthetic API records", "test").unwrap();
    case.append_records(&after, &records).unwrap();
    case.finish_scan(&after, ScanStatus::Completed).unwrap();
    (temp, path, before, after)
}
#[test]
fn cli_pages_process_full_scope_and_expose_statuses_group_members_and_lazy_comparison() {
    let (_temp, path, before, after) = fixture();
    let (o, v) = invoke(
        &path,
        &before,
        &["--view", "timeline", "--limit", "7", "--progress"],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r = &v["result"];
    assert_eq!(r["format"], "metaxtract.analysis-page.v1");
    assert_eq!(r["summary"]["processed_records"], 80);
    assert_eq!(r["summary"]["status"], "Complete");
    assert_eq!(r["page"]["items"].as_array().unwrap().len(), 7);
    assert_eq!(r["page"]["next_offset"], 7);
    let (o, v) = invoke(
        &path,
        &before,
        &["--view", "timeline", "--offset", "77", "--limit", "7"],
    );
    assert!(o.status.success());
    assert_eq!(v["result"]["page"]["items"].as_array().unwrap().len(), 3);
    let (o, v) = invoke(&path, &before, &["--view", "duplicates"]);
    assert!(o.status.success());
    let group = v["result"]["page"]["items"][0]["group"].as_str().unwrap();
    let (o, v) = invoke(
        &path,
        &before,
        &[
            "--view",
            "duplicates",
            "--section",
            "exact_members",
            "--group",
            group,
            "--limit",
            "1",
        ],
    );
    assert!(o.status.success());
    assert_eq!(v["result"]["page"]["total"], 2);
    assert_eq!(v["result"]["page"]["next_offset"], 1);
    let (o, v) = invoke(
        &path,
        &before,
        &["--view", "duplicates", "--max-results", "1"],
    );
    assert_eq!(o.status.code(), Some(6));
    assert_eq!(v["result"]["summary"]["status"], "LimitReached");
    let (o, v) = invoke(&path, &before, &["--view", "content"]);
    assert_eq!(o.status.code(), Some(7));
    assert_eq!(v["result"]["summary"]["status"], "NotRun");
    let o = Command::new(env!("CARGO_BIN_EXE_metaxtract"))
        .arg("compare")
        .arg(&path)
        .args([&before, &after, "--limit", "1"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let r = &v["result"];
    assert_eq!(r["summary"]["processed_records"], 160);
    assert_eq!(r["summary"]["counts"]["relocations"], 1);
    assert_eq!(r["summary"]["counts"]["changed"], 2);
    let change = &r["page"]["items"][0];
    let old = change["before_record_id"].to_string();
    let new = change["after_record_id"].to_string();
    let o = Command::new(env!("CARGO_BIN_EXE_metaxtract"))
        .arg("compare")
        .arg(&path)
        .args([
            &before,
            &after,
            "--detail-before",
            &old,
            "--detail-after",
            &new,
            "--limit",
            "1",
        ])
        .output()
        .unwrap();
    assert!(o.status.success());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["result"]["page"]["section"], "Fields");
    assert_eq!(v["result"]["page"]["items"][0]["before_state"], "Value");
}
