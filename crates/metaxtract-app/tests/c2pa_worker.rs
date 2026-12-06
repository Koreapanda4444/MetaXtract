//! Real child-process acceptance. This test executable doubles as a controlled
//! worker; interception is confined to the development-only conformance entry.
use app::c2pa::{C2paRequest, assess_and_store_with_worker};
use core::scan::{BundledWorker, ExtractionBackend, ScanControl};
use metaxtract_app::{self as app, core, schema::*, storage::CaseWorkspace};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn decode(value: &Value) -> Vec<u8> {
    openssl::base64::decode_block(value.as_str().expect("fixture bytes")).unwrap()
}
fn digest(path: &Path) -> Vec<u8> {
    Sha256::digest(fs::read(path).unwrap()).to_vec()
}
fn worker_name() -> &'static str {
    if cfg!(windows) {
        "metaxtract-worker.exe"
    } else {
        "metaxtract-worker"
    }
}
fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../conformance/corpus/native-c2pa-expanded.json"
    ))
    .unwrap()
}
fn control_path() -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("test-control.json")
}
fn frame(data: &[u8]) -> Vec<u8> {
    let mut frame = b"MXWR1\0\0\0".to_vec();
    frame.extend_from_slice(&(data.len() as u64).to_le_bytes());
    frame.extend_from_slice(&Sha256::digest(data));
    frame.extend_from_slice(data);
    frame
}
fn child(path: &Path) -> io::Result<()> {
    let config: Value = serde_json::from_slice(&fs::read(control_path())?)?;
    let mode = config["mode"].as_str().unwrap();
    let request: Value = serde_json::from_slice(&fs::read(path)?)?;
    let marker = PathBuf::from(config["marker"].as_str().unwrap());
    let mut inputs = vec![request["manifest"]["path"].clone()];
    if request["original"].is_object() {
        inputs.push(request["original"]["path"].clone());
    }
    if request["policy"].is_object() {
        inputs.push(request["policy"]["anchors"]["path"].clone());
    }
    let entered_state = json!({"pid":std::process::id(),"control":path,"inputs":inputs,"after_actual_carrier_parse":true});
    let mut started_state = entered_state.clone();
    started_state["after_actual_carrier_parse"] = json!(false);
    fs::write(
        marker.with_file_name("worker-started.json"),
        serde_json::to_vec(&started_state).unwrap(),
    )
    .unwrap();
    let entered = || {
        fs::write(&marker, serde_json::to_vec(&entered_state).unwrap()).unwrap();
        if mode == "nonzero-exit" {
            std::process::exit(73);
        }
        if mode == "source-mutation" {
            while !marker.with_file_name("continue-native").exists() {
                thread::sleep(Duration::from_millis(5));
            }
        }
        if mode == "cancel" || mode == "timeout" || mode == "spent-deadline" {
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
    };
    let mut output = Vec::new();
    core::scan::run_bundled_worker_for_conformance(path, &mut output, entered)?;
    if matches!(
        mode,
        "wrong-id" | "wrong-request" | "wrong-engine" | "wrong-source"
    ) {
        let mut value: Value = serde_json::from_slice(&output[48..])?;
        match mode {
            "wrong-id" => value["request_id"] = json!("another-assessment"),
            "wrong-request" => value["request_sha256"] = json!(vec![0_u8; 32]),
            "wrong-engine" => value["engine"] = json!("another-engine"),
            "wrong-source" => {
                value["result"]["Ok"]["record"]["source"]["identity"]["size_bytes"] = json!(999999)
            }
            _ => unreachable!(),
        }
        output = frame(&serde_json::to_vec(&value)?);
    } else if mode == "truncated" {
        output.truncate(31);
    } else if mode == "checksum" {
        output[16] ^= 1;
    } else if mode == "malformed" {
        output = frame(b"{");
    } else if mode == "oversized" || mode == "pipe-flood" {
        if mode == "pipe-flood" {
            io::stderr().write_all(&vec![b'E'; 256 * 1024])?;
        }
        io::stdout().write_all(b"MXWR1\0\0\0")?;
        io::stdout().write_all(&u64::MAX.to_le_bytes())?;
        io::stdout().write_all(&[0; 32])?;
        io::stdout().flush()?;
        loop {
            io::stdout().write_all(&[b'X'; 65536])?;
        }
    }
    io::stdout().write_all(&output)?;
    io::stdout().flush()
}
struct Worker {
    directory: tempfile::TempDir,
    worker: Arc<BundledWorker>,
    marker: PathBuf,
}
impl Worker {
    fn new(mode: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(worker_name());
        if mode == "start-failure" {
            fs::write(&path, b"not an executable").unwrap();
        } else {
            fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        }
        let marker = directory.path().join("native-entered.json");
        fs::write(
            directory.path().join("test-control.json"),
            serde_json::to_vec(&json!({"mode":mode,"marker":marker})).unwrap(),
        )
        .unwrap();
        let worker = BundledWorker::from_path(path).unwrap();
        Self {
            directory,
            worker,
            marker,
        }
    }
}
fn dead(pid: u64) {
    // Build/test-only OS observation; no subprocess is added to production code.
    let script = r#"import ctypes,os,sys
pid=int(sys.argv[1])
if pid==os.getpid(): sys.exit(0)
if os.name=='nt':
 k=ctypes.WinDLL('kernel32',use_last_error=True)
 k.OpenProcess.argtypes=[ctypes.c_uint32,ctypes.c_bool,ctypes.c_uint32];k.OpenProcess.restype=ctypes.c_void_p
 k.GetExitCodeProcess.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_uint32)];k.CloseHandle.argtypes=[ctypes.c_void_p]
 h=k.OpenProcess(0x1000,False,pid)
 if not h:
  if ctypes.get_last_error()==87: sys.exit(0)
  raise ctypes.WinError(ctypes.get_last_error())
 code=ctypes.c_uint32()
 try:
  if not k.GetExitCodeProcess(h,ctypes.byref(code)): raise ctypes.WinError(ctypes.get_last_error())
  sys.exit(1 if code.value==259 else 0)
 finally: k.CloseHandle(h)
else:
 try: os.kill(pid,0)
 except ProcessLookupError: sys.exit(0)
 sys.exit(1)
"#;
    let status = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .arg("-c")
        .arg(script)
        .arg(pid.to_string())
        .status()
        .unwrap();
    assert!(
        status.success(),
        "worker {pid} is still alive or OS observation failed"
    );
}
fn cleanup(worker: Worker, private_inputs: bool) {
    let started = worker.marker.with_file_name("worker-started.json");
    let marker = started
        .exists()
        .then(|| serde_json::from_slice::<Value>(&fs::read(started).unwrap()).unwrap());
    let directories = worker.worker.excluded_paths();
    if let Some(marker) = &marker {
        if worker.marker.exists() {
            let entered: Value =
                serde_json::from_slice(&fs::read(&worker.marker).unwrap()).unwrap();
            assert_eq!(entered["after_actual_carrier_parse"], true);
        }
        dead(marker["pid"].as_u64().unwrap());
        assert!(!Path::new(marker["control"].as_str().unwrap()).exists());
        if private_inputs {
            for path in marker["inputs"].as_array().unwrap() {
                assert!(
                    !Path::new(path.as_str().unwrap()).exists(),
                    "private snapshot leaked"
                );
            }
        }
    }
    drop(worker.worker);
    for path in directories {
        assert!(!path.exists(), "worker request directory leaked");
    }
    drop(worker.directory);
}
fn request(root: &Path, value: &Value, data: &Value) -> C2paRequest {
    let manifest = root.join("selected.c2pa");
    fs::write(&manifest, decode(&value["base64"])).unwrap();
    let mut request = C2paRequest::new(manifest);
    let asset = value.get("external_asset_base64").cloned().or_else(|| {
        value.get("external_asset_case").map(|name| {
            data["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == *name)
                .unwrap()["base64"]
                .clone()
        })
    });
    if let Some(asset) = asset {
        let path = root.join("selected-original.bin");
        fs::write(&path, decode(&asset)).unwrap();
        request.original = Some(path);
    }
    if let Some(policy) = value.get("policy") {
        let policy: core::c2pa::C2paTrustPolicy = serde_json::from_value(policy.clone()).unwrap();
        let mut pem = Vec::new();
        for der in &policy.anchors_der {
            pem.extend(
                openssl::x509::X509::from_der(der)
                    .unwrap()
                    .to_pem()
                    .unwrap(),
            );
        }
        let path = root.join("anchors.pem");
        fs::write(&path, pem).unwrap();
        request.trust_pem = Some(path);
        request.policy_id = Some(policy.id);
        request.evaluation_time_unix = Some(policy.evaluation_time_unix);
    }
    request
}
fn verification(record: &ExtractionRecord) -> BTreeMap<String, String> {
    record
        .observations
        .iter()
        .filter(|o| o.tag.namespace.starts_with("c2pa.verification."))
        .filter_map(|o| {
            let RawValue::Text(text) = o.interpreted_value.as_ref().unwrap_or(&o.raw_value) else {
                return None;
            };
            Some((o.tag.name.clone().unwrap(), text.text.clone()))
        })
        .collect()
}
fn normal() -> usize {
    let data = corpus();
    let mut count = 0;
    let worker = Worker::new("normal");
    let mut cases = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row.get("expected_assessment").is_some())
        .cloned()
        .collect::<Vec<_>>();
    let mut gui: Value = serde_json::from_str(include_str!(
        "../../../conformance/corpus/gui-c2pa-standalone.json"
    ))
    .unwrap();
    gui["expected_assessment"] = json!({"signature_integrity":"valid_for_claim_bytes","content_binding":"valid_for_supported_asset_ranges","certificate_trust":"unknown_no_C2PA_trust_policy"});
    gui["name"] = json!("installed-GUI-standalone-fixture");
    cases.push(gui);
    // Both an unrelated valid anchor and an expired evaluation time stay separate
    // from signature/assertion/binding integrity.
    let mut unrelated = cases[0].clone();
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Unrelated test anchor")
        .unwrap();
    let name = name.build();
    let mut certificate = openssl::x509::X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate
        .set_serial_number(
            &openssl::bn::BigNum::from_u32(1)
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::from_unix(1700000000).unwrap())
        .unwrap();
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::from_unix(1900000000).unwrap())
        .unwrap();
    certificate
        .sign(&key, openssl::hash::MessageDigest::null())
        .unwrap();
    unrelated["policy"]["anchors_der"][0] = json!(certificate.build().to_der().unwrap());
    unrelated["expected_assessment"] = json!({"signature_integrity":"valid_for_claim_bytes","content_binding":"valid_for_supported_asset_ranges","certificate_trust":"untrusted_for_explicit_anchors_at_evaluation_time"});
    unrelated["name"] = json!("untrusted-explicit-anchor");
    cases.push(unrelated);
    let mut expired = cases[0].clone();
    expired["policy"]["evaluation_time_unix"] = json!(2300000000_i64);
    expired["expected_assessment"] = json!({"signature_integrity":"valid_for_claim_bytes","content_binding":"valid_for_supported_asset_ranges","certificate_validity":"outside_certificate_validity_at_evaluation_time"});
    expired["name"] = json!("explicit-expired-evaluation-time");
    cases.push(expired);
    for value in cases {
        eprintln!("C2PA worker parity: {}", value["name"]);
        let root = tempfile::tempdir().unwrap();
        let request = request(root.path(), &value, &data);
        let originals = [
            Some(&request.manifest),
            request.original.as_ref(),
            request.trust_pem.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|p| (p.clone(), digest(p)))
        .collect::<Vec<_>>();
        let case = CaseWorkspace::create(root.path().join("case.mxcase"), "Worker parity").unwrap();
        let result = assess_and_store_with_worker(
            &case,
            &request,
            ScanControl::new(),
            worker.worker.clone(),
        )
        .unwrap();
        let records = result
            .record_ids
            .iter()
            .map(|id| case.record(*id).unwrap().unwrap())
            .collect::<Vec<_>>();
        let actual = verification(&records[0]);
        for (key, expected) in value["expected_assessment"].as_object().unwrap() {
            assert_eq!(
                actual.get(key).map(String::as_str),
                expected.as_str(),
                "{} {key}",
                value["name"]
            );
        }
        assert_eq!(
            serde_json::to_value(
                app::analysis::c2pa::extract(&records, app::analysis::AnalysisLimits::default())
                    .unwrap()
            )
            .unwrap(),
            serde_json::to_value(&result.reports).unwrap()
        );
        assert!(
            case.scan_receipt(&result.scan_id, "application.c2pa.assessment")
                .unwrap()
                .is_some()
        );
        assert!(result.originals_unchanged);
        for (path, hash) in originals {
            assert_eq!(digest(&path), hash);
        }
        count += 1;
    }
    cleanup(worker, true);
    count
}
fn failures() -> usize {
    let data = corpus();
    let mut count = 0;
    for mode in [
        "cancel",
        "timeout",
        "nonzero-exit",
        "truncated",
        "wrong-id",
        "wrong-request",
        "wrong-engine",
        "wrong-source",
        "checksum",
        "malformed",
        "oversized",
        "pipe-flood",
        "start-failure",
        "bad-pem",
        "source-mutation",
    ] {
        eprintln!("C2PA worker fault: {mode}");
        let root = tempfile::tempdir().unwrap();
        let mut request = request(root.path(), &data["cases"][0], &data);
        let worker = Worker::new(if mode == "bad-pem" { "normal" } else { mode });
        if mode == "bad-pem" {
            fs::write(
                request.trust_pem.as_ref().unwrap(),
                b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----",
            )
            .unwrap();
        }
        let originals = [
            Some(&request.manifest),
            request.original.as_ref(),
            request.trust_pem.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|p| (p.clone(), digest(p)))
        .collect::<Vec<_>>();
        let case = CaseWorkspace::create(root.path().join("case.mxcase"), "Keep audit and records")
            .unwrap();
        case.set_notes("Existing audit data must survive worker failures")
            .unwrap();
        let revision = case.info().unwrap().revision;
        let before = digest(case.path());
        let control = ScanControl::new();
        let canceller = control.clone();
        let marker = worker.marker.clone();
        let mutated = request.original.clone().unwrap();
        let cancel = (mode == "cancel" || mode == "source-mutation").then(|| {
            thread::spawn(move || {
                let start = Instant::now();
                while !marker.exists() {
                    assert!(
                        start.elapsed() < Duration::from_secs(15),
                        "native entry was not observed"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                if mode == "source-mutation" {
                    let modified = fs::metadata(&mutated).unwrap().modified().unwrap();
                    let mut bytes = fs::read(&mutated).unwrap();
                    let last = bytes.len() - 1;
                    bytes[last] ^= 1;
                    fs::write(&mutated, bytes).unwrap();
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&mutated)
                        .unwrap()
                        .set_times(fs::FileTimes::new().set_modified(modified))
                        .unwrap();
                    fs::write(marker.with_file_name("continue-native"), b"continue").unwrap();
                } else {
                    canceller.cancel();
                }
            })
        });
        request.limits.max_wall_time_ms = if mode == "timeout" { 5000 } else { 15000 };
        let start = Instant::now();
        let result = assess_and_store_with_worker(&case, &request, control, worker.worker.clone());
        if let Some(cancel) = cancel {
            cancel.join().unwrap();
        }
        let error = result.expect_err("failed assessment was accepted");
        if mode == "cancel" {
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            assert!(worker.marker.exists());
            assert!(start.elapsed() < Duration::from_secs(8));
        }
        if mode == "timeout" {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(worker.marker.exists());
            assert!(start.elapsed() < Duration::from_secs(8));
        }
        if ["wrong-id", "wrong-request", "wrong-engine"].contains(&mode) {
            assert!(error.to_string().contains("binding differs"));
        }
        if mode == "wrong-source" {
            assert!(
                error
                    .to_string()
                    .contains("source or policy binding differs")
            );
        }
        if mode == "oversized" || mode == "pipe-flood" {
            assert!(error.to_string().contains("wire budget"));
            assert!(start.elapsed() < Duration::from_secs(8));
        }
        if mode == "nonzero-exit" {
            assert!(error.to_string().contains("native worker exited"));
        }
        if mode == "bad-pem" {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        assert_eq!(case.info().unwrap().revision, revision);
        assert_eq!(digest(case.path()), before, "case/audit changed on {mode}");
        for (path, hash) in originals {
            if mode == "source-mutation" && Some(&path) == request.original.as_ref() {
                assert_ne!(digest(&path), hash);
            } else {
                assert_eq!(digest(&path), hash);
            }
        }
        // Bad PEM/start failures happen before native entry. Other injected faults
        // must have actually entered the child evaluator, not merely failed launch.
        if mode != "start-failure" && mode != "bad-pem" {
            assert!(worker.marker.exists());
        }
        cleanup(worker, true);
        count += 1;
    }
    count
}
fn spent_deadline() {
    let data = corpus();
    let root = tempfile::tempdir().unwrap();
    let request = request(root.path(), &data["cases"][0], &data);
    let worker = Worker::new("spent-deadline");
    let file = fs::File::open(&request.manifest).unwrap();
    let stamp = core::scan::FileStamp::read(&file).unwrap();
    let snapshot = core::c2pa::C2paSnapshot {
        path: request.manifest.clone(),
        source: SourceDescriptor {
            path: EvidencePath::root(RelativePath::parse("selected-manifest/source.c2pa").unwrap()),
            kind: SourceKind::File,
            identity: stamp.identity(),
            declared_media_type: None,
            detected_media_type: None,
        },
        sha256: digest(&request.manifest),
    };
    let control = ScanControl::new();
    let context = control.context(4000);
    let start = Instant::now();
    thread::sleep(Duration::from_millis(1500));
    let watchdog = control.clone();
    let (done, wait) = std::sync::mpsc::channel();
    let guard = thread::spawn(move || {
        if wait.recv_timeout(Duration::from_secs(6)).is_err() {
            watchdog.cancel();
        }
    });
    let result = worker.worker.assess_c2pa(
        &snapshot,
        None,
        None,
        core::c2pa::ParserLimits::default(),
        &context,
    );
    let _ = done.send(());
    guard.join().unwrap();
    let error = result.err().expect("spent parent deadline was restarted");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(worker.marker.exists(), "the native evaluator did not start");
    assert!(
        start.elapsed() < Duration::from_millis(5500),
        "the original deadline was extended"
    );
    cleanup(worker, false);
}
fn run() -> io::Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|s| s == "--protocol=1") {
        return child(Path::new(&args[1]));
    }
    let parity = normal();
    let failures = failures();
    spent_deadline();
    println!(
        "{}",
        json!({"schema":"metaxtract.c2pa-worker-conformance.v1","parity_cases":parity,"injected_failure_cases":failures,"spent_parent_deadline":true,"case_and_audit_preserved_on_failures":true,"unchanged_inputs_preserved":true,"source_mutation_refused":true,"worker_reaped_and_private_files_removed":true,"native_entry_observed_for_active_failures":true})
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
