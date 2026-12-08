//! Actual child-process protocol, credential non-persistence, and cleanup checks.
//! Interception exists only in the existing development conformance entry point.
use core::scan::{
    BundledWorker, ExtractionBackend, ScanControl, ScanOptions, ScanRoot, SessionSecret,
    SymlinkPolicy,
};
use metaxtract_app::{self as app, core};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../conformance/corpus/protected-input-samples.json"
    ))
    .unwrap()
}
fn worker_name() -> &'static str {
    if cfg!(windows) {
        "metaxtract-worker.exe"
    } else {
        "metaxtract-worker"
    }
}
fn frame(data: &[u8]) -> Vec<u8> {
    let mut output = b"MXWR1\0\0\0".to_vec();
    output.extend_from_slice(&(data.len() as u64).to_le_bytes());
    output.extend_from_slice(&Sha256::digest(data));
    output.extend_from_slice(data);
    output
}
fn config_path() -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("protected-control.json")
}
fn child(path: &Path) -> io::Result<()> {
    let config: Value = serde_json::from_slice(&fs::read(config_path())?)?;
    let mode = config["mode"].as_str().unwrap();
    let marker = PathBuf::from(config["marker"].as_str().unwrap());
    let encoded = fs::read(path)?;
    assert!(
        !encoded
            .windows(b"Password1234_".len())
            .any(|w| w == b"Password1234_")
    );
    assert!(!std::env::args().any(|arg| arg.contains("Password1234_")));
    assert!(
        !std::env::vars_os().any(|(k, v)| k.to_string_lossy().contains("Password1234_")
            || v.to_string_lossy().contains("Password1234_"))
    );
    let request: Value = serde_json::from_slice(&encoded)?;
    let captured = PathBuf::from(
        request["captured_path"]
            .as_str()
            .expect("authenticated request captures only ciphertext"),
    );
    let encrypted = fs::read(&captured)?;
    assert!(
        !encrypted
            .windows(b"Password1234_".len())
            .any(|w| w == b"Password1234_")
    );
    let entered = || {
        fs::write(&marker,serde_json::to_vec(&json!({"pid":std::process::id(),"request":path,"captured":captured,"native_extraction_finished":true})).unwrap()).unwrap();
        if mode == "cancel" || mode == "timeout" {
            loop {
                thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let mut output = Vec::new();
    core::scan::run_bundled_worker_for_conformance(path, &mut output, entered)?;
    match mode {
        "checksum" => output[16] ^= 1,
        "truncated" => output.truncate(31),
        "malformed" => output = frame(b"{"),
        "wrong-engine" | "wrong-id" | "wrong-source" => {
            let mut value: Value = serde_json::from_slice(&output[48..])?;
            match mode {
                "wrong-engine" => value["engine"] = json!("another-engine"),
                "wrong-id" => value["task_id"] = json!(999),
                _ => value["records"][0]["source"]["identity"]["size_bytes"] = json!(999999),
            }
            output = frame(&serde_json::to_vec(&value)?);
        }
        "stderr-secret" => {
            io::stderr().write_all(b"Password1234_ must never enter parent diagnostics")?;
            std::process::exit(73);
        }
        "oversized" => {
            io::stdout().write_all(b"MXWR1\0\0\0")?;
            io::stdout().write_all(&u64::MAX.to_le_bytes())?;
            io::stdout().write_all(&[0; 32])?;
            io::stdout().flush()?;
            loop {
                thread::sleep(Duration::from_millis(50));
            }
        }
        _ => {}
    }
    io::stdout().write_all(&output)?;
    io::stdout().flush()
}
struct Worker {
    directory: tempfile::TempDir,
    backend: Arc<BundledWorker>,
    marker: PathBuf,
}
impl Worker {
    fn new(mode: &str, password: Option<&str>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(worker_name());
        fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        let marker = directory.path().join("protected-native-finished.json");
        fs::write(
            directory.path().join("protected-control.json"),
            serde_json::to_vec(&json!({"mode":mode,"marker":marker})).unwrap(),
        )
        .unwrap();
        let secret = password.map(|p| {
            Arc::new(SessionSecret::new(app::Zeroizing::new(p.as_bytes().to_vec())).unwrap())
        });
        let backend = BundledWorker::from_path_with_session_secret(path, secret).unwrap();
        Self {
            directory,
            backend,
            marker,
        }
    }
    fn cleanup(self) {
        let private = self.backend.excluded_paths();
        if self.marker.exists() {
            let marker: Value = serde_json::from_slice(&fs::read(&self.marker).unwrap()).unwrap();
            assert_eq!(marker["native_extraction_finished"], true);
            assert!(!Path::new(marker["request"].as_str().unwrap()).exists());
            assert!(!Path::new(marker["captured"].as_str().unwrap()).exists());
            #[cfg(target_os = "linux")]
            assert!(
                !Path::new("/proc")
                    .join(marker["pid"].as_u64().unwrap().to_string())
                    .exists(),
                "worker child survived cleanup"
            );
        }
        drop(self.backend);
        for path in private {
            assert!(
                !path.exists(),
                "private credential request directory leaked"
            );
        }
        drop(self.directory);
    }
}
fn invoke(
    case: &Value,
    worker: &Worker,
    context: &core::scan::ExecutionContext,
) -> io::Result<core::scan::ExtractionBatch> {
    let source = tempfile::tempdir()?;
    let path = source
        .path()
        .join(if case["parser"] == "container.archive" {
            "protected.zip"
        } else {
            "protected.docx"
        });
    let original = openssl::base64::decode_block(case["base64"].as_str().unwrap()).unwrap();
    fs::write(&path, &original)?;
    let root = ScanRoot::open(&path, SymlinkPolicy::Skip)?;
    let relative = core::scan::NativePath::from_path(Path::new(path.file_name().unwrap()));
    let mut evidence = root.open_file(&relative, SymlinkPolicy::Skip)?;
    let options = ScanOptions::default();
    let hashes = core::scan::hash_evidence(&mut evidence, &options.hash, || context.checkpoint())?;
    let result = worker
        .backend
        .extract(&evidence, &hashes, &options, context);
    assert_eq!(fs::read(path)?, original, "protected source changed");
    result
}
fn normal() -> usize {
    let data = corpus();
    let mut count = 0;
    for name in [
        "zip-zipcrypto-deflate",
        "zip-ae1-128-deflate",
        "zip-ae2-256-stored",
        "office-standard-128-docx",
        "office-agile-128-sha1-xlsx",
        "office-agile-256-sha512-pptx",
    ] {
        let case = data["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        let worker = Worker::new("normal", Some("Password1234_"));
        assert!(
            worker
                .backend
                .fingerprint()
                .contains("protected-input-session")
        );
        let result = invoke(case, &worker, &ScanControl::new().context(30000)).unwrap();
        assert!(
            result.records.iter().any(|r| r
                .observations
                .iter()
                .any(|o| o.tag.name.as_deref() == case["payload_key"].as_str())),
            "{name}: child did not publish verified plaintext"
        );
        assert!(!format!("{:?}", result.records).contains("Password1234_"));
        worker.cleanup();
        count += 1;
    }
    count
}
fn failures() -> usize {
    let data = corpus();
    let case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "zip-ae2-256-deflate")
        .unwrap();
    let mut count = 0;
    for mode in [
        "checksum",
        "truncated",
        "malformed",
        "wrong-engine",
        "wrong-id",
        "wrong-source",
        "stderr-secret",
        "oversized",
        "cancel",
        "timeout",
    ] {
        let worker = Worker::new(mode, Some("Password1234_"));
        let control = ScanControl::new();
        let context = control.context(if mode == "timeout" { 500 } else { 10000 });
        let guard = if mode == "cancel" {
            let signal = control.clone();
            let marker = worker.marker.clone();
            Some(thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !marker.exists() {
                    assert!(
                        Instant::now() < deadline,
                        "worker never finished native decryption"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                signal.cancel();
            }))
        } else {
            None
        };
        if mode == "timeout" {
            thread::sleep(Duration::from_millis(150));
        }
        let started = Instant::now();
        let error = invoke(case, &worker, &context)
            .err()
            .expect("bad protected worker response accepted");
        if let Some(guard) = guard {
            guard.join().unwrap();
        }
        assert!(
            !error.to_string().contains("Password1234_"),
            "child stderr leaked secret"
        );
        if mode == "cancel" {
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        }
        if mode == "timeout" {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(
                started.elapsed() < Duration::from_millis(700),
                "parent deadline restarted"
            );
        }
        assert!(
            worker.marker.exists(),
            "{mode}: fault happened before actual protected-input extraction"
        );
        worker.cleanup();
        count += 1;
    }
    count
}
fn run() -> io::Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|a| a == "--protocol=1") {
        return child(Path::new(&args[1]));
    }
    let positive = normal();
    let failures = failures();
    println!(
        "{}",
        json!({"schema":"metaxtract.protected-worker-conformance.v1","actual_decrypted_inputs":positive,"post_native_failures":failures,"anonymous_pipe_only":true,"request_argv_env_secret_free":true,"source_preserved":true,"worker_reaped_and_private_files_removed":true,"stderr_secrets_suppressed":true,"deadline_not_restarted":true})
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
