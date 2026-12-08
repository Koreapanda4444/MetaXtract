use base64::Engine;
use metaxtract_native::{
    BoundedInput, InputLimits, NativeErrorCode, ParserLimits, extract_parser_authenticated,
};
use metaxtract_schema::RawValue;

fn corpus() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../conformance/corpus/protected-input-samples.json"
    ))
    .unwrap()
}
fn bytes(case: &serde_json::Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(case["base64"].as_str().unwrap())
        .unwrap()
}
fn sha256(value: &[u8]) -> String {
    openssl::sha::sha256(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn run(case: &serde_json::Value, password: Option<&[u8]>) -> metaxtract_native::ExtractionResult {
    let input = BoundedInput::from_bytes(bytes(case), InputLimits::default()).unwrap();
    extract_parser_authenticated(
        &input,
        case["parser"].as_str().unwrap(),
        ParserLimits::default(),
        password,
    )
    .unwrap()
}

#[test]
fn supported_zip_and_office_combinations_verify_before_publishing_payloads() {
    for case in corpus()["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert_eq!(sha256(&bytes(case)), case["sha256"].as_str().unwrap());
        let result = run(case, Some(case["password"].as_str().unwrap().as_bytes()));
        assert!(
            result.error.is_none(),
            "{name}: {:?}; {:?}",
            result.error,
            result
                .observations
                .iter()
                .filter(|value| value.namespace.starts_with("diagnostic."))
                .collect::<Vec<_>>()
        );
        let payload = result
            .observations
            .iter()
            .find(|value| value.key == case["payload_key"].as_str().unwrap())
            .unwrap_or_else(|| panic!("{name}: verified payload missing"));
        let RawValue::Bytes(data) = &payload.value else {
            panic!("{name}: decoded payload has wrong type")
        };
        assert_eq!(data.len() as u64, case["payload_size"].as_u64().unwrap());
        assert_eq!(sha256(data), case["payload_sha256"].as_str().unwrap());
        assert!(
            payload.source_range.is_none(),
            "{name}: fabricated plaintext range"
        );
        assert!(!format!("{:?}", result.observations).contains("wrong-protected-secret"));
    }
}

#[test]
fn absence_wrong_password_and_truncation_do_not_publish_decrypted_members() {
    for case in corpus()["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        for password in [None, Some(b"wrong-protected-secret".as_slice())] {
            let result = run(case, password);
            assert!(
                result.error.is_some(),
                "{name}: protected input unexpectedly complete"
            );
            assert!(
                !result
                    .observations
                    .iter()
                    .any(|value| value.key == case["payload_key"].as_str().unwrap()),
                "{name}: payload published before password/integrity verification"
            );
            assert!(!format!("{:?}", result.observations).contains("wrong-protected-secret"));
        }
        let mut damaged = bytes(case);
        damaged.truncate(damaged.len() / 2);
        let input = BoundedInput::from_bytes(damaged, InputLimits::default()).unwrap();
        let result = extract_parser_authenticated(
            &input,
            case["parser"].as_str().unwrap(),
            ParserLimits::default(),
            Some(case["password"].as_str().unwrap().as_bytes()),
        )
        .unwrap();
        assert!(result.error.is_some(), "{name}: truncated input complete");
        assert!(
            !result
                .observations
                .iter()
                .any(|value| value.key == case["payload_key"].as_str().unwrap()),
            "{name}: truncated plaintext published"
        );
    }
}

#[test]
fn bounded_deadlines_and_memory_apply_to_kdf_decryption_and_validation() {
    let corpus = corpus();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "upstream-example_password.xlsx")
        .unwrap();
    for limits in [
        ParserLimits {
            max_wall_time_ms: 1,
            ..ParserLimits::default()
        },
        ParserLimits {
            max_allocation_bytes: 1024,
            ..ParserLimits::default()
        },
        ParserLimits {
            max_member_bytes: 128,
            ..ParserLimits::default()
        },
    ] {
        let input = BoundedInput::from_bytes(bytes(case), InputLimits::default()).unwrap();
        let result =
            extract_parser_authenticated(&input, "document.ole", limits, Some(b"Password1234_"))
                .unwrap();
        let error = result.error.expect("forced budget should stop the parser");
        assert!(matches!(
            error.code,
            NativeErrorCode::DeadlineExceeded
                | NativeErrorCode::AllocationBudgetExceeded
                | NativeErrorCode::AllocationFailure
                | NativeErrorCode::MemberSizeExceeded
        ));
        assert!(
            !result
                .observations
                .iter()
                .any(|value| value.key == "decrypted_package_payload")
        );
    }
}

fn little32(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes.try_into().unwrap()) as usize
}

#[test]
fn aes_authentication_agile_integrity_and_standard_checks_reject_tampering() {
    for case in corpus()["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut damaged = bytes(case);
        if case["parser"] == "container.archive" {
            // Central directory remains valid: change the per-member encrypted
            // data/authentication, rather than relying on a broken ZIP header.
            let name_length = u16::from_le_bytes(damaged[26..28].try_into().unwrap()) as usize;
            let extra_length = u16::from_le_bytes(damaged[28..30].try_into().unwrap()) as usize;
            let payload_length = little32(&damaged[18..22]);
            damaged[30 + name_length + extra_length + payload_length - 1] ^= 1;
        } else {
            let name_utf16: Vec<u8> = "EncryptedPackage\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            assert_eq!(
                u16::from_le_bytes(damaged[30..32].try_into().unwrap()),
                9,
                "fixture uses CFB v3 sectors"
            );
            let next_sector = |sector: usize| {
                let fat = little32(&damaged[76 + (sector / 128) * 4..80 + (sector / 128) * 4]);
                let index = (fat + 1) * 512 + (sector % 128) * 4;
                little32(&damaged[index..index + 4])
            };
            let directory_start = little32(&damaged[48..52]);
            let mut directory_sector = directory_start;
            let mut directory_records = Vec::new();
            while directory_sector != 0xffff_fffe {
                assert!(directory_records.len() <= damaged.len() / 128);
                directory_records.extend(
                    ((directory_sector + 1) * 512..(directory_sector + 2) * 512).step_by(128),
                );
                directory_sector = next_sector(directory_sector);
            }
            let directory = directory_records
                .iter()
                .copied()
                .find(|&offset| damaged[offset..].starts_with(&name_utf16))
                .unwrap();
            assert_eq!(damaged[directory + 66], 2, "{name}: fixture stream kind");
            let sector = little32(&damaged[directory + 116..directory + 120]);
            let size = u64::from_le_bytes(
                damaged[directory + 120..directory + 128]
                    .try_into()
                    .unwrap(),
            );
            if size >= 4096 {
                damaged[(sector + 1) * 512 + 16] ^= 1;
            } else {
                // The unchanged Standard DOCX reference uses a mini stream.
                // Use the active directory chain. This unchanged reference file
                // retains an obsolete zero-length Root Entry in a freed sector.
                let root = (directory_start + 1) * 512;
                assert_eq!(damaged[root + 66], 5);
                let mut regular_sector = little32(&damaged[root + 116..root + 120]);
                let mut offset = sector * 64 + 16;
                while offset >= 512 {
                    let fat = little32(
                        &damaged[76 + (regular_sector / 128) * 4..80 + (regular_sector / 128) * 4],
                    );
                    let index = (fat + 1) * 512 + (regular_sector % 128) * 4;
                    regular_sector = little32(&damaged[index..index + 4]);
                    offset -= 512;
                }
                damaged[(regular_sector + 1) * 512 + offset] ^= 1;
            }
        }
        let input = BoundedInput::from_bytes(damaged, InputLimits::default()).unwrap();
        let result = extract_parser_authenticated(
            &input,
            case["parser"].as_str().unwrap(),
            ParserLimits::default(),
            Some(case["password"].as_str().unwrap().as_bytes()),
        )
        .unwrap();
        assert!(result.error.is_some(), "{name}: tampered data complete");
        assert!(
            !result
                .observations
                .iter()
                .any(|value| value.key == case["payload_key"].as_str().unwrap()),
            "{name}: tampered internal data published"
        );
    }
}

#[test]
fn declared_kdf_work_ceiling_is_distinct_from_unsupported_crypto() {
    for case in corpus()["failure_cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["error"] == "CryptoWorkLimitExceeded")
    {
        let result = run(case, Some(case["password"].as_str().unwrap().as_bytes()));
        assert_eq!(
            result
                .error
                .expect("excessive KDF must be refused before iteration")
                .code,
            NativeErrorCode::CryptoWorkLimitExceeded,
            "{}",
            case["name"]
        );
        assert!(
            !result
                .observations
                .iter()
                .any(|value| value.key == "decrypted_package_payload")
        );
    }
}

#[test]
fn standard_office_checks_crc_of_opaque_non_metadata_members() {
    for case in corpus()["failure_cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["error"] == "MalformedData")
    {
        let result = run(case, Some(case["password"].as_str().unwrap().as_bytes()));
        assert_eq!(
            result
                .error
                .expect("corrupt opaque inner part accepted")
                .code,
            NativeErrorCode::MalformedData
        );
        assert!(
            !result
                .observations
                .iter()
                .any(|o| o.key == "decrypted_package_payload")
        );
    }
}

#[test]
fn native_recursive_compounds_do_not_inherit_the_selected_source_secret() {
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../conformance/corpus/protected-nested-cfb-samples.json"
    ))
    .unwrap();
    for case in corpus["cases"].as_array().unwrap() {
        let password = case["password"].as_str().unwrap().as_bytes();
        for credential in [None, Some(password)] {
            let result = run(case, credential);
            assert_eq!(
                result.error.unwrap().code,
                NativeErrorCode::UnsupportedParser,
                "{}",
                case["name"]
            );
            let required = result
                .observations
                .iter()
                .filter(|value| value.key == "password_required")
                .collect::<Vec<_>>();
            assert_eq!(
                required.len(),
                case["expected_flags"].as_u64().unwrap() as usize
            );
            assert!(
                required
                    .iter()
                    .all(|value| value.value == RawValue::Unsigned(1) && value.stream_id.is_some())
            );
            assert!(
                !result
                    .observations
                    .iter()
                    .any(|value| value.key == "decrypted_package_payload"
                        || value.key == "decryption_verification")
            );
        }
        // The same inner ciphertext is supported when explicitly selected as
        // its own input with a fresh scoped credential.
        let inner = base64::engine::general_purpose::STANDARD
            .decode(case["inner_base64"].as_str().unwrap())
            .unwrap();
        let input = BoundedInput::from_bytes(inner, InputLimits::default()).unwrap();
        let selected = extract_parser_authenticated(
            &input,
            "document.ole",
            ParserLimits::default(),
            Some(password),
        )
        .unwrap();
        assert!(selected.error.is_none(), "{}", case["name"]);
        assert!(
            selected
                .observations
                .iter()
                .any(|value| value.key == "decrypted_package_payload")
        );
    }
}

#[test]
fn absent_office_credential_preserves_per_stream_password_required_observations() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../../conformance/corpus/native-ole.json")).unwrap();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "office-encrypted-package-in-ole")
        .unwrap();
    let result = run(case, None);
    assert_eq!(
        result.error.unwrap().code,
        NativeErrorCode::UnsupportedParser
    );
    let required = result
        .observations
        .iter()
        .filter(|value| value.key == "password_required")
        .collect::<Vec<_>>();
    assert_eq!(required.len(), 2);
    assert!(
        required
            .iter()
            .all(|value| value.value == RawValue::Unsigned(1) && value.stream_id.is_some())
    );
    assert_ne!(required[0].stream_id, required[1].stream_id);
}
