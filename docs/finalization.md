# Phase 9: final acceptance and distribution

[English](finalization.md) | [한국어](finalization_KR.md)

Phase 9 extends the existing 75-step implementation without replacing its history or redesigning features.

| Commit | Scope |
|---|---|
| 76 | Native GUI acceptance, rendered-frame evidence, sanitized copy, incremental rescan, monitor controls and update response validation |
| 77 | Advanced metadata regressions: C2PA asset tampering, PDF byte ranges/passwords, failed/selected sanitization and incremental policy boundaries |
| 78 | Reconcile English/Korean feature coverage and usage guides |
| 79 | Optional signing, explicit unsigned/unnotarized receipts, native installer upgrades, source/license/provenance and distribution checks |
| 80 | Prepare version 0.3.0 and validate the complete release candidate |
| 81 | Publish 0.3.0 only after final CI; verify remote assets, checksums, tag and downloads |

Windows x64 acceptance includes native installation, previous retained installer upgrade when available,
reinstallation and owned-file removal. All three hosted OS environments exercise real packages and the
native desktop workflows. Automated rendering/workflow checks do not establish manual usability,
accessibility or compatibility with every display, driver or OS version. The installation receipt records
whether an earlier package was available; a reinstall is not evidence of a cross-version upgrade.

C2PA, PDF signature integrity, content binding and certificate trust remain separate claims. Tests include
valid, damaged and bounded inputs. Sanitized copies retain content outside their documented removal scope.
Directory monitoring is polling-based and does not establish uninterrupted filesystem event coverage.
See [application workflows](application.md) and [extraction coverage](extraction.md) for exact limits.

Release preparation cannot publish. The exact versioned publish commit must receive complete successful CI;
its parent must be the validated preparation commit. Any intervening code change needs fresh CI and an
updated preparation baseline. Publication retains the existing successful-CI `workflow_run` trigger.
Signing credentials are optional; signing/notarization states must be reported from the actual build.
The publisher checks clean commit/version provenance, dependency locks, notices and corresponding sources,
uploads a draft, verifies downloaded bytes, then publishes and verifies again.
