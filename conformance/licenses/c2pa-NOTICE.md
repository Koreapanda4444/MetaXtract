The C.jpg, CA.jpg, video1.mp4, c.mov and sample1.heif conformance inputs are unmodified fixtures from Adobe’s Content Authenticity Initiative C2PA Rust SDK.

Source: https://github.com/contentauth/c2pa-rs/tree/6b5b65343232de3cc50a1ca4254c4a27bfcafb26/sdk/tests/fixtures

Redistributed under the Apache License, Version 2.0 (the upstream Apache/MIT choice). The complete upstream Apache license is retained in c2pa-Apache-2.0.txt. Input SHA-256 and Git blob identities are recorded in native-c2pa.json and native-c2pa-expanded.json. No upstream executable is included in the runtime.

The expanded corpus also contains independent synthetic C2PA structures made by
generate_c2pa_expansion.py. They are project-generated regression data, with no
upstream media or implementation copied into the synthetic structures. Synthetic BMFF
payloads test C2PA carrier and hash handling, and are not playable-media examples.
Their test-only signing keys are generated in memory and are never distributed.
Included public anchor certificates apply only when explicitly selected in a test;
they are never production or default trust anchors.

video1.mp4 is a historical signed fixture. Its signatures, assertions and supported
local ingredient reference hashes can be assessed. Its broader BMFF exclusion
policy is intentionally reported as unsupported, rather than accepted as a safe
asset binding. c.mov and sample1.heif have no C2PA manifest and test that ordinary
media is not falsely reported as containing credentials.
