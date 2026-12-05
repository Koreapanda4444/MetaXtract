//! Bounded, offline association entry point for the application layer.
//! File access and snapshots remain with Rust; format parsing remains native.
pub use metaxtract_native::{
    BoundedInput, C2paTrustPolicy, ParserLimits, inspect_c2pa_association,
};
