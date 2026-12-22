#![forbid(unsafe_code)]

//! CocoPanel security engines. Everything here is platform-independent and
//! free of I/O so it can be unit-tested anywhere; the `coco-guard` daemon and
//! the root agent supply files, sockets and the clock.

pub mod engine;
pub mod gate;
pub mod logparse;
pub mod malware;
pub mod net;
pub mod nft;
pub mod pattern;
pub mod phpguard;
pub mod proxy;
pub mod waf;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
