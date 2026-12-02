//! Cross-platform USB/HID scanning, GIP flasher backends, 2.4G wireless re-pair,
//! process conflict detection, and sanitized diagnostics export for OpenSir.

pub mod conflicts;
pub mod diagnostics;
pub mod gip;
pub mod repair;
#[cfg(target_os = "linux")]
pub mod rescue;
pub mod scanner;
pub mod win_jl_dll;
