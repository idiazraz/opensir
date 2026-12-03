//! Clean-room core types, catalogs, JieLi `.ufw`/`.fw` container decoder & re-keyer,
//! Nexus DLL firmware carver, JieLi GIP upgrade protocol, local patch manifest engine,
//! safety preflight, and multi-language strings for OpenSir.

pub mod catalog;
pub mod config;
pub mod i18n;
pub mod jieli;
pub mod models;
pub mod nexus;
pub mod patcher;
pub mod rescue;
pub mod safety;
pub mod ufw;
