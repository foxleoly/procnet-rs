//! procnet 共享用户态逻辑：ASN API 查询、格式化、私网过滤。
//! Linux（eBPF 后端）与 macOS（nettop 后端）共用。

pub mod asn;
pub mod api;
pub mod command;
pub mod config;
pub mod daemon;
pub mod db;
pub mod fmt;
pub mod ipintel;
pub mod query;
pub mod spool;
pub mod update;

pub const VERSION: &str = match option_env!("PROCNET_RELEASE_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
