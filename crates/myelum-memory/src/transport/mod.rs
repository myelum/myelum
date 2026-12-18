//! Thin CLI and stdio MCP (`2025-06-18`) transports decoding into `RequestV1`.

pub mod cli;
mod cli_admin;
mod cli_admin_ops;
mod cli_args;
mod cli_handoff;
mod cli_hints;
mod cli_init;
mod cli_io;
mod cli_map;
pub mod cli_ops;
mod cli_remember;
pub mod cli_sync;
pub mod mcp;
mod mcp_host;
mod mcp_host_args;
mod mcp_protocol;
#[cfg(target_os = "linux")]
mod mcp_reload;
#[cfg(target_os = "linux")]
mod mcp_reload_child;
#[cfg(target_os = "linux")]
mod mcp_reload_guard;
#[cfg(target_os = "linux")]
mod mcp_reload_proto;
pub mod mcp_roots;
pub mod mcp_schemas;
mod mcp_status;
mod mcp_uri;
