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
mod cli_map_ops;
pub mod cli_ops;
mod cli_preflight;
mod cli_remember;
mod cli_sub_args;
mod cli_telemetry;
mod cli_ticket;
mod cli_values;
mod cmdlog;
pub mod mcp;
mod mcp_protocol;
pub mod mcp_schemas;
