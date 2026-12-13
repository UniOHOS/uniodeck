//! UnioDeck 13-tool lean Stdio JSON-RPC 2.0 MCP Server (`uniodeck-mcp`).
//!
//! Strictly vendor-neutral; delegates exclusively via `agent_token` to local `uniodeckd`.

pub mod rpc;
pub mod tools;

pub use rpc::{
    DEFAULT_HTTP_TIMEOUT_MS, MAX_HTTP_TIMEOUT_MS, MCP_PROTOCOL_VERSION, McpServer,
    TIMEOUT_SAFETY_MARGIN_MS, compute_request_timeout,
};
pub use tools::{
    MAX_MCP_INLINE_BYTES, MCP_TOOL_NAME_HARD_LIMIT, MCP_TOOL_NAME_SPEC_MAX, MCP_TOOL_PREFIX,
    McpToolDescriptor, TOOLS, ToolSpec, build_tool_descriptors, contains_base64_image,
    format_bounded_mcp_text, qualified_tool_name, strip_base64_images,
};
