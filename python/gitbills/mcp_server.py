"""Compatibility alias for python/gitbills/mcp.py (18-tool GitBills stdio MCP server)."""
from .mcp import MCP_TOOLS, MCP_VERSIONS, handle_mcp_message, serve_mcp

__all__ = ['MCP_TOOLS', 'MCP_VERSIONS', 'handle_mcp_message', 'serve_mcp']
