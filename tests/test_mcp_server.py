"""Tests for the MCP server and its stdio transport."""
import asyncio
import json
import sys

from mcp import Client, StdioServerParameters

from triage.mcp_server import server


def run(coro):
    return asyncio.run(coro)


def text_of(result):
    return " ".join(getattr(part, "text", "") for part in result.content)


async def _list_tool_names():
    async with Client(server) as client:
        return {tool.name for tool in (await client.list_tools()).tools}


async def _call(name, args):
    async with Client(server) as client:
        return await client.call_tool(name, args)


def test_server_offers_only_read_only_tools():
    names = run(_list_tool_names())
    assert names == {"threat_intel_lookup", "search_logs"}
    assert "disable_account" not in names


def test_threat_intel_lookup_over_mcp():
    result = run(_call("threat_intel_lookup", {"indicator": "203.0.113.7"}))
    data = json.loads(text_of(result))
    assert data["malicious"] is True and "Tor" in data["summary"]


def test_search_logs_finds_successful_logon():
    result = run(_call("search_logs", {"ip": "203.0.113.7", "event_id": "4624"}))
    data = json.loads(text_of(result))
    assert data["count"] == 1 and data["events"][0]["user"] == "svc_backup"


def test_invalid_indicator_is_rejected_with_clear_message():
    result = run(_call("threat_intel_lookup", {"indicator": "rm -rf /"}))
    assert result.is_error
    assert "IP address or a domain" in text_of(result)


def test_unknown_event_id_is_rejected():
    result = run(_call("search_logs", {"ip": "203.0.113.7", "event_id": "9999"}))
    assert result.is_error


def test_server_works_as_a_separate_process_over_stdio():
    params = StdioServerParameters(command=sys.executable, args=["-m", "triage.mcp_server"])

    async def call_server():
        async with Client(params) as client:
            return await client.call_tool("threat_intel_lookup", {"indicator": "10.0.0.15"})

    data = json.loads(text_of(run(call_server())))
    assert data["malicious"] is False
