"""MCP server exposing the agent's read-only investigation tools.

The server deliberately excludes ``disable_account`` so an external MCP client
cannot bypass the agent's human-approval gate. It validates inputs and writes
audit logs to stderr because stdout carries the stdio MCP protocol messages.
"""
import ipaddress
import logging
import re
import sys

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import tools

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="%(asctime)s mcp-audit %(message)s")
log = logging.getLogger("soc-triage-mcp")

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
ALLOWED_EVENT_IDS = {"4624", "4625", "4672", "4688", "4720", "4740"}

server = MCPServer("soc-triage")


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@server.tool()
def threat_intel_lookup(indicator: str) -> dict:
    """Check whether an IP address or domain is known to be malicious."""
    indicator = indicator.strip()
    if not (_is_ip(indicator) or DOMAIN_RE.match(indicator)):
        raise ToolError("indicator must be an IP address or a domain name")
    log.info("threat_intel_lookup indicator=%s", indicator)
    return tools.threat_intel_lookup(indicator)


@server.tool()
def search_logs(ip: str, event_id: str) -> dict:
    """Search Windows security logs for an IP and approved event ID."""
    ip, event_id = ip.strip(), str(event_id).strip()
    if not _is_ip(ip):
        raise ToolError("ip must be a valid IP address")
    if event_id not in ALLOWED_EVENT_IDS:
        raise ToolError(f"event_id must be one of {sorted(ALLOWED_EVENT_IDS)}")
    log.info("search_logs ip=%s event_id=%s", ip, event_id)
    events = tools.search_logs(ip, event_id)
    return {"ip": ip, "event_id": event_id, "count": len(events), "events": events}


def main():
    server.run()


if __name__ == "__main__":
    main()
