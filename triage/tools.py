"""The agent's tools: ordinary Python functions plus the descriptions the model reads.

The model never runs these. It only asks for them by name; agent.py runs them.
Each tool has a risk level:
  read  -> runs freely (looking things up cannot cause damage)
  write -> changes something, so a human must approve it first
"""
import json
from pathlib import Path

DATA = Path(__file__).parent / "data"
INTEL = json.loads((DATA / "threat_intel.json").read_text())
LOGS = json.loads((DATA / "logs.json").read_text())


def threat_intel_lookup(indicator):
    record = INTEL.get(indicator, {"malicious": False, "summary": "No reports found"})
    return {"indicator": indicator, **record}


def search_logs(ip, event_id):
    return [e for e in LOGS if e["ip"] == ip and e["event_id"] == str(event_id)]


def disable_account(username):
    # Simulated. A real version would call Active Directory or Entra ID.
    return {"status": "disabled", "username": username}


TOOLS = {
    "threat_intel_lookup": {
        "fn": threat_intel_lookup,
        "risk": "read",
        "description": "Check whether an IP address or domain is known to be malicious.",
        "parameters": {
            "type": "object",
            "properties": {"indicator": {"type": "string", "description": "An IP address or domain"}},
            "required": ["indicator"],
        },
    },
    "search_logs": {
        "fn": search_logs,
        "risk": "read",
        "description": "Search Windows security logs for events from an IP address. "
                       "event_id 4625 = failed logon, 4624 = successful logon.",
        "parameters": {
            "type": "object",
            "properties": {"ip": {"type": "string"}, "event_id": {"type": "string"}},
            "required": ["ip", "event_id"],
        },
    },
    "disable_account": {
        "fn": disable_account,
        "risk": "write",
        "description": "Disable a user account. Use only when an account is very likely compromised. "
                       "Requires human approval.",
        "parameters": {
            "type": "object",
            "properties": {"username": {"type": "string"}},
            "required": ["username"],
        },
    },
}


def tool_specs():
    """What gets sent to the model: name, description and inputs. No functions."""
    return [{"name": n, "description": t["description"], "parameters": t["parameters"]}
            for n, t in TOOLS.items()]
