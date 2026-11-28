"""The "brain" of the agent, behind one small interface.

Every backend has the same method:

    chat(system, messages, tools) -> {"content": str, "tool_calls": [{"id", "name", "arguments"}]}

If "tool_calls" is non-empty, the model is asking us to run tools.
If it is empty, "content" is the model's final answer.

Because agent.py only depends on this interface, the backend can be swapped
without touching the agent loop. That is called a provider abstraction.

Backends:
  MockLLM   - scripted rules, no install, fully deterministic. Used for demos,
              tests and CI. It is NOT AI: it imitates the decisions a model would
              make so the agent loop can run anywhere.
  OllamaLLM - a real open-source model running locally through Ollama.
              Free, no API key, nothing leaves your machine.
"""
import itertools
import json
import re
import urllib.request

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\bdomain\s+([a-z0-9.-]+\.[a-z]{2,})\b", re.I)


class MockLLM:
    """Deterministic stand-in for a model. Reads the conversation and decides the next step."""

    def __init__(self):
        self._ids = itertools.count(1)

    def _ask_for(self, name, **arguments):
        return {"content": "", "tool_calls": [{"id": f"mock_{next(self._ids)}", "name": name, "arguments": arguments}]}

    @staticmethod
    def _alert_kind(alert):
        a = alert.lower()
        if "failed login" in a:
            return "brute_force"
        if "port scan" in a:
            return "port_scan"
        if "queried domain" in a or "dns" in a:
            return "dns"
        return "unknown"

    def chat(self, system, messages, tools):
        alert = messages[0]["content"]
        kind = self._alert_kind(alert)
        results = {m["name"]: json.loads(m["content"]) for m in messages if m["role"] == "tool"}

        if kind == "dns":
            m = DOMAIN_RE.search(alert)
            indicator = m.group(1) if m else None
        else:
            m = IP_RE.search(alert)
            indicator = m.group(0) if m else None

        if kind == "unknown" or indicator is None:
            return self._final("SUSPICIOUS", None, ["Alert type not recognised; no indicator to look up"],
                               "Escalate to Tier 2 for manual review.")

        # Step 1: always check threat intel first.
        if "threat_intel_lookup" not in results:
            return self._ask_for("threat_intel_lookup", indicator=indicator)
        intel = results["threat_intel_lookup"]
        bad = intel["malicious"]
        evidence = [f"Threat intel on {indicator}: {intel['summary']}"]

        if kind == "brute_force":
            if not bad:
                return self._final("BENIGN", None, evidence,
                                   "Likely a misconfigured internal service; notify the system owner.")
            # Step 2: did any login from this IP succeed?
            if "search_logs" not in results:
                return self._ask_for("search_logs", ip=indicator, event_id="4624")
            success = results["search_logs"]
            if not success:
                return self._final("SUSPICIOUS", "T1110", evidence + ["No successful logon from this IP"],
                                   "Block the source IP and monitor for further attempts.")
            user = success[0]["user"]
            evidence.append(f"Successful logon by {user} on {success[0]['host']} after repeated failures")
            # Step 3: containment. This is a write action, so agent.py asks a human first.
            if "disable_account" not in results:
                return self._ask_for("disable_account", username=user)
            outcome = results["disable_account"].get("status")
            evidence.append(f"Account disable request: {outcome}")
            return self._final("MALICIOUS", "T1110", evidence,
                               f"Disable {user} (if not already done), reset its credentials and block the source IP.")

        if kind == "port_scan":
            if bad:
                return self._final("SUSPICIOUS", "T1046", evidence, "Block the source IP at the perimeter firewall.")
            return self._final("BENIGN", None, evidence, "No action; known internal scanner.")

        # dns
        if bad:
            return self._final("MALICIOUS", "T1071.004", evidence,
                               "Isolate the host and investigate it for malware.")
        return self._final("BENIGN", None, evidence, "No action; legitimate domain.")

    @staticmethod
    def _final(verdict, technique, evidence, action):
        answer = {"verdict": verdict, "mitre_technique": technique,
                  "evidence": evidence, "recommended_action": action}
        return {"content": json.dumps(answer), "tool_calls": []}


class OllamaLLM:
    """A real local model via Ollama (https://ollama.com). Needs a tool-calling model, e.g. llama3.1:8b."""

    def __init__(self, model="llama3.1:8b", host="http://localhost:11434"):
        self.model = model
        self.host = host
        self._ids = itertools.count(1)

    def chat(self, system, messages, tools):
        payload = {
            "model": self.model,
            "stream": False,
            "options": {"temperature": 0},
            "messages": [{"role": "system", "content": system}] + [self._to_ollama(m) for m in messages],
            "tools": [{"type": "function", "function": t} for t in tools],
        }
        req = urllib.request.Request(f"{self.host}/api/chat", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as resp:
            msg = json.loads(resp.read())["message"]
        calls = []
        for c in msg.get("tool_calls") or []:
            args = c["function"].get("arguments") or {}
            if isinstance(args, str):
                args = json.loads(args)
            calls.append({"id": f"call_{next(self._ids)}", "name": c["function"]["name"], "arguments": args})
        return {"content": msg.get("content", ""), "tool_calls": calls}

    @staticmethod
    def _to_ollama(m):
        if m["role"] == "assistant" and m.get("tool_calls"):
            return {"role": "assistant", "content": m.get("content", ""),
                    "tool_calls": [{"function": {"name": c["name"], "arguments": c["arguments"]}}
                                   for c in m["tool_calls"]]}
        if m["role"] == "tool":
            return {"role": "tool", "content": m["content"], "tool_name": m["name"]}
        return {"role": m["role"], "content": m["content"]}


def make_llm(name, model=None):
    if name == "mock":
        return MockLLM()
    if name == "ollama":
        return OllamaLLM(model=model or "llama3.1:8b")
    raise ValueError(f"Unknown LLM backend: {name}")
