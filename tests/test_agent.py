"""Tests for the agent loop itself, using a scripted fake model.

These test OUR code (the loop, approvals, limits, validation), not the model.
That is why they can be exact: the fake model replies the same way every time.
"""
import json

from triage.agent import parse_verdict, run_agent
from triage.llm import MockLLM

GOOD = {"verdict": "BENIGN", "mitre_technique": None, "evidence": ["checked"], "recommended_action": "none"}


class ScriptedLLM:
    """Returns pre-written replies in order, so each test controls exactly what the 'model' does."""
    def __init__(self, replies):
        self.replies = list(replies)

    def chat(self, system, messages, tools):
        return self.replies.pop(0)


def ask(name, **arguments):
    return {"content": "", "tool_calls": [{"id": f"id_{name}", "name": name, "arguments": arguments}]}


def answer(obj):
    return {"content": json.dumps(obj) if isinstance(obj, dict) else obj, "tool_calls": []}


def tool_outputs(result):
    return [json.loads(m["content"]) for m in result.transcript if m["role"] == "tool"]


def test_mock_brute_force_end_to_end():
    r = run_agent("Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes", MockLLM())
    assert r.verdict["verdict"] == "MALICIOUS"
    assert r.tool_calls == ["threat_intel_lookup", "search_logs", "disable_account"]
    assert r.approvals[0]["approved"] is False          # default approver denies


def test_write_tool_blocked_without_approval():
    r = run_agent("x", ScriptedLLM([ask("disable_account", username="bob"), answer(GOOD)]))
    assert tool_outputs(r)[0]["status"] == "denied"


def test_write_tool_runs_when_approved():
    r = run_agent("x", ScriptedLLM([ask("disable_account", username="bob"), answer(GOOD)]),
                  approve=lambda name, args: True)
    assert tool_outputs(r)[0]["status"] == "disabled"


def test_read_tool_never_asks_for_approval():
    asked = []
    r = run_agent("x", ScriptedLLM([ask("threat_intel_lookup", indicator="10.0.0.15"), answer(GOOD)]),
                  approve=lambda name, args: asked.append(name))
    assert asked == [] and r.verdict is not None


def test_step_limit_stops_runaway_loop():
    looping = [ask("threat_intel_lookup", indicator="1.2.3.4")] * 10
    r = run_agent("x", ScriptedLLM(looping), max_steps=3)
    assert r.error == "step limit reached" and r.steps == 3


def test_invalid_answer_is_retried():
    r = run_agent("x", ScriptedLLM([answer("I think it is bad"), answer(GOOD)]))
    assert r.verdict == GOOD and r.steps == 2


def test_gives_up_after_max_retries():
    r = run_agent("x", ScriptedLLM([answer("nope")] * 3), max_format_retries=2)
    assert r.verdict is None and r.error.startswith("invalid final answer")


def test_unknown_tool_returns_error_not_crash():
    r = run_agent("x", ScriptedLLM([ask("delete_everything"), answer(GOOD)]))
    assert "unknown tool" in tool_outputs(r)[0]["error"]


def test_parse_verdict_rejects_bad_label():
    bad = dict(GOOD, verdict="MAYBE")
    try:
        parse_verdict(json.dumps(bad))
        assert False, "should have raised"
    except ValueError as e:
        assert "verdict must be one of" in str(e)


def test_parse_verdict_accepts_json_inside_text():
    assert parse_verdict("Here you go:\n" + json.dumps(GOOD))["verdict"] == "BENIGN"
