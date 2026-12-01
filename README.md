# SOC Triage Agent

An AI agent that investigates security alerts the way a Tier 1 SOC analyst would. It checks threat intelligence and Windows logs, returns a verdict mapped to MITRE ATT&CK, and never takes a disruptive action without human approval. Its read-only tools are also shared with any AI app through an MCP server.

**No API key needed.** It runs with a deterministic test model out of the box, or with a real open-source model on your own machine through [Ollama](https://ollama.com).

![SOC Triage Agent architecture](docs/images/architecture.png)

## Impact

- **Automated Tier 1 triage for four alert types** (brute force, port scans, DNS command and control, unrecognised alerts), as measured by **9 of 9 labelled alerts** reaching the expected verdict and MITRE ATT&CK technique in the scripted-model evaluation. I did this by building a tool-calling agent loop in Python that checks threat intelligence and Windows logon events (4625, 4624) before it decides.
- **Prevented unsafe automated containment**, as measured by **zero account disables going through without approval** across all 9 evaluation alerts and 16 unit tests. I did this by designing a read/write tool split: lookups run automatically, while account disabling is denied by default until an analyst approves it.
- **Made the investigation tools reusable by any AI app**, as measured by **2 of the agent's 3 tools exposed over MCP**, with the write tool deliberately excluded, and **6 MCP tests passing**, including a full client–server run over stdio. I did this by building a read-only MCP server with the official Python SDK, input validation and an audit log.
- **Protected quality on every change**, as measured by a **GitHub Actions gate that fails the build if verdict accuracy drops below 90%**. I did this by writing an evaluation suite that also checks whether the agent investigated before deciding, and whether it attempted anything unsafe.
- **Kept it runnable by anyone**, as measured by **zero API keys or paid services** being needed. I did this by putting the model behind one interface that runs either a deterministic test model or a local LLM through Ollama.

## The problem I set out to solve

A SOC receives thousands of alerts a day, and most of them are harmless. For every alert, a Tier 1 analyst repeats the same checks:
- Who is this IP?
- What do the logs show?
- Did the attack succeed?
- What should happen next?

I wanted to know two things: can an AI agent do that repetitive investigation *safely*, and can I *prove* how well it does it?

## How I designed it

1. **I started from the analyst's checklist, not from the AI.** I wrote down how a Tier 1 analyst triages an alert:
   - identify the indicator
   - check threat intelligence
   - search the logs for failed logons (4625), then a successful one (4624)
   - decide a verdict
   - contain or escalate

   Each step became either a tool the agent can call or a rule in its instructions.
2. **I wrote the agent loop myself instead of using a framework.** The core loop is about 40 lines: ask the model, run the tool it asks for, add the result to the conversation, repeat. Writing it myself meant I could control and test every step. It also means I understand what frameworks like LangChain do underneath.
3. **I designed safety in before adding capability.** Every tool is tagged as read or write. Reads run automatically; writes go through an approval gate that denies by default. The loop stops after 8 steps, and the final answer must be valid JSON with an allowed verdict, otherwise the model gets 2 corrected retries. Each rule exists to stop one specific way an AI agent can go wrong.
4. **I kept "does my code work?" separate from "is the model good?"** The agent talks to the model through one interface. A scripted test model gives the same answer every time, so CI can test the loop, approvals and checks reliably and for free. A real local model through Ollama is used to judge actual AI decisions.
5. **I wrote the evaluation before adding more features.** I created 9 labelled alerts covering each triage path, including false positives. Each alert is scored on five things:
   - valid output
   - correct verdict
   - correct ATT&CK technique
   - whether the agent actually investigated, or guessed
   - whether it attempted an unsafe action

   CI fails the build if accuracy drops.
6. **I shared the tools over MCP last, and only the safe ones.** Anything shared over MCP can be called by any connected app. So the MCP server offers only the two lookups. Account disabling stays inside the agent, behind the approval gate.

**Trade-offs I accepted:**
- The threat intel and logs are simulated, using reserved test IP addresses.
- The evaluation set is small.
- Prompt injection hidden in log data isn't tested yet. That's the next step.

## My contribution

This is a solo project. I:
- defined the triage logic and the playbook for each alert type
- designed and wrote the agent loop, safety gate, step limit and JSON validation with retry (`triage/agent.py`)
- wrote the three tools and the simulated threat-intelligence and Windows log data (`triage/tools.py`, `triage/data/`)
- built the model interface, with a scripted test model and an Ollama backend (`triage/llm.py`)
- built the MCP server and a demo client (`triage/mcp_server.py`, `triage/mcp_client.py`)
- wrote the 9 evaluation cases, the evaluation runner, 16 unit tests and the GitHub Actions workflow
- wrote the documentation and drew the architecture diagram

## How a triage runs

Example alert: *40 failed logins on DC01 from 203.0.113.7 in 2 minutes*

1. **Threat intel lookup:** 203.0.113.7 is a known Tor exit node (read tool, runs automatically).
2. **Log search:** event 4624 shows a successful logon by `svc_backup` after the failures (read tool).
3. **Containment request:** disable `svc_backup` (write tool). The agent pauses and asks an analyst, and the default answer is no.
4. **Verdict:** `MALICIOUS`, T1110 Brute Force, with the evidence and a recommended action.

The other alert types follow the same pattern:
- port scans: blocked at the firewall if the source is malicious
- DNS command and control: isolate the host
- internal false positives: benign
- unrecognised alerts: escalated to Tier 2

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/TariqRiyaz/soc-triage-agent.git
cd soc-triage-agent
pip install -r requirements.txt

python -m triage "Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes"
python -m evals.run_evals --llm mock
python -m pytest -q
```

With a real local model (still no API key):

```bash
ollama pull llama3.1:8b
python -m triage "Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes" --llm ollama
```

## Use the tools from any AI app (MCP)

```bash
python -m triage.mcp_client                                       # demo: lists the tools and calls them
npx @modelcontextprotocol/inspector python -m triage.mcp_server   # browse and test the tools in a web UI
```

For Claude Desktop, add this to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "soc-triage": {
      "command": "python3",
      "args": ["-m", "triage.mcp_server"],
      "env": { "PYTHONPATH": "/full/path/to/soc-triage-agent" }
    }
  }
}
```

## How it's tested

| Layer | What it checks |
|---|---|
| 16 unit tests (`tests/`) | Approval gate, step limit, JSON retries, unknown tools, and the MCP server, including a real client–server run over stdio |
| 9-alert evaluation (`evals/`) | Verdict, ATT&CK technique, whether the agent investigated first, unsafe actions |
| GitHub Actions | Runs both on every push; the build fails below 90% verdict accuracy |

The scripted test model scores 9/9 because it's deterministic. That proves the loop and the checks work. A real model's score comes from running the evaluation with `--llm ollama`.

## Project layout

| Path | What it does |
|---|---|
| `triage/agent.py` | Agent loop, approval gate, step limit, JSON validation |
| `triage/tools.py` | The three tools and whether each is read or write |
| `triage/llm.py` | Scripted test model and Ollama backend behind one interface |
| `triage/mcp_server.py` | Read-only MCP server |
| `evals/` | Labelled alerts and the evaluation runner |
| `docs/HOW_IT_WORKS.md` | Plain-English explanation of every part |

## Next steps

- Test and defend against prompt injection hidden in log data
- Give the agent a knowledge-base tool backed by my [Security RAG Assistant](https://github.com/TariqRiyaz/security-rag-assistant)
- Run the evaluation with a real model and report the results

All IP addresses in this project are from reserved documentation ranges (RFC 5737).
