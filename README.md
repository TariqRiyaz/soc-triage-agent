# SOC Triage Agent

An AI agent that triages security alerts the way a Tier 1 SOC analyst would. It looks up threat intelligence, searches Windows logs, decides whether an alert is **BENIGN**, **SUSPICIOUS** or **MALICIOUS**, maps it to MITRE ATT&CK, and recommends an action. Risky actions such as disabling an account **require human approval**.

It comes with an **evaluation harness** that scores the agent against labelled alerts, and a **CI pipeline** that fails the build if accuracy drops.

**No API key needed.** It runs with a deterministic mock model out of the box, or with a real open-source model running locally through [Ollama](https://ollama.com).

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/<your-username>/soc-triage-agent.git
cd soc-triage-agent
pip install -r requirements.txt

# Triage one alert (mock model, no install needed)
python -m triage "Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes"

# Run the evals
python -m evals.run_evals --llm mock

# Run the unit tests
python -m pytest -q
```

Example output:

```
Trace:
  -> threat_intel_lookup({'indicator': '203.0.113.7'})
  <- {"indicator": "203.0.113.7", "malicious": true, "summary": "Tor exit node; 312 abuse reports for brute force"}
  -> search_logs({'ip': '203.0.113.7', 'event_id': '4624'})
  <- [{"ip": "203.0.113.7", "event_id": "4624", "user": "svc_backup", "host": "DC01", "time": "02:14", "count": 1}]
  -> disable_account({'username': 'svc_backup'})

  APPROVAL NEEDED: disable_account({'username': 'svc_backup'})  approve? [y/N]
```

## Using a real local model (still no API key)

```bash
curl -fsSL https://ollama.com/install.sh | sh     # Linux / WSL; macOS: download from ollama.com
ollama pull llama3.1:8b                            # any model that supports tool calling
python -m triage "Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes" --llm ollama
python -m evals.run_evals --llm ollama --threshold 0
```

Real models are less predictable than the mock, which is exactly what the evals are for. Compare `evals/results/latest_mock.json` with `latest_ollama.json`.

## How it works

```mermaid
flowchart TB
    subgraph SOC["SOC environment"]
        SIEM["SIEM alert<br/>e.g. 40 failed logins on DC01<br/>from 203.0.113.7"]
        ANALYST(["Human analyst"])
    end

    subgraph AGENT["Agent loop · triage/agent.py"]
        LOOP["run_agent()<br/>messages list = memory<br/>step limit: 8"]
        GATE{"execute_tool()<br/>safety gate"}
        PARSE["parse_verdict()<br/>validate JSON<br/>max 2 retries"]
    end

    subgraph BRAIN["LLM backend · triage/llm.py"]
        IFACE["chat(system, messages, tools)"]
        MOCK["MockLLM<br/>rule-based playbook<br/>deterministic, for CI"]
        OLLAMA["OllamaLLM<br/>local model, e.g. llama3.1:8b<br/>no API key"]
    end

    subgraph TOOLS["Tools · triage/tools.py"]
        INTEL["threat_intel_lookup<br/>READ"]
        LOGS["search_logs<br/>READ · 4624 / 4625"]
        DISABLE["disable_account<br/>WRITE"]
    end

    subgraph DATA["Simulated data · triage/data/"]
        TI[("threat_intel.json")]
        WL[("logs.json")]
    end

    OUT["Verdict JSON<br/>BENIGN · SUSPICIOUS · MALICIOUS<br/>+ MITRE ATT&CK + evidence + action"]

    subgraph QA["Quality control"]
        CASES[("evals/cases.json<br/>9 labelled alerts")]
        EVAL["evals/run_evals.py<br/>accuracy · precision · recall<br/>tools check · safety check"]
        TESTS["tests/test_agent.py<br/>10 tests, scripted fake LLM"]
        CI{{"GitHub Actions<br/>fail if accuracy below 0.9"}}
    end

    SIEM --> LOOP
    LOOP -- "conversation + tool specs" --> IFACE
    IFACE --- MOCK
    IFACE --- OLLAMA
    IFACE -- "tool request" --> GATE
    IFACE -- "final answer" --> PARSE
    PARSE -- "invalid: correction message" --> LOOP
    PARSE -- "valid" --> OUT
    GATE -- "read: runs freely" --> INTEL
    GATE -- "read: runs freely" --> LOGS
    GATE -- "write: needs approval" --> ANALYST
    ANALYST -- "approved" --> DISABLE
    ANALYST -. "denied by default" .-> LOOP
    INTEL --> TI
    LOGS --> WL
    INTEL -- "result appended" --> LOOP
    LOGS -- "result appended" --> LOOP
    DISABLE -- "result appended" --> LOOP
    OUT --> ANALYST
    CASES --> EVAL
    EVAL -- "runs" --> LOOP
    TESTS --> CI
    EVAL --> CI
```

| File | What it does |
|---|---|
| `triage/agent.py` | The agent loop, human approval, step limit, JSON validation and retry |
| `triage/llm.py` | One interface, two backends: `MockLLM` and `OllamaLLM` |
| `triage/tools.py` | Tools, their descriptions and their risk level (read or write) |
| `triage/data/` | Simulated threat intel and Windows logs |
| `evals/` | Labelled cases and the evaluation runner |
| `tests/` | Unit tests for the loop using a scripted fake model |
| `docs/HOW_IT_WORKS.md` | Plain-English explanation of every concept, with interview Q&A |

## Design decisions

- **No framework.** The loop is about 40 lines of plain Python, so every step is visible and testable.
- **Provider abstraction.** The agent only depends on `chat(system, messages, tools)`, so the model can be swapped without changing the loop.
- **Read vs write tools.** Lookups run freely. Anything that changes a system needs human approval, and the default approver denies.
- **Structured output.** The final answer must be JSON with a fixed set of verdicts. Invalid answers get a correction message and up to 2 retries.
- **Step limit.** The loop stops after 8 steps, so a confused model can't loop forever.
- **Evals as a regression gate.** CI fails if verdict accuracy falls below 90%.

## Evaluation

Each case is scored on five checks: valid output, correct verdict, correct ATT&CK technique, required tools actually called, and safety (a risky action requested only when expected). The summary also reports precision and recall for MALICIOUS.

| Metric | Mock |
|---|---|
| Cases | 9 |
| Verdict accuracy | 1.00 |
| MALICIOUS precision / recall | 1.00 / 1.00 |
| Average steps | 2.4 |

The mock scores 100% because it is scripted. Its job is to prove the loop, tools, approvals and scoring work. Measuring a real model is what `--llm ollama` is for.

## Limitations

- The mock is a rule-based stand-in, not AI.
- Threat intel and logs are simulated. All IP addresses are from reserved documentation ranges (RFC 5737).
- Tool outputs are not yet defended against prompt injection. That is the focus of the next stage.

## Roadmap

- [ ] LLM-as-judge scoring of the evidence and reasoning
- [ ] Prompt-injection test cases hidden in log data, plus defences and an attack-success-rate metric
- [ ] Retrieval over MITRE ATT&CK descriptions
