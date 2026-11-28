# SOC Triage Agent

[![CI](https://github.com/TariqRiyaz/soc-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/TariqRiyaz/soc-triage-agent/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

An open-source **Python cybersecurity and SOC automation** project that triages security alerts like a Tier 1 SOC analyst. It performs threat intelligence lookups, searches simulated Windows security logs, classifies alerts as **BENIGN**, **SUSPICIOUS**, or **MALICIOUS**, maps findings to **MITRE ATT&CK**, and recommends a response. Risky actions such as disabling an account **require human approval**.

It comes with an **evaluation harness** that scores the agent against labelled alerts, and a **CI pipeline** that fails the build if accuracy drops.

**No API key needed.** It runs with a deterministic mock model out of the box, or with a real open-source model running locally through [Ollama](https://ollama.com).

## Project highlights

- **Agentic security workflow:** a bounded think → act → observe loop with conversation memory, tool calling, structured JSON output, and retry handling.
- **Human-in-the-loop safety:** read-only tools run automatically; write tools are stopped at an approval gate and denied by default.
- **SOC investigation logic:** threat intelligence, Windows event IDs 4624/4625, brute-force detection, DNS analysis, port-scan triage, and MITRE ATT&CK technique mapping.
- **Evaluation-driven development:** 9 labelled alert cases score validity, verdict accuracy, ATT&CK technique, required tools, and safety behaviour.
- **Provider abstraction:** deterministic `MockLLM` for tests/CI and a local `OllamaLLM` backend through one `chat(system, messages, tools)` interface.

## Skills and technologies

Python · cybersecurity · security operations center (SOC) · SIEM alert triage · incident response · threat intelligence · Windows security logs · MITRE ATT&CK · LLM agents · tool calling · structured outputs · human-in-the-loop approvals · prompt-injection awareness · evaluation harnesses · pytest · GitHub Actions · CI/CD · Ollama

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/TariqRiyaz/soc-triage-agent.git
cd soc-triage-agent
python -m pip install -e ".[dev]"

# Triage one alert (mock model, no install needed)
python -m triage "Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes"

# Run the evals
python -m evals.run_evals --llm mock

# Run the unit tests
python -m pytest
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

## Installation and CLI

The project is packaged with `pyproject.toml`, so the command-line interface can also be installed as `soc-triage`:

```bash
python -m pip install -e ".[dev]"
python -m triage "Alert: 40 failed logins on DC01 from 203.0.113.7 in 2 minutes" --auto-deny
```

The package also exposes a `soc-triage` console script when your Python Scripts directory is on `PATH`. Use `--auto-deny` for non-interactive runs such as CI. Without it, the CLI prompts a human before a simulated write action.

## How it works

<p align="center">
  <img src="docs/images/soc-triage-agent-architecture.jpg" alt="SOC Triage Agent architecture diagram" width="1400">
</p>

<p align="center"><em>From alert intake to a human-approved, evidence-backed verdict.</em></p>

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

This is a portfolio and educational project, not a production-ready security control. Production integrations would need authentication, authorization, audit logging, input validation, rate limiting, secret management, and deployment-specific approval controls.

## Contributing and security

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and the [Code of Conduct](CODE_OF_CONDUCT.md). This project is released under the [MIT License](LICENSE).

## Roadmap

- [ ] LLM-as-judge scoring of the evidence and reasoning
- [ ] Prompt-injection test cases hidden in log data, plus defences and an attack-success-rate metric
- [ ] Retrieval over MITRE ATT&CK descriptions
