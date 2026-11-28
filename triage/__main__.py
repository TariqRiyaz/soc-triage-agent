"""Command line: python -m triage "Alert: ..." [--llm mock|ollama] [--model NAME] [--auto-deny]"""
import argparse
import json

from .agent import deny_all, run_agent
from .llm import make_llm


def ask_human(tool_name, arguments):
    answer = input(f"\n  APPROVAL NEEDED: {tool_name}({arguments})  approve? [y/N] ")
    return answer.strip().lower() == "y"


def main():
    p = argparse.ArgumentParser(description="Triage a security alert with an agent.")
    p.add_argument("alert")
    p.add_argument("--llm", default="mock", choices=["mock", "ollama"])
    p.add_argument("--model", default=None, help="Ollama model name, e.g. llama3.1:8b")
    p.add_argument("--auto-deny", action="store_true", help="Deny all risky actions without asking")
    args = p.parse_args()

    result = run_agent(args.alert, make_llm(args.llm, args.model),
                       approve=deny_all if args.auto_deny else ask_human)

    print("\nTrace:")
    for m in result.transcript[1:]:
        if m["role"] == "assistant" and m.get("tool_calls"):
            for c in m["tool_calls"]:
                print(f"  -> {c['name']}({c['arguments']})")
        elif m["role"] == "tool":
            print(f"  <- {m['content'][:110]}")
    print(f"\nSteps: {result.steps}")
    if result.error:
        print(f"Error: {result.error}")
    else:
        print(json.dumps(result.verdict, indent=2))


if __name__ == "__main__":
    main()
