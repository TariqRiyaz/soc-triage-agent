"""Demo MCP client that discovers and calls the read-only server tools."""
import asyncio
import sys

from mcp import Client, StdioServerParameters

SERVER = StdioServerParameters(command=sys.executable, args=["-m", "triage.mcp_server"])


def text_of(result):
    return " ".join(getattr(part, "text", "") for part in result.content)


async def main():
    async with Client(SERVER) as client:
        listed = await client.list_tools()
        print("Tools offered by the server:")
        for tool in listed.tools:
            print(f"  - {tool.name}: {tool.description.splitlines()[0]}")

        print("\nCalling threat_intel_lookup(203.0.113.7):")
        result = await client.call_tool("threat_intel_lookup", {"indicator": "203.0.113.7"})
        print(" ", text_of(result))

        print("\nCalling search_logs(203.0.113.7, 4624):")
        result = await client.call_tool("search_logs", {"ip": "203.0.113.7", "event_id": "4624"})
        print(" ", text_of(result))

        print("\nCalling threat_intel_lookup with bad input:")
        result = await client.call_tool("threat_intel_lookup", {"indicator": "rm -rf /"})
        print(f"  rejected: {text_of(result)}")


if __name__ == "__main__":
    asyncio.run(main())
