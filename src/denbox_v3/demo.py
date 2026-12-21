"""Inspect the gateway without starting services or contacting an owner daemon."""

import asyncio

from .gateway import build_mcp_server, handle_list_resources, handle_list_tools


async def main() -> None:
    server = build_mcp_server()
    tools = (await handle_list_tools(None, None)).tools
    resources = (await handle_list_resources(None, None)).resources
    print(f"{server.name}: {len(tools)} tools, {len(resources)} resources")
    for tool in tools:
        print(f"{tool.name}: {tool.description}")


if __name__ == "__main__":
    asyncio.run(main())
