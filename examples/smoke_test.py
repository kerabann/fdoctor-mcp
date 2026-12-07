#!/usr/bin/env python3
"""Проверка развёрнутого fdoctor-mcp.

    python examples/smoke_test.py http://127.0.0.1:8000/mcp TEST-CARD 'пароль'

Требуется пакет mcp (он же тянет httpx2).
"""
from __future__ import annotations

import asyncio
import json
import sys

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main(url: str, card: str, password: str) -> int:
    headers = {"X-Fdoctor-Card-Number": card, "X-Fdoctor-Password": password}
    async with httpx2.AsyncClient(headers=headers, timeout=60.0) as http_client:
        async with streamable_http_client(url, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                print("tools:", [t.name for t in tools.tools])
                result = await session.call_tool("get_user_info", {})
                if result.is_error:
                    print("ERROR:", result.content[0].text)
                    return 1
                data = result.structured_content or json.loads(result.content[0].text)
                user = data.get("user", data)
                print(json.dumps(
                    {k: user.get(k) for k in
                     ("pid", "first_name", "last_name", "phone", "email", "balance", "programs")},
                    ensure_ascii=False, indent=2))
                return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3])))
