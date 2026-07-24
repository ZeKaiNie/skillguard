"""OpenAI 兼容接口调用；默认关闭，便于离线运行和单元测试。"""
import json

import httpx

from ..core.config import LLMSettings


async def generate_json(prompt: str, settings: LLMSettings) -> dict:
    if not settings.api_key:
        raise RuntimeError("未配置 LLM API key")
    url = settings.base_url.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {settings.api_key}"}
    body = {"model": settings.model, "messages": [{"role": "user", "content": prompt}], "temperature": 0}
    async with httpx.AsyncClient(timeout=120) as client:
        response = await client.post(url, headers=headers, json=body)
        response.raise_for_status()
    content = response.json()["choices"][0]["message"]["content"]
    content = content.strip().removeprefix("```json").removesuffix("```").strip()
    return json.loads(content)
