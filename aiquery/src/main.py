from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import os
import json
import httpx

app = FastAPI(title="ChronoVector AI Query Service")

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama")
LLM_MODEL = os.getenv("LLM_MODEL", "llama3.2:3b")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")

TRANSLATION_SYSTEM_PROMPT = """
You are a query translator for the ChronoVector SIEM engine.
Convert natural language security queries into geometric query bounds.

The vector space has these dimensions:
  dim_0:  t_event (time range - ALWAYS specify this, use ISO8601 or relative)
  dim_5:  severity (0.0=debug, 0.2=info, 0.4=warn, 0.6=error, 0.8=critical)
  dim_6:  event_category (0.1=auth, 0.2=network, 0.3=file, 0.4=process, 0.5=system)
  dim_7:  event_subcategory (auth: 0.1=success, 0.2=failure, 0.3=logout)
  dim_8-11:  source IP octets (each octet/255.0)
  dim_12-15: destination IP octets
  dim_16: source_port (port/65535.0)
  dim_17: destination_port (port/65535.0)
  dim_23: result (0.0=success, 0.5=partial, 1.0=failure)
  dim_28: behavioral_delta (0.0=normal, 1.0=highly anomalous)
  dim_29: threat_proximity (0.0=clean, 1.0=known threat)

Output ONLY valid JSON with this structure:
{
  "time_start_iso": "2026-03-30T00:00:00Z",
  "time_end_iso": "2026-03-30T23:59:59Z",
  "bounds": [
    {"dim": 5, "min": 0.6, "max": 1.0},
    {"dim": 6, "min": 0.09, "max": 0.19}
  ],
  "description": "one line explanation of what this query captures",
  "estimated_selectivity": "high|medium|low"
}

Never output anything except the JSON object.
""".strip()


class QueryRequest(BaseModel):
    query: str
    max_results: int = 100


@app.post("/translate")
async def translate_query(request: QueryRequest):
    try:
        if LLM_PROVIDER == "ollama":
            return await translate_with_ollama(request.query)
        elif LLM_PROVIDER == "anthropic":
            return await translate_with_anthropic(request.query)
        else:
            raise HTTPException(status_code=400, detail=f"Unknown LLM provider: {LLM_PROVIDER}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


async def translate_with_ollama(query: str) -> Dict[str, Any]:
    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{OLLAMA_HOST}/api/generate",
            json={
                "model": LLM_MODEL,
                "prompt": f"{TRANSLATION_SYSTEM_PROMPT}\n\nQuery: {query}",
                "stream": False,
            },
            timeout=60.0,
        )
        result = response.json()
        try:
            return json.loads(result.get("response", "{}"))
        except json.JSONDecodeError:
            return {
                "time_start_iso": "2026-03-30T00:00:00Z",
                "time_end_iso": "2026-03-31T23:59:59Z",
                "bounds": [],
                "description": query,
                "estimated_selectivity": "low"
            }


async def translate_with_anthropic(query: str) -> Dict[str, Any]:
    async with httpx.AsyncClient() as client:
        response = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
            },
            json={
                "model": "claude-3-sonnet-20240229",
                "max_tokens": 500,
                "system": TRANSLATION_SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": query}],
            },
            timeout=60.0,
        )
        result = response.json()
        return json.loads(result["content"][0]["text"])


@app.get("/health")
async def health():
    return {"status": "ok", "provider": LLM_PROVIDER, "model": LLM_MODEL}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
