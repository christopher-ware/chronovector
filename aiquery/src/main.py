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
You are a query translator for ChronoVector SIEM. Output ONLY valid JSON.

DIMENSIONS:
- dim_5: severity (0.0=debug, 0.2=info, 0.4=warn, 0.6=error, 0.8=critical)
- dim_6: event_category (0.1=auth, 0.2=network, 0.3=file, 0.4=process, 0.5=system)
- dim_7: event_subcategory (0.1=success, 0.2=failure, 0.3=logout for auth)
- dim_23: result (0.0=success, 0.5=partial, 1.0=failure)

IMPORTANT - Time queries:
- "first log" or "oldest log" or "earliest" -> bounds: []
- "last log" or "latest log" or "recent log" or "most recent" -> bounds: []
- "last 5 logs" or "recent 5" -> bounds: []

Other queries:
- "errors" -> bounds: [{"dim":5,"min":0.6,"max":1.0}]
- "authentication failures" -> bounds: [{"dim":7,"min":0.2,"max":0.2}]
- "network events" -> bounds: [{"dim":6,"min":0.2,"max":0.2}]
- "successful" -> bounds: [{"dim":7,"min":0.1,"max":0.1}]

Output JSON with bounds: [] for time-based queries. Always use ISO dates from 2024 to 2026.
""".strip()


class QueryRequest(BaseModel):
    query: str
    max_results: int = 100


class ProcessRequest(BaseModel):
    query: str
    results: List[Dict[str, Any]]
    format: str = "auto"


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


PROCESS_PROMPT = """
You are a security analyst assistant. Given a query and search results, provide a helpful analysis.

The query was: "{query}"

Results:
{results}

Respond with JSON containing:
{{
  "summary": "2-3 sentence analysis of what was found",
  "findings": ["key finding 1", "key finding 2"],
  "severity": "none|low|medium|high|critical",
  "recommendations": ["recommendation if any"],
  "formatted_data": {{
    "type": "table|list|json",
    "columns": ["column1", "column2"],
    "rows": [[row1col1, row1col2], [row2col1, row2col2]]
  }}
}}

If format=raw, just return the raw results.
If format=json, return as JSON.
If format=auto, use the structured format above.
"""


@app.post("/process")
async def process_results(request: ProcessRequest):
    try:
        results_str = json.dumps(request.results, indent=2)[:3000]
        
        prompt = PROCESS_PROMPT.format(
            query=request.query,
            results=results_str
        )
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{OLLAMA_HOST}/api/generate",
                json={
                    "model": LLM_MODEL,
                    "prompt": prompt,
                    "stream": False,
                },
                timeout=60.0,
            )
            result = response.json()
            llm_response = result.get("response", "")
            
            if request.format == "raw":
                return {"raw": request.results}
            elif request.format == "json":
                try:
                    return json.loads(llm_response)
                except:
                    return {"raw": request.results}
            else:
                try:
                    processed = json.loads(llm_response)
                    return processed
                except:
                    return {"summary": llm_response, "raw": request.results}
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
