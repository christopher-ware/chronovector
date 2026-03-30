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
Convert security queries to ChronoVector bounds. Output ONLY valid JSON.

RULES:
- For "errors", "error events", "critical", "warning" -> bounds with dim_5
- For "auth", "login", "authentication" -> bounds with dim_6
- For "failures", "failed" -> bounds with dim_7 and/or dim_23
- For "success", "successful" -> bounds with dim_7=0.1
- For "first", "oldest", "earliest" -> bounds: []
- For "last", "latest", "recent" -> bounds: []

EXACT FORMAT:
{"time_start_iso":"2024-01-01T00:00:00Z","time_end_iso":"2026-12-31T23:59:59Z","bounds":[{"dim":5,"min":0.6,"max":1.0}],"description":"query","estimated_selectivity":"high"}

Example queries:
- "errors" -> {"bounds":[{"dim":5,"min":0.6,"max":1.0}]}
- "failed logins" -> {"bounds":[{"dim":7,"min":0.2,"max":0.2}]}
- "network" -> {"bounds":[{"dim":6,"min":0.2,"max":0.2}]}
- "first log" -> {"bounds":[]}

Output ONLY the JSON, no explanation.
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
Analyze security logs. Return ONLY valid JSON.

Query: {query}
Results: {results}

Return ONLY: {{"summary": "2 sentences", "findings": ["item1"], "severity": "none|low|medium|high|critical", "recommendations": ["action"]}}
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
            
            def extract_json(text):
                start = text.find('{')
                end = text.rfind('}')
                if start >= 0 and end > start:
                    try:
                        return json.loads(text[start:end+1])
                    except:
                        pass
                return None
            
            if request.format == "raw":
                return {"raw": request.results}
            
            extracted = extract_json(llm_response)
            if extracted:
                return extracted
            
            return {"summary": llm_response[:500] if llm_response else "No analysis available"}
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
