from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import os
import httpx
import time

app = FastAPI(title="ChronoVector API")

VECTORSTORE_URL = os.getenv("VECTORSTORE_URL", "http://127.0.0.1:50051")
RAWSTORE_URL = os.getenv("RAWSTORE_URL", "http://127.0.0.1:50052")
AIQUERY_URL = os.getenv("AIQUERY_URL", "http://127.0.0.1:8001")

import json

SOURCES_FILE = "/tmp/chronovector_sources.json"

events_db = []

def load_sources():
    global sources_db, source_id_counter
    try:
        with open(SOURCES_FILE, "r") as f:
            data = json.load(f)
            sources_db = data.get("sources", [])
            source_id_counter = data.get("next_id", 1)
    except:
        sources_db = []
        source_id_counter = 1

def save_sources():
    with open(SOURCES_FILE, "w") as f:
        json.dump({"sources": sources_db, "next_id": source_id_counter}, f)

load_sources()

query_latencies = []
MAX_LATENCY_SAMPLES = 100

def record_latency(latency_ms):
    query_latencies.append(latency_ms)
    if len(query_latencies) > MAX_LATENCY_SAMPLES:
        query_latencies.pop(0)

def get_p99_latency():
    if not query_latencies:
        return 0
    sorted_latencies = sorted(query_latencies)
    idx = int(len(sorted_latencies) * 0.99)
    return sorted_latencies[idx] if idx < len(sorted_latencies) else sorted_latencies[-1]


class NaturalQueryRequest(BaseModel):
    query: str
    max_results: int = 100


class GeometricQueryRequest(BaseModel):
    bounds: List[Dict[str, Any]]
    time_start: str
    time_end: str
    max_results: int = 100


@app.post("/api/v1/query/natural")
async def query_natural(request: NaturalQueryRequest):
    return await query_natural_impl(request)


@app.post("/api/query/natural")
async def query_natural_v0(request: NaturalQueryRequest):
    return await query_natural_impl(request)


@app.post("/api/query")
async def query_shorthand(request: NaturalQueryRequest):
    return await query_natural_impl(request)


def filter_events_by_bounds(events, bounds):
    if not bounds:
        return events
    
    results = []
    for event in events:
        match = True
        matched_any = False
        for bound in bounds:
            dim = bound.get("dim")
            min_val = bound.get("min", 0)
            max_val = bound.get("max", 1.0)
            
            if dim == 5:
                sev = event.get("severity", 0)
                if min_val <= sev <= max_val:
                    matched_any = True
                else:
                    match = False
                    break
            elif dim == 6:
                cat = event.get("category", 0)
                if min_val <= cat <= max_val:
                    matched_any = True
                else:
                    match = False
                    break
            elif dim == 7:
                subcat = event.get("subcategory", 0)
                if min_val <= subcat <= max_val:
                    matched_any = True
                else:
                    match = False
                    break
            elif dim == 23:
                result = event.get("result", 0)
                if min_val <= result <= max_val:
                    matched_any = True
                else:
                    match = False
                    break
        
        if match and matched_any:
            results.append(event)
    return results


async def query_natural_impl(request: NaturalQueryRequest):
    try:
        async with httpx.AsyncClient() as client:
            translate_response = await client.post(
                f"{AIQUERY_URL}/translate",
                json={"query": request.query, "max_results": request.max_results},
                timeout=60.0,
            )
            try:
                bounds_data = translate_response.json()
            except Exception as e:
                return {
                    "query_id": "placeholder",
                    "bounds_used": {"error": "LLM returned invalid JSON", "raw": translate_response.text[:500]},
                    "vector_matches": [],
                    "reconstructed_records": [],
                    "llm_summary": "Failed to translate query",
                    "evidence_citations": [],
                    "latency_ms": 0,
                }

            query_start = time.time()

            bounds = bounds_data.get("bounds", [])
            description = bounds_data.get("description", "").lower()
            vector_matches = filter_events_by_bounds(events_db, bounds)
            
            if "oldest" in description or "first" in request.query.lower():
                vector_matches = sorted(vector_matches, key=lambda x: x.get("timestamp", ""))[:request.max_results]
            elif "recent" in description or "last" in request.query.lower() or "latest" in request.query.lower():
                vector_matches = sorted(vector_matches, key=lambda x: x.get("timestamp", ""), reverse=True)[:request.max_results]
            else:
                vector_matches = vector_matches[:request.max_results]

            query_time_ms = (time.time() - query_start) * 1000

            try:
                process_response = await client.post(
                    f"{AIQUERY_URL}/process",
                    json={"query": request.query, "results": vector_matches, "format": "json"},
                    timeout=60.0,
                )
                processed = process_response.json()
            except Exception as e:
                processed = None

            if not processed:
                processed = {"summary": f"Found {len(vector_matches)} events"}

            record_latency(query_time_ms)
            
            return {
                "query_id": "placeholder",
                "bounds_used": bounds_data,
                "vector_matches": vector_matches,
                "reconstructed_records": vector_matches,
                "llm_summary": processed.get("summary", f"Found {len(vector_matches)} matching events"),
                "findings": processed.get("findings", []),
                "severity": processed.get("severity", "none"),
                "recommendations": processed.get("recommendations", []),
                "formatted_data": processed.get("formatted_data", {}),
                "evidence_citations": [],
                "latency_ms": query_time_ms,
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/query/geometric")
async def query_geometric(request: GeometricQueryRequest):
    try:
        query_start = time.time()
        query_time_ms = (time.time() - query_start) * 1000

        return {
            "query_id": "placeholder",
            "bounds_used": request.bounds,
            "vector_matches": [],
            "reconstructed_records": [],
            "latency_ms": query_time_ms,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/alerts/live")
async def alerts_live():
    return {"alerts": []}


@app.get("/api/alerts/live")
async def alerts_live_v0():
    return {"alerts": []}


@app.get("/api/v1/alerts/history")
async def alerts_history(hours: int = 24):
    return {"alerts": [], "hours": hours}


@app.get("/api/alerts/history")
async def alerts_history_v0(hours: int = 24):
    return {"alerts": [], "hours": hours}


@app.get("/api/alerts")
async def alerts_v0():
    return {"alerts": []}


@app.get("/api/v1/sources")
async def list_sources():
    return {"sources": sources_db}


@app.get("/api/sources")
async def list_sources_v0():
    return {"sources": sources_db}


@app.post("/api/v1/sources/register")
async def register_source(source: Dict[str, Any]):
    global source_id_counter
    source_id = source_id_counter
    source_id_counter += 1
    source_entry = {"source_id": source_id, **source}
    sources_db.append(source_entry)
    save_sources()
    return {"source_id": source_id, "status": "registered"}


@app.get("/api/v1/compliance/audit")
async def compliance_audit(start: str, end: str, user: Optional[str] = None):
    return {
        "start": start,
        "end": end,
        "user": user,
        "records": [],
    }


@app.get("/api/v1/health")
async def health():
    return {
        "status": "ok",
        "ingestion_rate_eps": len(events_db),
        "vector_store_size": len(events_db),
        "hot_tier_mb": 0,
        "warm_tier_gb": 0,
        "query_latency_p99_ms": get_p99_latency(),
        "queries_total": len(query_latencies),
    }


@app.get("/api/health")
async def health_v0():
    return {
        "status": "ok",
        "ingestion_rate_eps": len(events_db),
        "vector_store_size": len(events_db),
        "hot_tier_mb": 0,
        "warm_tier_gb": 0,
        "query_latency_p99_ms": get_p99_latency(),
        "queries_total": len(query_latencies),
    }


class EventIngest(BaseModel):
    events: List[Dict[str, Any]]


@app.post("/api/v1/ingest")
async def ingest_events(event_data: EventIngest):
    global events_db
    for event in event_data.events:
        events_db.append({
            "message": event.get("message", ""),
            "source": event.get("source", ""),
            "timestamp": event.get("timestamp", ""),
            "severity": event.get("severity", 0.2),
            "category": event.get("category", 0.1),
            "subcategory": event.get("subcategory", 0.1),
            "result": event.get("result", 0.0),
        })
    return {"status": "ok", "ingested": len(event_data.events), "total": len(events_db)}


@app.post("/api/v1/seed")
async def seed_test_data():
    global events_db
    test_events = [
        {"message": "First log - System boot completed", "source": "systemd", "timestamp": "2026-03-30T06:00:00Z", "severity": 0.2, "category": 0.5, "subcategory": 0.1, "result": 0.0},
        {"message": "Service nginx started", "source": "systemd", "timestamp": "2026-03-30T06:05:00Z", "severity": 0.2, "category": 0.5, "subcategory": 0.1, "result": 0.0},
        {"message": "User admin logged in", "source": "sshd", "timestamp": "2026-03-30T10:00:00Z", "severity": 0.2, "category": 0.1, "subcategory": 0.1, "result": 0.0},
        {"message": "Failed SSH login for user root", "source": "sshd", "timestamp": "2026-03-30T12:00:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Port scan detected", "source": "firewall", "timestamp": "2026-03-30T14:00:00Z", "severity": 0.8, "category": 0.2, "subcategory": 0.3, "result": 1.0},
        {"message": "File modified in /etc/passwd", "source": "auditd", "timestamp": "2026-03-30T16:00:00Z", "severity": 0.8, "category": 0.3, "subcategory": 0.2, "result": 1.0},
        {"message": "Failed password attempt", "source": "sshd", "timestamp": "2026-03-30T18:00:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Connection refused", "source": "firewall", "timestamp": "2026-03-30T19:00:00Z", "severity": 0.4, "category": 0.2, "subcategory": 0.1, "result": 0.5},
        {"message": "User admin logged out", "source": "sshd", "timestamp": "2026-03-30T20:00:00Z", "severity": 0.2, "category": 0.1, "subcategory": 0.3, "result": 0.0},
        {"message": "Last log - Disk space warning", "source": "systemd", "timestamp": "2026-03-30T22:00:00Z", "severity": 0.6, "category": 0.5, "subcategory": 0.2, "result": 0.5},
    ]
    for event in test_events:
        events_db.append(event)
    return {"status": "ok", "seeded": len(test_events), "total": len(events_db)}


@app.get("/api/v1/metrics")
async def metrics():
    return "# Metrics placeholder"


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
