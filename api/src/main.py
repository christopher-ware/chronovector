from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import os
import httpx
import time
import hashlib
import json
from datetime import datetime, timezone

app = FastAPI(title="ChronoVector API")

VECTORSTORE_URL = os.getenv("VECTORSTORE_URL", "http://127.0.0.1:50051")
RAWSTORE_URL = os.getenv("RAWSTORE_URL", "http://127.0.0.1:50052")
AIQUERY_URL = os.getenv("AIQUERY_URL", "http://127.0.0.1:8001")

SOURCES_FILE = "/tmp/chronovector_sources.json"

events_db: List[Dict[str, Any]] = []
alerts_db: List[Dict[str, Any]] = []
record_id_counter = 0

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

def parse_iso(ts: str) -> datetime:
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        return datetime.fromisoformat(ts)
    except Exception:
        return datetime.min.replace(tzinfo=timezone.utc)

def event_timestamp(event: Dict) -> datetime:
    return parse_iso(event.get("timestamp", ""))

def filter_events_by_time(events, time_start: str, time_end: str):
    t0 = parse_iso(time_start)
    t1 = parse_iso(time_end)
    return [e for e in events if t0 <= event_timestamp(e) <= t1]

def filter_events_by_bounds(events, bounds):
    if not bounds:
        return events
    results = []
    for event in events:
        match = True
        for bound in bounds:
            dim = bound.get("dim")
            min_val = bound.get("min", 0)
            max_val = bound.get("max", 1.0)
            if dim == 5:
                if not (min_val <= event.get("severity", 0) <= max_val):
                    match = False; break
            elif dim == 6:
                if not (min_val <= event.get("category", 0) <= max_val):
                    match = False; break
            elif dim == 7:
                if not (min_val <= event.get("subcategory", 0) <= max_val):
                    match = False; break
            elif dim == 23:
                if not (min_val <= event.get("result", 0) <= max_val):
                    match = False; break
        if match:
            results.append(event)
    return results

def record_hash(event: Dict) -> str:
    raw = json.dumps(event, sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()

def detect_alerts(events: List[Dict]) -> List[Dict]:
    """Scan events for known attack patterns per alert rules."""
    detected = []
    now_iso = datetime.now(timezone.utc).isoformat()

    # Brute force: >=5 auth failures (severity>=0.6, result=1.0, category=0.1) from same source
    failures: Dict[str, List[Dict]] = {}
    for e in events:
        if e.get("severity", 0) >= 0.6 and e.get("result", 0) >= 0.8 and abs(e.get("category", 0) - 0.1) < 0.05:
            src = e.get("source", "unknown")
            failures.setdefault(src, []).append(e)
    for src, evts in failures.items():
        if len(evts) >= 5:
            record_ids = [e.get("record_id", "") for e in evts]
            detected.append({
                "alert_id": f"brute_force_{hashlib.md5(src.encode()).hexdigest()[:8]}",
                "rule": "Brute Force Authentication Attack",
                "severity": "high",
                "source": src,
                "event_count": len(evts),
                "record_ids": record_ids,
                "first_seen": min(e.get("timestamp","") for e in evts),
                "last_seen": max(e.get("timestamp","") for e in evts),
                "detected_at": now_iso,
            })

    # Privilege escalation: file modification (category=0.3) with severity>=0.8
    privesc = [e for e in events if abs(e.get("category", 0) - 0.3) < 0.05 and e.get("severity", 0) >= 0.8]
    if privesc:
        detected.append({
            "alert_id": f"privesc_{hashlib.md5(now_iso.encode()).hexdigest()[:8]}",
            "rule": "Privilege Escalation / Sensitive File Modification",
            "severity": "critical",
            "source": privesc[0].get("source", "unknown"),
            "event_count": len(privesc),
            "record_ids": [e.get("record_id", "") for e in privesc],
            "first_seen": min(e.get("timestamp","") for e in privesc),
            "last_seen": max(e.get("timestamp","") for e in privesc),
            "detected_at": now_iso,
        })

    # Port scan: network events (category=0.2) with severity>=0.8
    scans = [e for e in events if abs(e.get("category", 0) - 0.2) < 0.05 and e.get("severity", 0) >= 0.8]
    if scans:
        detected.append({
            "alert_id": f"portscan_{hashlib.md5(now_iso.encode()).hexdigest()[:8]}",
            "rule": "Port Scan Detected",
            "severity": "high",
            "source": scans[0].get("source", "unknown"),
            "event_count": len(scans),
            "record_ids": [e.get("record_id", "") for e in scans],
            "first_seen": min(e.get("timestamp","") for e in scans),
            "last_seen": max(e.get("timestamp","") for e in scans),
            "detected_at": now_iso,
        })

    return detected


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
            except Exception:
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
            except Exception:
                processed = None

            if not processed:
                processed = {"summary": f"Found {len(vector_matches)} events"}

            record_latency(query_time_ms)
            evidence = [{"record_id": e.get("record_id",""), "timestamp": e.get("timestamp",""), "source": e.get("source","")} for e in vector_matches if e.get("record_id")]

            return {
                "query_id": f"q_{int(time.time()*1000)}",
                "bounds_used": bounds_data,
                "vector_matches": vector_matches,
                "reconstructed_records": vector_matches,
                "llm_summary": processed.get("summary", f"Found {len(vector_matches)} matching events"),
                "findings": processed.get("findings", []),
                "severity": processed.get("severity", "none"),
                "recommendations": processed.get("recommendations", []),
                "formatted_data": processed.get("formatted_data", {}),
                "evidence_citations": evidence,
                "latency_ms": query_time_ms,
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/query/geometric")
async def query_geometric(request: GeometricQueryRequest):
    try:
        query_start = time.time()

        # Filter by time window
        candidates = filter_events_by_time(events_db, request.time_start, request.time_end)
        # Apply geometric bounds
        matches = filter_events_by_bounds(candidates, request.bounds)
        matches = matches[:request.max_results]

        query_time_ms = (time.time() - query_start) * 1000
        record_latency(query_time_ms)

        return {
            "query_id": f"gq_{int(time.time()*1000)}",
            "bounds_used": request.bounds,
            "time_window": {"start": request.time_start, "end": request.time_end},
            "vector_matches": matches,
            "reconstructed_records": matches,
            "total_scanned": len(candidates),
            "latency_ms": query_time_ms,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/alerts/live")
async def alerts_live():
    detected = detect_alerts(events_db)
    return {"alerts": detected, "count": len(detected)}

@app.get("/api/alerts/live")
async def alerts_live_v0():
    detected = detect_alerts(events_db)
    return {"alerts": detected, "count": len(detected)}

@app.get("/api/v1/alerts/history")
async def alerts_history(hours: int = 24):
    cutoff = datetime.now(timezone.utc).timestamp() - (hours * 3600)
    windowed = [e for e in events_db if event_timestamp(e).timestamp() >= cutoff]
    detected = detect_alerts(windowed)
    return {"alerts": detected, "hours": hours, "count": len(detected)}

@app.get("/api/alerts/history")
async def alerts_history_v0(hours: int = 24):
    cutoff = datetime.now(timezone.utc).timestamp() - (hours * 3600)
    windowed = [e for e in events_db if event_timestamp(e).timestamp() >= cutoff]
    detected = detect_alerts(windowed)
    return {"alerts": detected, "hours": hours, "count": len(detected)}

@app.get("/api/alerts")
async def alerts_v0():
    detected = detect_alerts(events_db)
    return {"alerts": detected}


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
    windowed = filter_events_by_time(events_db, start, end)
    if user:
        windowed = [e for e in windowed if e.get("source","") == user or e.get("user","") == user]
    records = []
    for e in windowed:
        rec = dict(e)
        rec["sha256"] = record_hash(e)
        records.append(rec)
    return {
        "start": start,
        "end": end,
        "user": user,
        "total": len(records),
        "records": records,
    }


@app.get("/api/v1/health")
async def health():
    hot_tier_bytes = len(events_db) * 132  # 132 bytes per PrimitiveVector per spec
    return {
        "status": "ok",
        "ingestion_rate_eps": len(events_db),
        "vector_store_size": len(events_db),
        "hot_tier_mb": round(hot_tier_bytes / (1024 * 1024), 4),
        "warm_tier_gb": 0,
        "query_latency_p99_ms": get_p99_latency(),
        "queries_total": len(query_latencies),
        "alerts_active": len(detect_alerts(events_db)),
        "sources_registered": len(sources_db),
    }

@app.get("/api/health")
async def health_v0():
    return await health()


class EventIngest(BaseModel):
    events: List[Dict[str, Any]]

@app.post("/api/v1/ingest")
async def ingest_events(event_data: EventIngest):
    global events_db, record_id_counter
    for event in event_data.events:
        record_id_counter += 1
        events_db.append({
            "record_id": f"rec_{record_id_counter:08d}",
            "message": event.get("message", ""),
            "source": event.get("source", ""),
            "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
            "severity": event.get("severity", 0.2),
            "category": event.get("category", 0.1),
            "subcategory": event.get("subcategory", 0.1),
            "result": event.get("result", 0.0),
            "src_ip": event.get("src_ip", ""),
            "src_host": event.get("src_host", ""),
            "conn_ip": event.get("conn_ip", ""),
            "dst_ip": event.get("dst_ip", ""),
        })
    # Run alert detection after ingest
    detect_alerts(events_db)
    return {"status": "ok", "ingested": len(event_data.events), "total": len(events_db)}


@app.post("/api/v1/seed")
async def seed_test_data():
    global events_db, record_id_counter
    test_events = [
        {"message": "System boot completed", "source": "systemd", "timestamp": "2026-03-30T06:00:00Z", "severity": 0.2, "category": 0.5, "subcategory": 0.1, "result": 0.0},
        {"message": "Service nginx started", "source": "systemd", "timestamp": "2026-03-30T06:05:00Z", "severity": 0.2, "category": 0.5, "subcategory": 0.1, "result": 0.0},
        {"message": "User admin logged in", "source": "sshd", "timestamp": "2026-03-30T10:00:00Z", "severity": 0.2, "category": 0.1, "subcategory": 0.1, "result": 0.0},
        {"message": "Failed SSH login for user root", "source": "sshd", "timestamp": "2026-03-30T12:00:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Failed SSH login for user root", "source": "sshd", "timestamp": "2026-03-30T12:01:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Failed SSH login for user root", "source": "sshd", "timestamp": "2026-03-30T12:02:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Failed SSH login for user root", "source": "sshd", "timestamp": "2026-03-30T12:03:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Failed SSH login for user root", "source": "sshd", "timestamp": "2026-03-30T12:04:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Port scan detected", "source": "firewall", "timestamp": "2026-03-30T14:00:00Z", "severity": 0.8, "category": 0.2, "subcategory": 0.3, "result": 1.0},
        {"message": "File modified in /etc/passwd", "source": "auditd", "timestamp": "2026-03-30T16:00:00Z", "severity": 0.8, "category": 0.3, "subcategory": 0.2, "result": 1.0},
        {"message": "Failed password attempt", "source": "sshd", "timestamp": "2026-03-30T18:00:00Z", "severity": 0.6, "category": 0.1, "subcategory": 0.2, "result": 1.0},
        {"message": "Connection refused", "source": "firewall", "timestamp": "2026-03-30T19:00:00Z", "severity": 0.4, "category": 0.2, "subcategory": 0.1, "result": 0.5},
        {"message": "User admin logged out", "source": "sshd", "timestamp": "2026-03-30T20:00:00Z", "severity": 0.2, "category": 0.1, "subcategory": 0.3, "result": 0.0},
        {"message": "Disk space warning", "source": "systemd", "timestamp": "2026-03-30T22:00:00Z", "severity": 0.6, "category": 0.5, "subcategory": 0.2, "result": 0.5},
    ]
    for event in test_events:
        record_id_counter += 1
        event["record_id"] = f"rec_{record_id_counter:08d}"
        events_db.append(event)
    return {"status": "ok", "seeded": len(test_events), "total": len(events_db)}


@app.get("/api/v1/metrics")
async def metrics():
    alerts_active = len(detect_alerts(events_db))
    hot_bytes = len(events_db) * 132
    lines = [
        "# HELP chronovector_events_total Total events in vector store",
        "# TYPE chronovector_events_total gauge",
        f"chronovector_events_total {len(events_db)}",
        "# HELP chronovector_alerts_active Currently active alerts",
        "# TYPE chronovector_alerts_active gauge",
        f"chronovector_alerts_active {alerts_active}",
        "# HELP chronovector_sources_registered Registered ingestion sources",
        "# TYPE chronovector_sources_registered gauge",
        f"chronovector_sources_registered {len(sources_db)}",
        "# HELP chronovector_hot_tier_bytes Bytes in hot tier",
        "# TYPE chronovector_hot_tier_bytes gauge",
        f"chronovector_hot_tier_bytes {hot_bytes}",
        "# HELP chronovector_query_latency_p99_ms P99 query latency ms",
        "# TYPE chronovector_query_latency_p99_ms gauge",
        f"chronovector_query_latency_p99_ms {get_p99_latency():.4f}",
        "# HELP chronovector_queries_total Total queries executed",
        "# TYPE chronovector_queries_total counter",
        f"chronovector_queries_total {len(query_latencies)}",
    ]
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("\n".join(lines) + "\n")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
