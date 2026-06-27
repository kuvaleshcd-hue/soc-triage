"""
SOC Alert Triage System — FastAPI Backend
Enhanced with: Threat Intel, Geolocation, MITRE ATT&CK, Streaming, Stats
"""
import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

from app.ml.detector import predict_alert
from app.llm.triage import stream_triage, get_triage, check_ollama
from app.utils.enrichment import enrich_ip
from app.utils.store import (
    store_alert, get_alerts, get_alert, set_feedback, get_stats, get_ip_frequency
)

# Pre-load ML models on startup
@asynccontextmanager
async def lifespan(app: FastAPI):
    from app.ml.detector import _load_or_train
    print("🔄 Loading/training ML models...")
    _load_or_train()
    print("✅ Models ready.")
    yield

app = FastAPI(title="SOC Alert Triage API", version="2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class AlertInput(BaseModel):
    src_ip:           str = "192.168.1.100"
    dst_ip:           str = "10.0.0.1"
    dst_port:         int = 80
    src_port:         int = 54321
    protocol:         str = "TCP"
    packet_count:     int = 10
    bytes_sent:       int = 1000
    bytes_recv:       int = 500
    duration:         float = 10.0
    unique_ports:     int = 1
    payload_entropy:  float = 3.0
    alert_source:     str = "Suricata"
    raw_message:      str = ""
    use_llm:          bool = True


class FeedbackInput(BaseModel):
    feedback: str  # "correct" | "incorrect" | "false_positive"


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/")
async def root():
    return {"status": "online", "service": "SOC Alert Triage API v2.0"}


@app.get("/health")
async def health():
    return {"status": "healthy", "timestamp": time.time()}


@app.get("/api/llm/status")
async def llm_status():
    """Check if Ollama is running and model is ready."""
    return await check_ollama()


@app.post("/api/triage")
async def triage_alert(alert: AlertInput):
    """
    Full triage pipeline:
    1. ML detection (rules + ensemble)
    2. IP enrichment (geo + VT + AbuseIPDB)
    3. Claude LLM analysis
    4. Store and return
    """
    alert_dict = alert.model_dump()
    ip_freq    = get_ip_frequency(alert.src_ip)

    # ML
    ml_result  = predict_alert(alert_dict)

    # Enrichment (geo always, VT/AbuseIPDB if keys present)
    enrichment = await enrich_ip(alert.src_ip)
    ml_result["ip_frequency_1h"] = ip_freq

    # LLM
    llm_analysis = ""
    if alert.use_llm:
        try:
            llm_analysis = await get_triage(alert_dict, ml_result, enrichment)
        except Exception as e:
            llm_analysis = f"[LLM unavailable: {str(e)}]"

    full = {
        **alert_dict,
        **ml_result,
        "enrichment":    enrichment,
        "llm_analysis":  llm_analysis,
    }
    alert_id = store_alert(full)
    full["id"] = alert_id
    return full


@app.post("/api/triage/stream")
async def triage_stream(alert: AlertInput):
    """Streaming endpoint — returns ML result first, then streams LLM tokens."""
    alert_dict = alert.model_dump()
    ip_freq    = get_ip_frequency(alert.src_ip)
    ml_result  = predict_alert(alert_dict)
    enrichment = await enrich_ip(alert.src_ip)
    ml_result["ip_frequency_1h"] = ip_freq

    # Store partial alert first
    partial = {**alert_dict, **ml_result, "enrichment": enrichment, "llm_analysis": ""}
    alert_id = store_alert(partial)

    async def event_stream():
        # Send ML result immediately
        meta = {**ml_result, "alert_id": alert_id, "enrichment": enrichment}
        yield f"data: {json.dumps({'type': 'meta', 'data': meta})}\n\n"

        # Stream LLM tokens
        llm_text = ""
        try:
            async for chunk in stream_triage(alert_dict, ml_result, enrichment):
                llm_text += chunk
                yield f"data: {json.dumps({'type': 'token', 'text': chunk})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'type': 'error', 'message': str(e)})}\n\n"

        # Update stored alert with full LLM text
        stored = get_alert(alert_id)
        if stored:
            stored["llm_analysis"] = llm_text

        yield f"data: {json.dumps({'type': 'done', 'alert_id': alert_id})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.get("/api/alerts")
async def list_alerts(
    limit:    int            = Query(50, ge=1, le=200),
    severity: Optional[str] = Query(None)
):
    return {"alerts": get_alerts(limit, severity)}


@app.get("/api/alerts/{alert_id}")
async def get_single_alert(alert_id: str):
    a = get_alert(alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    return a


@app.post("/api/alerts/{alert_id}/feedback")
async def submit_feedback(alert_id: str, body: FeedbackInput):
    if body.feedback not in ("correct", "incorrect", "false_positive"):
        raise HTTPException(400, "feedback must be: correct | incorrect | false_positive")
    ok = set_feedback(alert_id, body.feedback)
    if not ok:
        raise HTTPException(404, "Alert not found")
    return {"status": "ok", "alert_id": alert_id, "feedback": body.feedback}


@app.get("/api/stats")
async def stats():
    return get_stats()


@app.post("/api/demo/generate")
async def generate_demo_alerts():
    """Generate a batch of realistic demo alerts for testing."""
    import random
    scenarios = [
        {"src_ip": "45.33.32.156",  "dst_port": 22,   "packet_count": 847,  "protocol": "TCP", "unique_ports": 1,  "bytes_sent": 12000,    "duration": 45,   "alert_source": "Suricata", "raw_message": "Multiple SSH login attempts detected"},
        {"src_ip": "185.220.101.47","dst_port": 443,   "packet_count": 8,    "protocol": "TCP", "unique_ports": 1,  "bytes_sent": 2400,     "duration": 7200, "alert_source": "Zeek",     "raw_message": "Periodic HTTPS beacon to unknown host"},
        {"src_ip": "103.21.244.0",  "dst_port": 80,   "packet_count": 3500, "protocol": "TCP", "unique_ports": 1,  "bytes_sent": 8_000_000,"duration": 120,  "alert_source": "Snort",    "raw_message": "High volume HTTP flood detected"},
        {"src_ip": "192.168.1.55",  "dst_port": 445,  "packet_count": 120,  "protocol": "TCP", "unique_ports": 35, "bytes_sent": 50000,    "duration": 30,   "alert_source": "Suricata", "raw_message": "SMB port scan across subnet"},
        {"src_ip": "10.0.0.22",     "dst_port": 3306, "packet_count": 15,   "protocol": "TCP", "unique_ports": 1,  "bytes_sent": 45_000_000,"duration": 900, "alert_source": "Zeek",     "raw_message": "Large database dump over MySQL"},
    ]

    results = []
    for s in scenarios:
        alert = AlertInput(**{**s, "dst_ip": "10.0.0.1", "src_port": random.randint(40000, 60000), "use_llm": False})
        alert_dict = alert.model_dump()
        ml_result  = predict_alert(alert_dict)
        enrichment = await enrich_ip(s["src_ip"])
        full = {**alert_dict, **ml_result, "enrichment": enrichment, "llm_analysis": ""}
        alert_id = store_alert(full)
        full["id"] = alert_id
        results.append(full)

    return {"generated": len(results), "alerts": results}
