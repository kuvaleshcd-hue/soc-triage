"""
LLM Triage Layer — Ollama (local, no API key needed)
Generates SOC-style narrative + recommended actions + MITRE ATT&CK context

Supported models (set OLLAMA_MODEL in .env):
  - llama3.2       (default, fast, good quality)
  - mistral        (great for structured output)
  - phi3           (lightweight, fast on M-chip)
  - gemma2         (strong reasoning)

Make sure Ollama is running: `ollama serve`
Pull a model first:          `ollama pull llama3.2`
"""
import os
import httpx
import json
from typing import AsyncGenerator

OLLAMA_URL   = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")

SYSTEM_PROMPT = """You are an expert Tier-2 SOC analyst. 
Analyze the alert data and produce a concise, actionable triage report.

ALWAYS structure your response in 4 sections:
1. **Threat Summary** (2-3 sentences: what happened, who, to what)
2. **MITRE ATT&CK Context** (explain the tactic/technique and why it matches)
3. **Risk Assessment** (potential impact if not addressed)
4. **Recommended Actions** (bullet list of immediate response steps)

Be specific, use technical language, avoid fluff. Max 300 words."""


def _build_prompt(alert: dict, ml_result: dict, enrichment: dict) -> str:
    geo = enrichment.get("geo", {})
    vt  = enrichment.get("virustotal", {})
    abuse = enrichment.get("abuseipdb", {})

    vt_str = (
        f"VirusTotal: {vt['malicious']} malicious detections, reputation score {vt['reputation']}"
        if vt.get("available") else "VirusTotal: not available"
    )
    abuse_str = (
        f"AbuseIPDB: {abuse['abuse_score']}% abuse score, {abuse['total_reports']} reports"
        if abuse.get("available") else "AbuseIPDB: not available"
    )

    return f"""=== ALERT DATA ===
Source IP:      {alert.get('src_ip', 'unknown')}
Destination IP: {alert.get('dst_ip', 'unknown')}
Dst Port:       {alert.get('dst_port', 'unknown')}
Protocol:       {alert.get('protocol', 'unknown')}
Packet Count:   {alert.get('packet_count', 0)}
Bytes Sent:     {alert.get('bytes_sent', 0):,}
Duration:       {alert.get('duration', 0)}s
Unique Ports:   {alert.get('unique_ports', 1)}
Alert Source:   {alert.get('alert_source', 'IDS')}
Raw Message:    {alert.get('raw_message', 'N/A')}

=== ML ANALYSIS ===
Threat Type:     {ml_result['threat_type']}
Severity:        {ml_result['severity']}
Confidence:      {ml_result['confidence']}%
Anomaly Score:   {ml_result['anomaly_score']}
Rule Triggered:  {ml_result.get('rule_triggered', 'None')}
MITRE Tactic:    {ml_result['mitre_tactic']}
MITRE Technique: {ml_result['mitre_technique']}

=== THREAT INTEL ===
Geo: {geo.get('city', '')}, {geo.get('country', 'Unknown')} ({geo.get('isp', '')})
{vt_str}
{abuse_str}

Provide your SOC triage analysis:"""


async def stream_triage(alert: dict, ml_result: dict, enrichment: dict) -> AsyncGenerator[str, None]:
    """Stream tokens from Ollama using the /api/generate endpoint."""
    prompt = _build_prompt(alert, ml_result, enrichment)
    payload = {
        "model":  OLLAMA_MODEL,
        "prompt": f"{SYSTEM_PROMPT}\n\n{prompt}",
        "stream": True,
        "options": {
            "temperature": 0.3,
            "num_predict": 600,
        }
    }
    async with httpx.AsyncClient(timeout=120) as client:
        async with client.stream("POST", f"{OLLAMA_URL}/api/generate", json=payload) as response:
            response.raise_for_status()
            async for line in response.aiter_lines():
                if line.strip():
                    try:
                        chunk = json.loads(line)
                        if chunk.get("response"):
                            yield chunk["response"]
                        if chunk.get("done"):
                            break
                    except json.JSONDecodeError:
                        continue


async def get_triage(alert: dict, ml_result: dict, enrichment: dict) -> str:
    """Non-streaming full response from Ollama."""
    prompt = _build_prompt(alert, ml_result, enrichment)
    payload = {
        "model":  OLLAMA_MODEL,
        "prompt": f"{SYSTEM_PROMPT}\n\n{prompt}",
        "stream": False,
        "options": {
            "temperature": 0.3,
            "num_predict": 600,
        }
    }
    async with httpx.AsyncClient(timeout=120) as client:
        response = await client.post(f"{OLLAMA_URL}/api/generate", json=payload)
        response.raise_for_status()
        data = response.json()
        return data.get("response", "[No response from Ollama]")


async def check_ollama() -> dict:
    """Health check — verify Ollama is running and model is available."""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(f"{OLLAMA_URL}/api/tags")
            models = [m["name"] for m in r.json().get("models", [])]
            model_ready = any(OLLAMA_MODEL in m for m in models)
            return {
                "ollama_running": True,
                "model": OLLAMA_MODEL,
                "model_ready": model_ready,
                "available_models": models,
            }
    except Exception as e:
        return {
            "ollama_running": False,
            "error": str(e),
            "fix": f"Run: ollama serve  &&  ollama pull {OLLAMA_MODEL}"
        }
