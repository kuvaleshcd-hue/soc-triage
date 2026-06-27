"""
Threat Intelligence Enrichment
- VirusTotal: IP/hash reputation
- AbuseIPDB: IP abuse score
- ip-api.com: Free geolocation (no key needed)
"""
import os
import httpx
import asyncio
from typing import Optional

VT_KEY    = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

_geo_cache: dict = {}
_vt_cache:  dict = {}
_abuse_cache: dict = {}


async def get_geo(ip: str) -> dict:
    if ip in _geo_cache:
        return _geo_cache[ip]
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,lat,lon,isp,org,as")
            data = r.json()
            if data.get("status") == "success":
                result = {
                    "country":  data.get("country", "Unknown"),
                    "region":   data.get("regionName", ""),
                    "city":     data.get("city", ""),
                    "lat":      data.get("lat", 0),
                    "lon":      data.get("lon", 0),
                    "isp":      data.get("isp", ""),
                    "org":      data.get("org", ""),
                }
                _geo_cache[ip] = result
                return result
    except Exception:
        pass
    return {"country": "Unknown", "region": "", "city": "", "lat": 0, "lon": 0, "isp": "", "org": ""}


async def get_virustotal(ip: str) -> dict:
    if not VT_KEY:
        return {"available": False, "reason": "No API key configured"}
    if ip in _vt_cache:
        return _vt_cache[ip]
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VT_KEY}
            )
            if r.status_code == 200:
                data = r.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
                result = {
                    "available":  True,
                    "malicious":  stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless":   stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": data["data"]["attributes"].get("reputation", 0),
                }
                _vt_cache[ip] = result
                return result
    except Exception:
        pass
    return {"available": False, "reason": "API error"}


async def get_abuseipdb(ip: str) -> dict:
    if not ABUSE_KEY:
        return {"available": False, "reason": "No API key configured"}
    if ip in _abuse_cache:
        return _abuse_cache[ip]
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": ABUSE_KEY, "Accept": "application/json"}
            )
            if r.status_code == 200:
                data = r.json().get("data", {})
                result = {
                    "available":    True,
                    "abuse_score":  data.get("abuseConfidenceScore", 0),
                    "total_reports": data.get("totalReports", 0),
                    "last_reported": data.get("lastReportedAt", ""),
                    "is_whitelisted": data.get("isWhitelisted", False),
                    "usage_type":   data.get("usageType", ""),
                    "domain":       data.get("domain", ""),
                }
                _abuse_cache[ip] = result
                return result
    except Exception:
        pass
    return {"available": False, "reason": "API error"}


async def enrich_ip(ip: str) -> dict:
    """Run all enrichments concurrently."""
    geo, vt, abuse = await asyncio.gather(
        get_geo(ip),
        get_virustotal(ip),
        get_abuseipdb(ip),
    )
    return {"geo": geo, "virustotal": vt, "abuseipdb": abuse}
