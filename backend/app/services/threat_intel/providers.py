import base64
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import quote
import httpx
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models import IntelligenceSyncLog, ThreatIndicator, ThreatIntelligenceSource

settings = get_settings()


class ThreatIntelHub:
    """Backend-only external threat intelligence connector hub with caching, backoff, and honest provenance."""

    def __init__(self) -> None:
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def _cache_get(self, key: str) -> Optional[dict[str, Any]]:
        item = self._cache.get(key)
        if not item:
            return None
        exp, val = item
        if time.time() > exp:
            self._cache.pop(key, None)
            return None
        return val

    def _cache_set(self, key: str, value: dict[str, Any]) -> None:
        ttl = max(60, int(settings.TI_CACHE_TTL_SECONDS))
        self._cache[key] = (time.time() + ttl, value)

    def _provider_api_key(self, provider_key: str) -> str:
        key_map = {
            "virustotal": settings.VIRUSTOTAL_API_KEY,
            "abuseipdb": settings.ABUSEIPDB_API_KEY,
            "otx": settings.OTX_API_KEY,
            "greynoise": settings.GREYNOISE_API_KEY,
            "phishtank": settings.PHISHTANK_API_KEY,
            "nvd": settings.NVD_API_KEY,
        }
        return (key_map.get(provider_key, "") or "").strip()

    def _http_get_json(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        params: Optional[dict[str, Any]] = None,
        max_retries: int = 2,
    ) -> tuple[Optional[dict[str, Any]], Optional[str], int]:
        timeout = float(settings.TI_REQUEST_TIMEOUT_SECONDS)
        last_err = None
        for attempt in range(max_retries + 1):
            try:
                with httpx.Client(timeout=timeout) as client:
                    resp = client.get(url, headers=headers or {}, params=params or {})
                if resp.status_code == 429:
                    last_err = "Rate limit exceeded (HTTP 429)"
                    time.sleep(min(2.0, 0.4 * (2**attempt)))
                    continue
                if resp.status_code >= 400:
                    return None, f"HTTP {resp.status_code}", resp.status_code
                return resp.json(), None, resp.status_code
            except Exception as exc:
                last_err = str(exc)
                if attempt < max_retries:
                    time.sleep(min(1.5, 0.3 * (2**attempt)))
        return None, last_err or "Request failed", 0

    def _http_post_json(
        self,
        url: str,
        *,
        data: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[Optional[dict[str, Any]], Optional[str], int]:
        timeout = float(settings.TI_REQUEST_TIMEOUT_SECONDS)
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, data=data, json=json_body, headers=headers or {})
            if resp.status_code == 429:
                return None, "Rate limit exceeded (HTTP 429)", 429
            if resp.status_code >= 400:
                return None, f"HTTP {resp.status_code}", resp.status_code
            return resp.json(), None, resp.status_code
        except Exception as exc:
            return None, str(exc), 0

    def _update_source_health(
        self,
        db: Session,
        provider_key: str,
        *,
        health_status: str,
        error_message: Optional[str] = None,
        increment_req: bool = True,
    ) -> Optional[ThreatIntelligenceSource]:
        src = (
            db.query(ThreatIntelligenceSource)
            .filter(ThreatIntelligenceSource.provider_key == provider_key)
            .first()
        )
        if not src:
            return None
        now = datetime.now(timezone.utc)
        src.health_status = health_status
        src.last_error = error_message
        if health_status == "healthy":
            src.last_sync_at = now
        if increment_req:
            src.requests_today = int(src.requests_today or 0) + 1
        db.flush()
        return src

    def _query_virustotal(self, db: Session, ioc_type: str, value: str) -> dict[str, Any]:
        api_key = self._provider_api_key("virustotal")
        if not api_key:
            return {"provider": "virustotal", "status": "unconfigured", "source_type": "unavailable"}

        endpoint_map = {
            "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{quote(value)}",
            "domain": f"https://www.virustotal.com/api/v3/domains/{quote(value)}",
            "sha256": f"https://www.virustotal.com/api/v3/files/{quote(value)}",
            "url": f"https://www.virustotal.com/api/v3/urls/{base64.urlsafe_b64encode(value.encode()).decode().strip('=')}",
        }
        url = endpoint_map.get(ioc_type)
        if not url:
            return {"provider": "virustotal", "status": "unsupported_ioc", "source_type": "unavailable"}

        data, err, code = self._http_get_json(url, headers={"x-apikey": api_key})
        if err or not data:
            self._update_source_health(db, "virustotal", health_status="rate_limited" if code == 429 else "offline", error_message=err)
            return {"provider": "virustotal", "status": "unavailable", "error": err, "source_type": "unavailable"}

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        self._update_source_health(db, "virustotal", health_status="healthy")
        return {
            "provider": "virustotal",
            "status": "ok",
            "source_type": "verified_external",
            "malicious_hits": mal + susp,
            "reputation": "malicious" if mal >= 3 else ("suspicious" if (mal + susp) > 0 else "clean"),
            "confidence": min(0.98, 0.55 + mal * 0.05) if (mal + susp) > 0 else 0.75,
            "raw_stats": stats,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _query_abuseipdb(self, db: Session, ioc_type: str, value: str) -> dict[str, Any]:
        if ioc_type != "ip":
            return {"provider": "abuseipdb", "status": "unsupported_ioc", "source_type": "unavailable"}
        api_key = self._provider_api_key("abuseipdb")
        if not api_key:
            return {"provider": "abuseipdb", "status": "unconfigured", "source_type": "unavailable"}

        data, err, code = self._http_get_json(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": value, "maxAgeInDays": 90},
        )
        if err or not data:
            self._update_source_health(db, "abuseipdb", health_status="rate_limited" if code == 429 else "offline", error_message=err)
            return {"provider": "abuseipdb", "status": "unavailable", "error": err, "source_type": "unavailable"}

        score = int(data.get("data", {}).get("abuseConfidenceScore", 0))
        self._update_source_health(db, "abuseipdb", health_status="healthy")
        return {
            "provider": "abuseipdb",
            "status": "ok",
            "source_type": "verified_external",
            "abuse_score": score,
            "reputation": "malicious" if score >= 60 else ("suspicious" if score >= 20 else "clean"),
            "confidence": round(max(0.6, score / 100.0), 3),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _query_otx(self, db: Session, ioc_type: str, value: str) -> dict[str, Any]:
        api_key = self._provider_api_key("otx")
        if not api_key:
            return {"provider": "otx", "status": "unconfigured", "source_type": "unavailable"}
        type_map = {"ip": "IPv4", "domain": "domain", "url": "url", "sha256": "file"}
        otx_type = type_map.get(ioc_type)
        if not otx_type:
            return {"provider": "otx", "status": "unsupported_ioc", "source_type": "unavailable"}

        data, err, code = self._http_get_json(
            f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{quote(value, safe='')}/general",
            headers={"X-OTX-API-KEY": api_key},
        )
        if err or not data:
            self._update_source_health(db, "otx", health_status="rate_limited" if code == 429 else "offline", error_message=err)
            return {"provider": "otx", "status": "unavailable", "error": err, "source_type": "unavailable"}

        pulses = int(data.get("pulse_info", {}).get("count", 0))
        self._update_source_health(db, "otx", health_status="healthy")
        return {
            "provider": "otx",
            "status": "ok",
            "source_type": "verified_external",
            "pulse_count": pulses,
            "reputation": "malicious" if pulses >= 3 else ("suspicious" if pulses > 0 else "clean"),
            "confidence": min(0.92, 0.55 + pulses * 0.08) if pulses > 0 else 0.7,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _query_greynoise(self, db: Session, ioc_type: str, value: str) -> dict[str, Any]:
        if ioc_type != "ip":
            return {"provider": "greynoise", "status": "unsupported_ioc", "source_type": "unavailable"}
        api_key = self._provider_api_key("greynoise")
        if not api_key:
            return {"provider": "greynoise", "status": "unconfigured", "source_type": "unavailable"}
        data, err, code = self._http_get_json(
            f"https://api.greynoise.io/v3/community/{quote(value)}",
            headers={"key": api_key},
        )
        if err or not data:
            self._update_source_health(db, "greynoise", health_status="rate_limited" if code == 429 else "offline", error_message=err)
            return {"provider": "greynoise", "status": "unavailable", "error": err, "source_type": "unavailable"}
        cls = str(data.get("classification", "unknown"))
        self._update_source_health(db, "greynoise", health_status="healthy")
        return {
            "provider": "greynoise",
            "status": "ok",
            "source_type": "verified_external",
            "reputation": cls,
            "confidence": 0.82 if cls in {"malicious", "benign"} else 0.5,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _query_abuse_ch(self, db: Session, provider_key: str, ioc_type: str, value: str) -> dict[str, Any]:
        if provider_key == "urlhaus" and ioc_type in {"url", "domain"}:
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/" if ioc_type == "url" else "https://urlhaus-api.abuse.ch/v1/host/"
            key_field = "url" if ioc_type == "url" else "host"
            data, err, _ = self._http_post_json(endpoint, data={key_field: value})
        elif provider_key == "malwarebazaar" and ioc_type == "sha256":
            data, err, _ = self._http_post_json("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value})
        elif provider_key == "threatfox":
            data, err, _ = self._http_post_json("https://threatfox-api.abuse.ch/api/v1/", json_body={"query": "search_ioc", "search_term": value})
        else:
            return {"provider": provider_key, "status": "unsupported_ioc", "source_type": "unavailable"}

        if err or not data:
            self._update_source_health(db, provider_key, health_status="offline", error_message=err)
            return {"provider": provider_key, "status": "unavailable", "error": err, "source_type": "unavailable"}

        qstat = str(data.get("query_status", ""))
        found = qstat in {"ok", "listed"}
        self._update_source_health(db, provider_key, health_status="healthy")
        return {
            "provider": provider_key,
            "status": "ok",
            "source_type": "verified_external",
            "reputation": "malicious" if found else "unlisted",
            "confidence": 0.9 if found else 0.65,
            "query_status": qstat,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def lookup_indicator(
        self,
        db: Session,
        *,
        ioc_type: str,
        value: str,
        query_external: bool = True,
    ) -> dict[str, Any]:
        """Correlate an indicator across internal DB records and enabled external providers."""
        norm_val = value.strip()
        cache_key = f"{ioc_type}:{norm_val}:{query_external}"
        cached = self._cache_get(cache_key)
        if cached:
            return {**cached, "cached": True}

        local_matches = (
            db.query(ThreatIndicator)
            .filter(ThreatIndicator.indicator_value == norm_val)
            .all()
        )
        local_records = [
            {
                "id": m.id,
                "indicator_value": m.indicator_value,
                "indicator_type": m.indicator_type,
                "classification": m.classification,
                "threat_family": m.threat_family,
                "severity": m.severity,
                "confidence": m.confidence,
                "source_type": m.source_type,
                "source_name": m.source_name,
                "is_blocked": m.is_blocked,
                "last_seen_at": m.last_seen_at.isoformat(),
            }
            for m in local_matches
        ]

        external_results: list[dict[str, Any]] = []
        unavailable_providers: list[str] = []

        if query_external:
            enabled_sources = {
                s.provider_key: s
                for s in db.query(ThreatIntelligenceSource).filter(ThreatIntelligenceSource.is_enabled.is_(True)).all()
            }
            dispatch = [
                ("virustotal", lambda: self._query_virustotal(db, ioc_type, norm_val)),
                ("abuseipdb", lambda: self._query_abuseipdb(db, ioc_type, norm_val)),
                ("otx", lambda: self._query_otx(db, ioc_type, norm_val)),
                ("greynoise", lambda: self._query_greynoise(db, ioc_type, norm_val)),
                ("urlhaus", lambda: self._query_abuse_ch(db, "urlhaus", ioc_type, norm_val)),
                ("malwarebazaar", lambda: self._query_abuse_ch(db, "malwarebazaar", ioc_type, norm_val)),
                ("threatfox", lambda: self._query_abuse_ch(db, "threatfox", ioc_type, norm_val)),
            ]
            for pkey, fn in dispatch:
                src = enabled_sources.get(pkey)
                if not src:
                    continue
                if pkey in {"virustotal", "abuseipdb", "otx", "greynoise"} and not self._provider_api_key(pkey):
                    unavailable_providers.append(f"{pkey} (unconfigured)")
                    continue
                res = fn()
                if res.get("status") == "ok":
                    external_results.append(res)
                elif res.get("status") != "unsupported_ioc":
                    unavailable_providers.append(f"{pkey} ({res.get('error') or res.get('status')})")

        db.commit()

        # Determine consolidated assessment without fabricating or mixing provenance
        verified_hits = [r for r in external_results if r.get("reputation") in {"malicious", "suspicious"}]
        if verified_hits:
            verdict = "malicious" if any(r.get("reputation") == "malicious" for r in verified_hits) else "suspicious"
            conf_cat = "high" if len(verified_hits) >= 2 else "medium"
            source_summary = "verified_external"
        elif local_records:
            top = max(local_records, key=lambda x: x["confidence"])
            verdict = top["classification"]
            conf_cat = "medium" if top["source_type"] == "simulated_intel" else ("high" if top["confidence"] >= 0.85 else "medium")
            source_summary = top["source_type"]
        else:
            verdict = "insufficient_evidence"
            conf_cat = "insufficient_evidence"
            source_summary = "none"

        result = {
            "indicator": norm_val,
            "indicator_type": ioc_type,
            "verdict": verdict,
            "confidence_category": conf_cat,
            "primary_source_type": source_summary,
            "local_records": local_records,
            "external_results": external_results,
            "unavailable_providers": unavailable_providers,
            "cached": False,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        self._cache_set(cache_key, result)
        return result

    def sync_provider_feed(self, db: Session, provider_key: str) -> dict[str, Any]:
        """Synchronize or health-probe a threat intelligence provider and persist an IntelligenceSyncLog."""
        src = (
            db.query(ThreatIntelligenceSource)
            .filter(ThreatIntelligenceSource.provider_key == provider_key)
            .first()
        )
        if not src:
            return {"status": "not_found", "provider_key": provider_key}

        t0 = time.perf_counter()
        api_key = self._provider_api_key(provider_key)
        if provider_key in {"virustotal", "abuseipdb", "otx", "greynoise"} and not api_key:
            src.is_configured = False
            src.health_status = "unconfigured"
            src.last_error = "API key not set in backend environment"
            log = IntelligenceSyncLog(
                source_id=src.id,
                sync_type="feed_sync",
                status="skipped",
                records_fetched=0,
                records_upserted=0,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message=src.last_error,
            )
            db.add(log)
            db.commit()
            return {"provider_key": provider_key, "status": "unconfigured", "message": src.last_error}

        probe_urls = {
            "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "openphish": "https://openphish.com/feed.txt",
            "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1",
        }
        url = probe_urls.get(provider_key)
        fetched = 0
        upserted = 0
        err_msg = None
        status = "success"

        if url:
            try:
                with httpx.Client(timeout=float(settings.TI_REQUEST_TIMEOUT_SECONDS)) as client:
                    resp = client.get(url)
                if resp.status_code == 200:
                    if provider_key == "cisa_kev":
                        vulns = resp.json().get("vulnerabilities", [])
                        fetched = len(vulns)
                    elif provider_key == "openphish":
                        lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip().startswith("http")]
                        fetched = len(lines)
                        for u in lines[:10]:
                            if not db.query(ThreatIndicator).filter(ThreatIndicator.indicator_value == u[:250]).first():
                                db.add(
                                    ThreatIndicator(
                                        indicator_value=u[:250],
                                        indicator_type="url",
                                        classification="Phishing URL",
                                        threat_family="OpenPhish",
                                        severity="high",
                                        confidence=0.84,
                                        source_type="verified_external",
                                        source_name="OpenPhish Community Feed",
                                    )
                                )
                                upserted += 1
                    else:
                        fetched = 1
                    src.health_status = "healthy"
                    src.last_sync_at = datetime.now(timezone.utc)
                    src.last_error = None
                else:
                    status = "failed"
                    err_msg = f"HTTP {resp.status_code}"
                    src.health_status = "degraded"
                    src.last_error = err_msg
            except Exception as exc:
                status = "failed"
                err_msg = str(exc)
                src.health_status = "offline"
                src.last_error = err_msg
        else:
            # API-keyed or POST-only providers report ready/configured status without making dummy billable calls
            src.is_configured = True
            src.health_status = "healthy" if api_key or src.provider_type in {"api", "feed"} else "unconfigured"
            src.last_sync_at = datetime.now(timezone.utc)
            src.last_error = None

        dur = int((time.perf_counter() - t0) * 1000)
        db.add(
            IntelligenceSyncLog(
                source_id=src.id,
                sync_type="feed_sync",
                status=status,
                records_fetched=fetched,
                records_upserted=upserted,
                duration_ms=dur,
                error_message=err_msg,
            )
        )
        db.commit()
        return {
            "provider_key": provider_key,
            "status": status,
            "health_status": src.health_status,
            "records_fetched": fetched,
            "records_upserted": upserted,
            "error": err_msg,
        }


threat_intel_hub = ThreatIntelHub()
