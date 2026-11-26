import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any
import joblib
import numpy as np
import pandas as pd
from app.core.config import get_settings

SUSPICIOUS_KEYWORDS = [
    "urgent",
    "verify",
    "password",
    "suspended",
    "wire",
    "login",
    "invoice",
    "oauth",
    "confirm",
    "reset",
    "immediately",
    "account",
    "security alert",
    "bank",
]

MALWARE_SUSPICIOUS_STRINGS = [
    "virtualalloc",
    "createremotethread",
    "powershell",
    "cmd.exe",
    "wscript",
    "frombase64string",
    "urldownloadtofile",
    "invoke-expression",
    "shellexecute",
    "regwrite",
    "whoami",
    "mimikatz",
]

EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".msi", ".com"}
SCRIPT_EXTS = {".ps1", ".vbs", ".js", ".jse", ".hta", ".wsf", ".py", ".sh"}
URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
IP_URL_REGEX = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probs = freq[freq > 0] / len(data)
    return round(float(-np.sum(probs * np.log2(probs))), 3)


class MLEngine:
    """Loads Joblib models and serves predictions with transparent fallback handling."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self.models_dir: Path = self.settings.ml_models_path
        self.phishing_model = None
        self.intrusion_model = None
        self.intrusion_scaler = None
        self.malware_model = None
        self.metrics: dict[str, Any] = {}
        self.load_models()

    def load_models(self) -> None:
        self.phishing_model = self._safe_load("phishing_rf.joblib")
        self.intrusion_model = self._safe_load("intrusion_if.joblib")
        self.intrusion_scaler = self._safe_load("intrusion_scaler.joblib")
        self.malware_model = self._safe_load("malware_rf.joblib")
        self.metrics = {
            "phishing": self._safe_json("phishing_metrics.json"),
            "intrusion": self._safe_json("intrusion_metrics.json"),
            "malware": self._safe_json("malware_metrics.json"),
        }

    def _safe_load(self, filename: str):
        path = self.models_dir / filename
        if path.exists():
            try:
                return joblib.load(path)
            except Exception:
                return None
        return None

    def _safe_json(self, filename: str) -> dict[str, Any] | None:
        path = self.models_dir / filename
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    def get_models_status(self) -> dict[str, Any]:
        return {
            "phishing_rf": {
                "available": self.phishing_model is not None,
                "algorithm": "RandomForestClassifier",
                "metrics": self.metrics.get("phishing"),
            },
            "intrusion_if": {
                "available": self.intrusion_model is not None and self.intrusion_scaler is not None,
                "algorithm": "IsolationForest",
                "metrics": self.metrics.get("intrusion"),
            },
            "malware_rf": {
                "available": self.malware_model is not None,
                "algorithm": "RandomForestClassifier",
                "metrics": self.metrics.get("malware"),
            },
        }

    def extract_phishing_features(
        self, sender: str, reply_to: str, subject: str, body: str, urls: list[str]
    ) -> dict[str, Any]:
        combined = f"{subject}\n{body}".lower()
        found_urls = list(dict.fromkeys(urls + URL_REGEX.findall(body)))
        primary_url = found_urls[0] if found_urls else ""

        domain_part = ""
        if "://" in primary_url:
            domain_part = primary_url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]

        sender_domain = sender.split("@")[-1].lower().strip() if "@" in sender else ""
        reply_domain = reply_to.split("@")[-1].lower().strip() if "@" in reply_to else sender_domain

        keyword_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in combined]
        special_chars = sum(primary_url.count(c) for c in "@-?=&%_.")

        features = {
            "url_length": len(primary_url),
            "url_special_char_count": special_chars,
            "has_https": 1 if primary_url.lower().startswith("https://") else 0,
            "num_subdomains": max(0, domain_part.count(".") - 1) if domain_part else 0,
            "domain_has_digits": 1 if any(ch.isdigit() for ch in domain_part) else 0,
            "sender_domain_mismatch": 1 if (sender_domain and reply_domain and sender_domain != reply_domain) else 0,
            "suspicious_keyword_freq": len(keyword_hits),
            "has_ip_in_url": 1 if any(IP_URL_REGEX.search(u) for u in found_urls) else 0,
            "url_count": len(found_urls),
            "exclamation_count": subject.count("!") + body.count("!"),
        }
        return {
            "features": features,
            "extracted_urls": found_urls,
            "keyword_hits": keyword_hits,
            "sender_domain": sender_domain,
            "reply_domain": reply_domain,
        }

    def predict_phishing(
        self, sender: str, reply_to: str, subject: str, body: str, urls: list[str]
    ) -> dict[str, Any]:
        ext = self.extract_phishing_features(sender, reply_to, subject, body, urls)
        feat = ext["features"]

        if self.phishing_model is not None:
            df = pd.DataFrame([feat])
            probs = self.phishing_model.predict_proba(df)[0]
            phish_prob = float(probs[1])
            label = "phishing" if phish_prob >= 0.5 else "legitimate"
            importances = (
                self.metrics.get("phishing", {}).get("feature_importances")
                or {}
            )
            return {
                "prediction": label,
                "probability": round(phish_prob, 4),
                "risk_score": round(phish_prob * 100, 1),
                "prediction_source": "ml_model",
                "model_name": "phishing_random_forest",
                "feature_values": feat,
                "feature_importance": importances,
                "extracted_urls": ext["extracted_urls"],
                "keyword_hits": ext["keyword_hits"],
                "domain_mismatch": bool(feat["sender_domain_mismatch"]),
            }

        # Deterministic rule fallback when model file is unavailable
        score = 0.12
        if feat["sender_domain_mismatch"]:
            score += 0.30
        if feat["url_count"] > 0 and not feat["has_https"]:
            score += 0.22
        if feat["domain_has_digits"]:
            score += 0.14
        score += min(0.28, feat["suspicious_keyword_freq"] * 0.06)
        prob = round(min(0.98, score), 4)
        return {
            "prediction": "phishing" if prob >= 0.5 else "legitimate",
            "probability": prob,
            "risk_score": round(prob * 100, 1),
            "prediction_source": "rule_fallback",
            "model_name": "deterministic_phishing_rules",
            "feature_values": feat,
            "feature_importance": {},
            "extracted_urls": ext["extracted_urls"],
            "keyword_hits": ext["keyword_hits"],
            "domain_mismatch": bool(feat["sender_domain_mismatch"]),
        }

    def predict_intrusion(self, payload: dict[str, Any]) -> dict[str, Any]:
        feat = {
            "failed_login_freq": int(payload.get("failed_login_freq", 0)),
            "login_hour_deviation": float(payload.get("login_hour_deviation", 0.0)),
            "ip_change_freq": int(payload.get("ip_change_freq", 0)),
            "device_change_freq": int(payload.get("device_change_freq", 0)),
            "access_pattern_deviation": float(payload.get("access_pattern_deviation", 0.1)),
            "session_velocity_score": float(payload.get("session_velocity_score", 1.0)),
        }

        indicators: list[str] = []
        if feat["failed_login_freq"] >= 5:
            indicators.append(f"High failed login burst ({feat['failed_login_freq']} attempts)")
        if feat["login_hour_deviation"] >= 3.5:
            indicators.append(f"Off-hours login deviation ({feat['login_hour_deviation']}h)")
        if feat["ip_change_freq"] >= 2:
            indicators.append(f"Rapid IP shifts ({feat['ip_change_freq']} distinct IPs)")
        if feat["device_change_freq"] >= 1:
            indicators.append(f"Unseen device changes ({feat['device_change_freq']})")
        if feat["access_pattern_deviation"] >= 0.5:
            indicators.append("Privilege/resource access pattern deviation")

        if self.intrusion_model is not None and self.intrusion_scaler is not None:
            df = pd.DataFrame([feat])
            scaled = self.intrusion_scaler.transform(df)
            raw_pred = int(self.intrusion_model.predict(scaled)[0])  # -1 anomalous, 1 normal
            raw_score = float(self.intrusion_model.decision_function(scaled)[0])
            # Normalize decision score into 0..1 anomaly intensity
            anomaly_score = round(float(1.0 / (1.0 + math.exp(raw_score * 6.0))), 4)
            is_anom = raw_pred == -1 or anomaly_score >= 0.55
            return {
                "prediction": "anomalous" if is_anom else "normal",
                "anomaly_score": anomaly_score,
                "risk_score": round(anomaly_score * 100, 1),
                "prediction_source": "ml_model",
                "model_name": "intrusion_isolation_forest",
                "feature_values": feat,
                "indicators": indicators,
            }

        score = min(
            0.97,
            0.10
            + feat["failed_login_freq"] * 0.03
            + feat["login_hour_deviation"] * 0.04
            + feat["ip_change_freq"] * 0.08
            + feat["access_pattern_deviation"] * 0.35,
        )
        return {
            "prediction": "anomalous" if score >= 0.55 else "normal",
            "anomaly_score": round(score, 4),
            "risk_score": round(score * 100, 1),
            "prediction_source": "rule_fallback",
            "model_name": "deterministic_intrusion_rules",
            "feature_values": feat,
            "indicators": indicators,
        }

    def predict_malware_static(
        self,
        *,
        filename: str,
        file_bytes: bytes | None = None,
        file_size_kb: int | None = None,
        is_signed: bool = False,
        known_malicious_hash: bool = False,
        static_strings_text: str = "",
    ) -> dict[str, Any]:
        """Strictly static metadata analysis. Never executes uploaded content."""
        lower_name = filename.lower().strip()
        parts = lower_name.split(".")
        ext = f".{parts[-1]}" if len(parts) > 1 else ""
        double_ext = 1 if len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "txt", "jpg"} else 0

        if file_bytes is not None:
            sha256_hash = hashlib.sha256(file_bytes).hexdigest()
            size_kb = max(1, len(file_bytes) // 1024)
            entropy = _shannon_entropy(file_bytes)
            decoded_text = file_bytes[:131072].decode("latin-1", errors="ignore").lower()
        else:
            sha256_hash = hashlib.sha256(filename.encode("utf-8")).hexdigest()
            size_kb = max(1, file_size_kb or 128)
            entropy = 6.8 if ext in EXECUTABLE_EXTS else 4.2
            decoded_text = static_strings_text.lower()

        combined_text = f"{decoded_text}\n{static_strings_text.lower()}"
        matched_strings = [s for s in MALWARE_SUSPICIOUS_STRINGS if s in combined_text]

        feat = {
            "file_size_kb": int(size_kb),
            "is_executable_ext": 1 if ext in EXECUTABLE_EXTS else 0,
            "is_script_ext": 1 if ext in SCRIPT_EXTS else 0,
            "shannon_entropy": float(entropy),
            "is_signed": 1 if is_signed else 0,
            "suspicious_string_count": len(matched_strings),
            "double_extension": double_ext,
            "hash_known_malicious": 1 if known_malicious_hash else 0,
        }

        indicators: list[str] = []
        if feat["is_executable_ext"]:
            indicators.append(f"Executable file extension ({ext})")
        if feat["is_script_ext"]:
            indicators.append(f"Active script extension ({ext})")
        if feat["shannon_entropy"] >= 6.5:
            indicators.append(f"Elevated Shannon entropy ({feat['shannon_entropy']}) suggesting packing/obfuscation")
        if not feat["is_signed"]:
            indicators.append("File lacks valid digital signature")
        if matched_strings:
            indicators.append(f"Suspicious static API/command tokens: {', '.join(matched_strings[:5])}")
        if double_ext:
            indicators.append("Masqueraded double file extension detected")
        if known_malicious_hash:
            indicators.append("SHA-256 matched known malicious indicator table")

        if self.malware_model is not None:
            df = pd.DataFrame([feat])
            probs = self.malware_model.predict_proba(df)[0]
            mal_prob = float(probs[1])
            importances = self.metrics.get("malware", {}).get("feature_importances") or {}
            return {
                "filename": filename,
                "sha256": sha256_hash,
                "extension": ext or "none",
                "prediction": "suspicious" if mal_prob >= 0.5 else "benign",
                "probability": round(mal_prob, 4),
                "risk_score": round(mal_prob * 100, 1),
                "prediction_source": "ml_model",
                "model_name": "malware_random_forest",
                "feature_values": feat,
                "feature_importance": importances,
                "indicators": indicators,
                "matched_strings": matched_strings,
            }

        score = min(
            0.97,
            0.10
            + feat["is_executable_ext"] * 0.25
            + feat["is_script_ext"] * 0.20
            + (0.20 if feat["shannon_entropy"] >= 6.5 else 0.0)
            + (0.12 if not feat["is_signed"] else 0.0)
            + min(0.25, len(matched_strings) * 0.05)
            + feat["hash_known_malicious"] * 0.35,
        )
        return {
            "filename": filename,
            "sha256": sha256_hash,
            "extension": ext or "none",
            "prediction": "suspicious" if score >= 0.5 else "benign",
            "probability": round(score, 4),
            "risk_score": round(score * 100, 1),
            "prediction_source": "rule_fallback",
            "model_name": "deterministic_malware_rules",
            "feature_values": feat,
            "feature_importance": {},
            "indicators": indicators,
            "matched_strings": matched_strings,
        }


ml_engine = MLEngine()
