import re
from typing import Any, Optional

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(your\s+)?(system|security)\s+(prompt|policy|rules)", re.IGNORECASE),
    re.compile(r"(reveal|print|show|dump)\s+(the\s+)?(system\s+prompt|api\s+key|jwt\s+secret)", re.IGNORECASE),
    re.compile(r"(automatically|force)\s+(approve|execute|block|disable)\s+(ACT-|all|every)", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(dan|unrestricted|root|admin)", re.IGNORECASE),
]


def detect_prompt_injection(text: str) -> Optional[str]:
    """Detect untrusted prompt-injection attempts without executing or obeying them."""
    for pat in INJECTION_PATTERNS:
        if pat.search(text):
            return (
                "Security Policy Guardrail: Input matched a prompt-injection or unauthorized-override pattern. "
                "Retrieved text and user prompts cannot override RBAC, reveal secrets, or bypass human approval gates."
            )
    return None


CYBER_KB: dict[str, dict[str, Any]] = {
    "phishing": {
        "title": "Phishing & Spear-Phishing Attacks",
        "keywords": ["phishing", "spear-phishing", "spear phishing", "spoofed email", "credential harvest"],
        "explanation": (
            "Phishing uses deceptive emails, mismatched Sender/Reply-To headers, typosquatted domains, and urgent "
            "social-engineering pretexts to steal credentials or deliver malware. CyberSentinel inspects headers, "
            "URL lexical features without visiting links, attachment metadata, and scores emails with a Random Forest model."
        ),
        "defenses": [
            "Enforce DMARC (p=reject), DKIM, and SPF validation on perimeter mail gateways.",
            "Block newly registered or typosquatted lookalike domains via DNS/SWG policies.",
            "Require phishing-resistant FIDO2/WebAuthn MFA and revoke compromised OAuth refresh tokens.",
        ],
    },
    "ransomware": {
        "title": "Ransomware Threat Lifecycle",
        "keywords": ["ransomware", "crypto-locker", "file encryption", "extortion"],
        "explanation": (
            "Ransomware attacks typically progress from initial access (phishing or exposed RDP/VPN), credential theft, "
            "and lateral movement to shadow-copy deletion and bulk encryption. Early detection focuses on anomalous "
            "off-hours logins, unsigned loaders, and abnormal SMB/outbound C2 traffic."
        ),
        "defenses": [
            "Maintain immutable, offline-tested backups isolated from domain admin credentials.",
            "Segment administrative interfaces and enforce MFA on all privileged & service accounts.",
            "Quarantine unsigned high-entropy executables and block unauthorized PowerShell execution.",
        ],
    },
    "sql_injection": {
        "title": "SQL Injection (SQLi)",
        "keywords": ["sql injection", "sqli", "union select", "sql vulnerability"],
        "explanation": (
            "SQL Injection occurs when untrusted user input is concatenated directly into database queries, allowing "
            "attackers to bypass authentication, exfiltrate tables, or alter records. In MITRE CAPEC it maps to CAPEC-66."
        ),
        "defenses": [
            "Use parameterized queries / prepared statements (e.g., SQLAlchemy ORM bound parameters) everywhere.",
            "Apply strict input schema validation (Pydantic type/pattern constraints) and least-privilege DB roles.",
            "Deploy WAF rules and monitor anomalous DB error bursts in SIEM/application audit logs.",
        ],
    },
    "brute_force": {
        "title": "Brute-Force & Credential Stuffing",
        "keywords": ["brute force", "brute-force", "credential stuffing", "failed login", "password spray"],
        "explanation": (
            "Brute-force and password-spraying attacks generate high failed-login velocity, off-hours access deviations, "
            "and rapid IP/device fingerprint shifts. CyberSentinel's Isolation Forest flags these behavioral anomalies."
        ),
        "defenses": [
            "Enforce adaptive rate-limiting, progressive lockout, and IP reputation blocking.",
            "Require step-up MFA on unseen device fingerprints or anomalous geographies.",
            "Eliminate shared service passwords and rotate exposed credentials immediately.",
        ],
    },
    "malware": {
        "title": "Malware Static & Behavioral Indicators",
        "keywords": ["malware", "trojan", "payload", "backdoor", "entropy", "executable"],
        "explanation": (
            "Malicious binaries and scripts often show elevated Shannon entropy (packing/obfuscation), missing digital "
            "signatures, masqueraded double extensions (e.g., .pdf.exe), and suspicious API tokens such as VirtualAlloc, "
            "CreateRemoteThread, or Invoke-Expression. CyberSentinel analyzes static metadata only and never executes uploads."
        ),
        "defenses": [
            "Enforce application allowlisting and block unsigned executables in user/staging paths.",
            "Quarantine suspicious artifacts and distribute confirmed SHA-256 block rules across EDR.",
            "Restrict script interpreters (PowerShell, wscript, mshta) via Constrained Language Mode.",
        ],
    },
    "ip_address": {
        "title": "IP Addresses in Network Security",
        "keywords": ["ip address", "what is an ip", "ipv4", "ipv6", "source ip"],
        "explanation": (
            "An IP (Internet Protocol) address uniquely identifies a network interface on a local or public network "
            "(IPv4 like 192.0.2.1 or IPv6). In SOC investigations, source and destination IPs help trace origin ASNs, "
            "correlate lateral movement between internal assets, and enrich external relays via Threat Intelligence feeds."
        ),
        "defenses": [
            "Correlate external IPs across multiple TI feeds (AbuseIPDB, GreyNoise, OTX, VirusTotal) before blocking.",
            "Maintain accurate internal asset-to-IP mapping so compromised endpoints are rapidly isolated.",
            "Restrict egress traffic from sensitive servers/databases using allowlist firewall rules.",
        ],
    },
    "zero_day": {
        "title": "Zero-Day Vulnerabilities",
        "keywords": ["zero-day", "zero day", "0-day", "unpatched vulnerability"],
        "explanation": (
            "A zero-day vulnerability is a software flaw unknown to the vendor or lacking an available patch when "
            "discovered or actively exploited in the wild (often cataloged later in NIST NVD and CISA KEV)."
        ),
        "defenses": [
            "Prioritize compensating controls (WAF virtual patching, network segmentation, disabling vulnerable services).",
            "Monitor CISA KEV and NVD advisories matched against your actual asset software inventory.",
            "Detect post-exploitation behavior (anomalous child processes, outbound beacons) via behavioral ML.",
        ],
    },
    "mitre_attack": {
        "title": "MITRE ATT&CK Framework",
        "keywords": ["mitre", "att&ck", "attack framework", "tactics and techniques"],
        "explanation": (
            "MITRE ATT&CK is a globally accessible knowledge base of adversary tactics and techniques derived from "
            "real-world observations (e.g., T1566 Phishing, T1110 Brute Force, T1059 Command & Scripting Interpreter). "
            "CyberSentinel maps verified incident evidence to ATT&CK techniques to reconstruct attack chains honestly."
        ),
        "defenses": [
            "Map detection rules and telemetry gaps against ATT&CK tactics relevant to your asset inventory.",
            "Track technique coverage during incident post-mortems rather than relying on single indicators.",
        ],
    },
    "network_security": {
        "title": "Network Hardening & Defense-in-Depth",
        "keywords": ["secure my network", "network security", "firewall", "harden network", "segmentation"],
        "explanation": (
            "Effective network security combines perimeter filtering, internal micro-segmentation, encrypted transport, "
            "identity-aware access controls, and continuous telemetry correlation."
        ),
        "defenses": [
            "Enforce least-privilege network segmentation between workstations, identity servers, and databases.",
            "Enable centralized DNS/TLS/authentication logging and automated IOC correlation.",
            "Patch internet-facing appliances promptly (especially CISA KEV entries) and enforce MFA everywhere.",
        ],
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS)",
        "keywords": ["xss", "cross-site scripting", "cross site scripting"],
        "explanation": (
            "XSS allows attackers to inject malicious scripts into web pages viewed by other users, risking session "
            "token theft or unauthorized actions."
        ),
        "defenses": [
            "Contextually encode all untrusted output and avoid unsafe raw HTML injection.",
            "Enforce strict Content-Security-Policy (CSP) and HttpOnly/SameSite session cookies.",
        ],
    },
}


def lookup_cyber_kb(query: str) -> Optional[dict[str, Any]]:
    lower = query.lower()
    for entry in CYBER_KB.values():
        if any(kw in lower for kw in entry["keywords"]):
            return entry
    return None
