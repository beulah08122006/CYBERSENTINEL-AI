from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.database.session import SessionLocal
from app.models import (
    AgentExecution,
    AgentFinding,
    AgentTask,
    ApplicationSetting,
    Asset,
    AuditLog,
    ChatAgentCall,
    ChatContext,
    ChatMessage,
    ChatSession,
    Dataset,
    DatasetRecordMetadata,
    DatasetVersion,
    Incident,
    InvestigationLog,
    ModelEvaluation,
    ModelRegistry,
    ModelTrainingRun,
    NetworkConnection,
    NetworkNode,
    Notification,
    Permission,
    ResponseAction,
    ResponseApproval,
    Role,
    SecurityEvent,
    ThreatIndicator,
    ThreatIntelligenceSource,
    User,
)
from app.security.auth import hash_password


def _seed_phase2_extensions(db: Session) -> dict[str, int]:
    """Idempotently seed Phase 2 governance, TI provider, dataset, model, and approval tables."""
    now = datetime.now(timezone.utc)
    added = {"permissions": 0, "ti_sources": 0, "datasets": 0, "models": 0, "approvals": 0}

    # Permissions catalog
    if db.query(Permission).count() == 0:
        perms = [
            Permission(code="dashboard:read", name="Read SOC Dashboard", category="telemetry", description="View command center KPIs and trends"),
            Permission(code="events:ingest", name="Ingest Security Events", category="telemetry", description="Submit manual, imported, or test security events"),
            Permission(code="incidents:read", name="Read Incidents", category="investigation", description="View incidents, evidence, and timelines"),
            Permission(code="incidents:write", name="Manage Incidents", category="investigation", description="Update incident status and add investigation notes"),
            Permission(code="agents:execute", name="Execute AI Agents", category="agents", description="Dispatch 7-agent LangGraph investigation workflows"),
            Permission(code="responses:approve", name="Approve Containment", category="response", description="Approve or reject human-gated containment actions"),
            Permission(code="intel:manage", name="Manage Threat Intel", category="intelligence", description="Add IOCs, toggle blocks, and sync external providers"),
            Permission(code="datasets:manage", name="Manage Datasets & ML", category="ml", description="Ingest datasets, inspect quality, and retrain ML models"),
            Permission(code="admin:users", name="Manage Users & RBAC", category="admin", description="Create users and assign roles"),
            Permission(code="admin:settings", name="Manage Settings", category="admin", description="Modify application settings and inspect evaluations"),
        ]
        db.add_all(perms)
        added["permissions"] = len(perms)

    # Threat Intelligence Sources (all 11 configured/available integrations)
    if db.query(ThreatIntelligenceSource).count() == 0:
        from app.core.config import get_settings
        cfg = get_settings()
        sources = [
            ("virustotal", "VirusTotal v3", "api", bool(cfg.VIRUSTOTAL_API_KEY.strip()), "4 req/min (public) / standard quota", {"supports": ["ip", "domain", "url", "sha256"]}),
            ("abuseipdb", "AbuseIPDB v2", "api", bool(cfg.ABUSEIPDB_API_KEY.strip()), "1000 checks/day (free tier)", {"supports": ["ip"]}),
            ("otx", "AlienVault OTX", "api", bool(cfg.OTX_API_KEY.strip()), "Rate limited per API key", {"supports": ["ip", "domain", "url", "sha256"]}),
            ("greynoise", "GreyNoise Community/Enterprise", "api", bool(cfg.GREYNOISE_API_KEY.strip()), "50 req/week community", {"supports": ["ip"]}),
            ("phishtank", "PhishTank", "feed", True, "Public feed / optional API key", {"supports": ["url"]}),
            ("openphish", "OpenPhish Community Feed", "feed", True, "12-hour feed refresh", {"supports": ["url", "domain"]}),
            ("urlhaus", "abuse.ch URLhaus", "api", True, "No key required for public API", {"supports": ["url", "domain"]}),
            ("malwarebazaar", "abuse.ch MalwareBazaar", "api", True, "No key required for hash lookup", {"supports": ["sha256"]}),
            ("threatfox", "abuse.ch ThreatFox", "api", True, "No key required for IOC lookup", {"supports": ["ip", "domain", "url", "sha256"]}),
            ("nvd", "NIST NVD CVE API v2", "cve", True, "5 req/30s without key; 50 req/30s with key", {"supports": ["cve"]}),
            ("cisa_kev", "CISA Known Exploited Vulnerabilities", "cve", True, "Public JSON catalog", {"supports": ["cve"]}),
        ]
        for key, name, ptype, is_conf, rate_note, extra in sources:
            db.add(
                ThreatIntelligenceSource(
                    provider_key=key,
                    display_name=name,
                    provider_type=ptype,
                    is_enabled=True,
                    is_configured=is_conf,
                    health_status="ready" if is_conf else "unconfigured",
                    rate_limit_note=rate_note,
                    config_json=extra,
                )
            )
        added["ti_sources"] = len(sources)

    # Backfill evidence_id on seeded AgentFindings if missing
    for idx, f in enumerate(db.query(AgentFinding).filter(AgentFinding.evidence_id.is_(None)).all(), start=1):
        f.evidence_id = f"EVD-SEED-{idx:03d}"
        f.confidence_category = "high" if f.confidence >= 0.85 else ("medium" if f.confidence >= 0.6 else "low")
        f.verification_status = "verified"

    # Backfill ResponseApproval for pre-seeded approved ACT-004
    act4 = db.query(ResponseAction).filter(ResponseAction.action_code == "ACT-004").first()
    if act4 and db.query(ResponseApproval).filter(ResponseApproval.response_action_id == act4.id).count() == 0:
        db.add(
            ResponseApproval(
                response_action_id=act4.id,
                incident_id=act4.incident_id,
                reviewer_id=act4.reviewed_by_id,
                reviewer_username="admin",
                reviewer_role="admin",
                decision="approved",
                notes=act4.review_notes or "Approved during morning SOC standup",
                ip_address="10.20.1.5",
                created_at=act4.reviewed_at or now,
            )
        )
        added["approvals"] = 1

    # Seed baseline Dataset & Model Registry entries referencing existing CSV/Joblib files
    if db.query(Dataset).count() == 0:
        ds_specs = [
            ("DS-PHISH-01", "Phishing Email & URL Feature Corpus", "phishing", "CyberSentinel Curated Baseline (UCI/PhishTank schema)", "Open Evaluation License", "phishing_dataset.csv", 1200, {"0": 600, "1": 600}, 900, 300),
            ("DS-INTRUSION-01", "Authentication & Flow Anomaly Corpus", "intrusion", "CyberSentinel Curated Baseline (CIC-IDS/UNSW schema)", "Open Evaluation License", "intrusion_dataset.csv", 1000, {"0": 800, "1": 200}, 560, 300),
            ("DS-MALWARE-01", "Static PE & Script Metadata Corpus", "malware", "CyberSentinel Curated Baseline (EMBER/BODMAS schema)", "Open Evaluation License", "malware_dataset.csv", 1000, {"0": 500, "1": 500}, 750, 250),
        ]
        for code, name, dom, src, lic, fname, rec_cnt, ldist, tr_cnt, te_cnt in ds_specs:
            ds = Dataset(
                dataset_code=code,
                name=name,
                domain=dom,
                source_name=src,
                license_info=lic,
                description=f"Baseline structured feature corpus for {dom} detection.",
                current_version="1.0.0",
                status="ready",
            )
            db.add(ds)
            db.flush()
            ver = DatasetVersion(
                dataset_id=ds.id,
                version_tag="1.0.0",
                file_path=f"app/ml/datasets/{fname}",
                record_count=rec_cnt,
                label_distribution_json=ldist,
                missing_values_count=0,
                duplicate_count=0,
                quality_status="passed",
                split_strategy="stratified_holdout",
                train_count=tr_cnt,
                test_count=te_cnt,
                provenance_notes="Pre-upgrade baseline corpus; ready for Phase 4-5 real-schema enrichment and re-evaluation.",
            )
            db.add(ver)
            db.flush()
            db.add(
                DatasetRecordMetadata(
                    version_id=ver.id,
                    schema_columns_json=[],
                    feature_stats_json={},
                    validation_errors_json=[],
                    imbalance_ratio=round(max(ldist.values()) / max(1, min(ldist.values())), 2),
                )
            )
        added["datasets"] = len(ds_specs)

    if db.query(ModelRegistry).count() == 0:
        dvs = {d.domain: d for d in db.query(Dataset).all()}
        m_specs = [
            ("phishing_rf", "Phishing Random Forest Classifier", "phishing", "RandomForestClassifier", "app/ml/models/phishing_rf.joblib"),
            ("intrusion_if", "Intrusion Isolation Forest Detector", "intrusion", "IsolationForest", "app/ml/models/intrusion_if.joblib"),
            ("malware_rf", "Malware Static Random Forest Classifier", "malware", "RandomForestClassifier", "app/ml/models/malware_rf.joblib"),
        ]
        for key, name, dom, alg, path in m_specs:
            ds = dvs.get(dom)
            dv = db.query(DatasetVersion).filter(DatasetVersion.dataset_id == ds.id).first() if ds else None
            db.add(
                ModelRegistry(
                    model_key=key,
                    display_name=name,
                    domain=dom,
                    algorithm=alg,
                    current_version="2.0.0",
                    artifact_path=path,
                    dataset_version_id=dv.id if dv else None,
                    status="active",
                    is_production=True,
                    last_trained_at=now,
                )
            )
        added["models"] = len(m_specs)

    db.commit()

    # Sync real dataset stats & seed ModelTrainingRun/Evaluation from current JSON metrics if empty
    from app.ml.services.ml_engine import ml_engine
    from app.ml.training.train_all import persist_model_evaluation_to_db
    from app.services.dataset_service import sync_existing_datasets_metadata

    sync_existing_datasets_metadata(db)
    if db.query(ModelTrainingRun).count() == 0:
        key_map = {"phishing": "phishing_rf", "intrusion": "intrusion_if", "malware": "malware_rf"}
        for dom, mkey in key_map.items():
            metrics = ml_engine.metrics.get(dom)
            if metrics:
                persist_model_evaluation_to_db(db, model_key=mkey, metrics=metrics, notes="Initial baseline evaluation")

    return added


def seed_database(db: Session) -> dict[str, int]:
    """Idempotently seed CyberSentinel AI demo SOC data into MySQL."""
    if db.query(Role).count() > 0:
        ext = _seed_phase2_extensions(db)
        return {"status": 0, "message": 1, **ext}

    now = datetime.now(timezone.utc)

    # 1. Roles
    admin_role = Role(
        name="admin",
        description="Full SOC & Platform Administration",
        permissions_json={
            "view_all": True,
            "investigate": True,
            "approve_responses": True,
            "manage_users": True,
            "manage_settings": True,
            "export_reports": True,
        },
    )
    analyst_role = Role(
        name="analyst",
        description="Tier-2/Tier-3 SOC Security Analyst",
        permissions_json={
            "view_all": True,
            "investigate": True,
            "approve_responses": True,
            "manage_users": False,
            "manage_settings": False,
            "export_reports": True,
        },
    )
    viewer_role = Role(
        name="viewer",
        description="Read-Only Executive & Compliance Observer",
        permissions_json={
            "view_all": True,
            "investigate": False,
            "approve_responses": False,
            "manage_users": False,
            "manage_settings": False,
            "export_reports": True,
        },
    )
    db.add_all([admin_role, analyst_role, viewer_role])
    db.flush()

    # 2. Users
    admin_user = User(
        username="admin",
        email="admin@cybersentinel.local",
        full_name="Elena Vance (SOC Lead)",
        password_hash=hash_password("SentinelAdmin!2026"),
        role_id=admin_role.id,
        is_active=True,
        last_login_at=now - timedelta(hours=1),
    )
    analyst_user = User(
        username="analyst",
        email="analyst@cybersentinel.local",
        full_name="Marcus Chen (Tier-3 Analyst)",
        password_hash=hash_password("SentinelAnalyst!2026"),
        role_id=analyst_role.id,
        is_active=True,
        last_login_at=now - timedelta(minutes=28),
    )
    viewer_user = User(
        username="viewer",
        email="viewer@cybersentinel.local",
        full_name="Priya Nair (Compliance Auditor)",
        password_hash=hash_password("SentinelViewer!2026"),
        role_id=viewer_role.id,
        is_active=True,
    )
    db.add_all([admin_user, analyst_user, viewer_user])
    db.flush()

    # 3. Assets
    assets = [
        Asset(
            asset_code="AST-GW-01",
            name="Perimeter Mail Gateway",
            asset_type="network_appliance",
            hostname="mx-edge-01.corp.local",
            ip_address="10.10.1.10",
            owner="NetSec Team",
            department="Infrastructure",
            criticality="critical",
            risk_score=78.0,
            status="monitoring",
            os_platform="Hardened Linux 6.1",
        ),
        Asset(
            asset_code="AST-SRV-01",
            name="Identity & SSO Core Server",
            asset_type="server",
            hostname="idp-core-01.corp.local",
            ip_address="10.20.4.15",
            owner="IAM Operations",
            department="Security",
            criticality="critical",
            risk_score=84.5,
            status="alerting",
            os_platform="Ubuntu 24.04 LTS",
        ),
        Asset(
            asset_code="AST-EP-104",
            name="Finance VP Workstation",
            asset_type="endpoint",
            hostname="fin-ws-104.corp.local",
            ip_address="10.30.18.104",
            owner="r.keller@corp.local",
            department="Finance",
            criticality="high",
            risk_score=91.0,
            status="at_risk",
            os_platform="Windows 11 Enterprise",
        ),
        Asset(
            asset_code="AST-DB-02",
            name="Treasury Ledger Database",
            asset_type="database",
            hostname="pg-treasury-02.corp.local",
            ip_address="10.40.8.22",
            owner="Data Platform",
            department="Finance",
            criticality="critical",
            risk_score=34.0,
            status="healthy",
            os_platform="RHEL 9.3",
        ),
        Asset(
            asset_code="AST-ACCT-88",
            name="Privileged Service Account svc-backup",
            asset_type="account",
            hostname="ad.corp.local",
            ip_address="10.20.4.20",
            owner="Infrastructure Ops",
            department="IT",
            criticality="high",
            risk_score=67.0,
            status="monitoring",
            os_platform="Active Directory",
        ),
        Asset(
            asset_code="AST-EP-219",
            name="DevOps Build Runner",
            asset_type="endpoint",
            hostname="ci-runner-219.corp.local",
            ip_address="10.50.12.219",
            owner="Platform Eng",
            department="Engineering",
            criticality="medium",
            risk_score=46.0,
            status="healthy",
            os_platform="Ubuntu 22.04 LTS",
        ),
    ]
    db.add_all(assets)
    db.flush()

    # 4. Security Events (across past 7 days for real trend analytics)
    events = [
        SecurityEvent(
            event_code="EVT-2026-1001",
            event_type="phishing",
            source_ip="185.220.101.44",
            destination_ip="10.10.1.10",
            user_identifier="r.keller@corp.local",
            asset_id=assets[2].id,
            severity="critical",
            title="Spear-phishing email with lookalike SSO credential harvest URL",
            raw_payload_json={
                "sender": "security-alerts@micr0soft-sso-verify.com",
                "reply_to": "auth-desk@external-relay.ru",
                "subject": "URGENT: Immediate Password Reset & Wire Approval Required",
                "urls": ["http://micr0soft-sso-verify.com/login/oauth?token=99182"],
                "demo_label": "Demo Seeded Telemetry",
            },
            ml_prediction_json={"label": "phishing", "probability": 0.94, "source": "ml_model"},
            status="escalated",
            detected_at=now - timedelta(hours=3),
        ),
        SecurityEvent(
            event_code="EVT-2026-1002",
            event_type="intrusion",
            source_ip="91.132.147.88",
            destination_ip="10.20.4.15",
            user_identifier="svc-backup",
            asset_id=assets[1].id,
            severity="high",
            title="Anomalous off-hours privilege login after 18 failed attempts",
            raw_payload_json={
                "failed_logins": 18,
                "login_hour": 3,
                "ip_changes": 4,
                "device_changes": 2,
                "geo_origin": "Eastern Europe ASN-49981",
            },
            ml_prediction_json={"label": "anomalous", "anomaly_score": 0.87, "source": "ml_model"},
            status="escalated",
            detected_at=now - timedelta(hours=7),
        ),
        SecurityEvent(
            event_code="EVT-2026-1003",
            event_type="malware",
            source_ip="10.50.12.219",
            destination_ip="10.50.12.1",
            user_identifier="ci-service",
            asset_id=assets[5].id,
            severity="high",
            title="Suspicious unsigned PowerShell/PE loader flagged in build staging",
            raw_payload_json={
                "filename": "invoice_macro_updater.exe",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "file_size_bytes": 482304,
                "extension": ".exe",
                "entropy": 7.64,
            },
            ml_prediction_json={"label": "suspicious", "probability": 0.91, "source": "ml_model"},
            status="investigating",
            detected_at=now - timedelta(hours=14),
        ),
        SecurityEvent(
            event_code="EVT-2026-1004",
            event_type="network",
            source_ip="10.30.18.104",
            destination_ip="198.51.100.77",
            user_identifier="r.keller@corp.local",
            asset_id=assets[2].id,
            severity="medium",
            title="Out-of-baseline DNS/HTTPS beacon to uncategorized host",
            raw_payload_json={"port": 8443, "protocol": "HTTPS", "bytes_out": 245760},
            ml_prediction_json={"label": "anomalous", "anomaly_score": 0.68, "source": "ml_model"},
            status="investigating",
            detected_at=now - timedelta(days=1, hours=2),
        ),
        SecurityEvent(
            event_code="EVT-2026-1005",
            event_type="phishing",
            source_ip="203.0.113.55",
            destination_ip="10.10.1.10",
            user_identifier="ap-team@corp.local",
            asset_id=assets[0].id,
            severity="low",
            title="Quarantined vendor invoice spoof attempt",
            raw_payload_json={
                "sender": "billing@trusted-vendor-support.xyz",
                "subject": "Updated Bank Routing Details",
                "urls": ["https://trusted-vendor-support.xyz/doc"],
            },
            ml_prediction_json={"label": "phishing", "probability": 0.81, "source": "ml_model"},
            status="resolved",
            detected_at=now - timedelta(days=2, hours=5),
        ),
        SecurityEvent(
            event_code="EVT-2026-1006",
            event_type="intrusion",
            source_ip="10.20.4.15",
            destination_ip="10.40.8.22",
            user_identifier="m.torres@corp.local",
            asset_id=assets[3].id,
            severity="low",
            title="Routine administrative schema query from approved bastion",
            raw_payload_json={"failed_logins": 0, "ip_changes": 0, "device_changes": 0},
            ml_prediction_json={"label": "normal", "anomaly_score": 0.12, "source": "ml_model"},
            status="resolved",
            detected_at=now - timedelta(days=3, hours=4),
        ),
        SecurityEvent(
            event_code="EVT-2026-1007",
            event_type="malware",
            source_ip="10.50.12.219",
            destination_ip="10.20.4.15",
            user_identifier="dev-pipeline",
            asset_id=assets[5].id,
            severity="medium",
            title="Obfuscated archive flagged during artifact scan",
            raw_payload_json={"filename": "payload_test.dll", "extension": ".dll", "entropy": 6.9},
            ml_prediction_json={"label": "suspicious", "probability": 0.74, "source": "ml_model"},
            status="resolved",
            detected_at=now - timedelta(days=4, hours=6),
        ),
    ]
    db.add_all(events)
    db.flush()

    # 5. Incidents
    inc1 = Incident(
        incident_code="INC-001",
        title="Executive Credential Harvesting Spear-Phish Targeting Finance VP",
        description=(
            "Automated email gateway telemetry and Random Forest classification detected a high-confidence "
            "spear-phishing campaign impersonating Microsoft SSO targeting r.keller@corp.local."
        ),
        category="phishing",
        severity="critical",
        status="investigating",
        risk_score=92.4,
        confidence_score=0.94,
        source_event_id=events[0].id,
        affected_asset_id=assets[2].id,
        assigned_to_id=analyst_user.id,
        ml_summary_json={
            "model": "Phishing Random Forest",
            "prediction": "phishing",
            "probability": 0.94,
            "top_indicators": ["domain_mismatch", "typosquatted_brand", "http_only_login_url", "urgency_keywords"],
        },
        attack_sequence_json=[
            {"step": 1, "stage": "Delivery", "detail": "Spoofed email from micr0soft-sso-verify.com arrived at MX gateway"},
            {"step": 2, "stage": "Lure", "detail": "Urgent password & wire approval language targeting Finance VP"},
            {"step": 3, "stage": "Credential Trap", "detail": "Embedded non-HTTPS OAuth harvest link"},
            {"step": 4, "stage": "Detection", "detail": "Detection + Phishing + Threat Intel agents correlated IOCs"},
        ],
        created_at=now - timedelta(hours=3),
    )
    inc2 = Incident(
        incident_code="INC-002",
        title="Anomalous Privileged Login & Brute-Force Burst on SSO Core",
        description=(
            "Isolation Forest flagged an off-hours login sequence for svc-backup following 18 failed "
            "authentication attempts and 4 distinct ASN/IP transitions."
        ),
        category="intrusion",
        severity="high",
        status="open",
        risk_score=85.0,
        confidence_score=0.87,
        source_event_id=events[1].id,
        affected_asset_id=assets[1].id,
        assigned_to_id=analyst_user.id,
        ml_summary_json={
            "model": "Intrusion Isolation Forest",
            "prediction": "anomalous",
            "anomaly_score": 0.87,
            "top_indicators": ["failed_login_spike", "off_hours_0300_utc", "multi_ip_shift"],
        },
        attack_sequence_json=[
            {"step": 1, "stage": "Reconnaissance", "detail": "18 failed credential probes from 91.132.147.88"},
            {"step": 2, "stage": "Access Anomaly", "detail": "Session token issued from unseen device fingerprint"},
        ],
        created_at=now - timedelta(hours=7),
    )
    inc3 = Incident(
        incident_code="INC-003",
        title="Suspicious High-Entropy Binary Staged on Build Runner",
        description="Static metadata analysis flagged unsigned PE executable invoice_macro_updater.exe.",
        category="malware",
        severity="high",
        status="contained",
        risk_score=79.5,
        confidence_score=0.91,
        source_event_id=events[2].id,
        affected_asset_id=assets[5].id,
        assigned_to_id=admin_user.id,
        ml_summary_json={"model": "Malware Random Forest", "prediction": "suspicious", "probability": 0.91},
        attack_sequence_json=[
            {"step": 1, "stage": "Staging", "detail": "Unsigned binary uploaded to CI workspace"},
            {"step": 2, "stage": "Quarantine", "detail": "File quarantined without execution; static hash indexed"},
        ],
        created_at=now - timedelta(hours=14),
    )
    inc4 = Incident(
        incident_code="INC-004",
        title="Vendor Invoice Spoofing Attempt (Quarantined)",
        description="Lookalike billing domain intercepted at perimeter gateway.",
        category="phishing",
        severity="medium",
        status="resolved",
        risk_score=48.0,
        confidence_score=0.81,
        source_event_id=events[4].id,
        affected_asset_id=assets[0].id,
        assigned_to_id=analyst_user.id,
        created_at=now - timedelta(days=2),
        resolved_at=now - timedelta(days=1, hours=18),
    )
    db.add_all([inc1, inc2, inc3, inc4])
    db.flush()

    # 6. Threat Indicators
    indicators = [
        ThreatIndicator(
            indicator_value="185.220.101.44",
            indicator_type="ip",
            classification="Malicious Relay",
            threat_family="PhishRelay-TOR",
            severity="critical",
            confidence=0.93,
            source_type="simulated_intel",
            source_name="CyberSentinel Demo TI Feed",
            related_incident_id=inc1.id,
            metadata_json={"asn": "AS205100", "country": "DE", "note": "Simulated demonstration intelligence"},
            is_blocked=False,
        ),
        ThreatIndicator(
            indicator_value="micr0soft-sso-verify.com",
            indicator_type="domain",
            classification="Credential Phishing",
            threat_family="Typosquat-OAuth",
            severity="critical",
            confidence=0.96,
            source_type="internal_telemetry",
            source_name="Phishing Analysis Agent",
            related_incident_id=inc1.id,
            metadata_json={"registrar": "Unverified", "domain_age_days": 3},
            is_blocked=False,
        ),
        ThreatIndicator(
            indicator_value="http://micr0soft-sso-verify.com/login/oauth?token=99182",
            indicator_type="url",
            classification="Phishing Landing Page",
            threat_family="Typosquat-OAuth",
            severity="critical",
            confidence=0.95,
            source_type="internal_telemetry",
            source_name="URL Extractor",
            related_incident_id=inc1.id,
            metadata_json={"uses_https": False, "brand_impersonated": "Microsoft"},
            is_blocked=False,
        ),
        ThreatIndicator(
            indicator_value="91.132.147.88",
            indicator_type="ip",
            classification="Brute-Force Scanner",
            threat_family="CredentialStuffing",
            severity="high",
            confidence=0.88,
            source_type="simulated_intel",
            source_name="CyberSentinel Demo TI Feed",
            related_incident_id=inc2.id,
            metadata_json={"asn": "AS49981", "reputation_score": 12},
            is_blocked=False,
        ),
        ThreatIndicator(
            indicator_value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            indicator_type="sha256",
            classification="Suspicious Loader",
            threat_family="Generic.PSLoader",
            severity="high",
            confidence=0.90,
            source_type="internal_telemetry",
            source_name="Malware Static Analyzer",
            related_incident_id=inc3.id,
            metadata_json={"entropy": 7.64, "signed": False},
            is_blocked=True,
        ),
    ]
    db.add_all(indicators)
    db.flush()

    # 7. Agent Executions & Findings (7 Agents for INC-001)
    agent_specs = [
        ("central_orchestrator", "Central Orchestrator", "Coordinate multi-agent phishing investigation INC-001", 420),
        ("detection_agent", "Detection Agent", "Classify email alert and extract initial IOCs", 310),
        ("phishing_agent", "Phishing Analysis Agent", "Inspect headers, sender mismatch, URLs, and RF score", 640),
        ("threat_intel_agent", "Threat Intelligence Agent", "Correlate sender IP and typosquatted domain against IOC DB", 520),
        ("investigation_agent", "Investigation Agent", "Correlate timeline and attack sequence for INC-001", 580),
        ("risk_assessment_agent", "Risk Assessment Agent", "Compute composite risk score (92.4) and severity", 290),
        ("response_agent", "Response Agent", "Draft human-gated containment and domain block actions", 360),
    ]
    exec_records = []
    for idx, (a_name, a_role, task, dur) in enumerate(agent_specs, start=1):
        ex = AgentExecution(
            execution_code=f"EXE-SEED-00{idx}",
            workflow_run_id="WF-SEED-INC001",
            agent_name=a_name,
            agent_role=a_role,
            incident_id=inc1.id,
            security_event_id=events[0].id,
            status="completed",
            assigned_task=task,
            progress_pct=100,
            duration_ms=dur,
            input_summary_json={"incident_code": "INC-001"},
            output_summary_json={"status": "verified", "confidence": 0.94},
            started_at=now - timedelta(hours=3) + timedelta(seconds=idx),
            completed_at=now - timedelta(hours=3) + timedelta(seconds=idx + 1),
        )
        exec_records.append(ex)
    db.add_all(exec_records)
    db.flush()

    findings = [
        AgentFinding(
            execution_id=exec_records[2].id,
            incident_id=inc1.id,
            agent_name="phishing_agent",
            finding_type="phishing_classification",
            severity="critical",
            confidence=0.94,
            title="Sender/Reply-To Domain Mismatch & Credential Harvest URL",
            summary="Sender domain micr0soft-sso-verify.com mismatches Reply-To external-relay.ru; Random Forest probability 94%.",
            evidence_json={"rf_probability": 0.94, "domain_mismatch": True, "https_present": False},
        ),
        AgentFinding(
            execution_id=exec_records[3].id,
            incident_id=inc1.id,
            agent_name="threat_intel_agent",
            finding_type="ioc_correlation",
            severity="critical",
            confidence=0.93,
            title="Sender IP 185.220.101.44 Matched Simulated Relay Feed",
            summary="Originating relay IP and newly registered domain correlate with active credential phishing campaign.",
            evidence_json={"ip": "185.220.101.44", "domain": "micr0soft-sso-verify.com", "source_type": "simulated_intel"},
        ),
        AgentFinding(
            execution_id=exec_records[5].id,
            incident_id=inc1.id,
            agent_name="risk_assessment_agent",
            finding_type="risk_scoring",
            severity="critical",
            confidence=0.95,
            title="Composite Risk Score 92.4/100 (Critical)",
            summary="Target is Finance VP workstation (high criticality) combined with 94% ML phishing confidence.",
            evidence_json={"risk_score": 92.4, "factors": ["executive_target", "ml_94pct", "unencrypted_login_url"]},
        ),
    ]
    db.add_all(findings)

    # 8. Investigation Logs
    inv_logs = [
        InvestigationLog(
            incident_id=inc1.id,
            agent_name="detection_agent",
            entry_type="timeline_event",
            title="Suspicious Email Ingested from Perimeter MX",
            details="Detected urgent wire/password prompt addressed to r.keller@corp.local.",
            evidence_json={"event_code": "EVT-2026-1001"},
            event_timestamp=now - timedelta(hours=3),
        ),
        InvestigationLog(
            incident_id=inc1.id,
            agent_name="phishing_agent",
            entry_type="evidence",
            title="Random Forest Phishing Score: 0.94",
            details="Extracted non-HTTPS URL and sender/reply-to mismatch.",
            evidence_json={"url": "http://micr0soft-sso-verify.com/login/oauth?token=99182"},
            event_timestamp=now - timedelta(hours=2, minutes=58),
        ),
        InvestigationLog(
            incident_id=inc1.id,
            author_id=analyst_user.id,
            entry_type="analyst_note",
            title="Analyst Triage Note",
            details="Confirmed Finance VP did not click link yet; awaiting human approval to block domain & reset session tokens.",
            event_timestamp=now - timedelta(hours=2, minutes=40),
        ),
    ]
    db.add_all(inv_logs)

    # 9. Response Actions (Human-controlled approval queue)
    resp_actions = [
        ResponseAction(
            action_code="ACT-001",
            incident_id=inc1.id,
            action_type="block_domain_and_ip",
            target_resource="micr0soft-sso-verify.com / 185.220.101.44",
            title="Block Phishing Domain & Relay IP at Secure Web Gateway",
            description="Add micr0soft-sso-verify.com and 185.220.101.44 to perimeter blocklist and quarantine matching mail threads.",
            recommendation_reason="94% ML phishing confidence targeting Finance VP with active credential trap URL.",
            risk_impact="high",
            status="pending_approval",
            requested_by_agent="response_agent",
        ),
        ResponseAction(
            action_code="ACT-002",
            incident_id=inc1.id,
            action_type="revoke_sessions",
            target_resource="r.keller@corp.local",
            title="Revoke Active OAuth Sessions & Enforce MFA Re-Verification",
            description="Invalidate active SSO refresh tokens for Finance VP account as preventive containment.",
            recommendation_reason="Prevent credential replay if user opened lure prior to quarantine.",
            risk_impact="medium",
            status="pending_approval",
            requested_by_agent="response_agent",
        ),
        ResponseAction(
            action_code="ACT-003",
            incident_id=inc2.id,
            action_type="restrict_service_account",
            target_resource="svc-backup (IP 91.132.147.88)",
            title="Block Source ASN IP & Rotate svc-backup Credentials",
            description="Enforce conditional access IP restriction on idp-core-01 and rotate service secret.",
            recommendation_reason="Isolation Forest anomaly score 0.87 following 18 failed logins at 03:00 UTC.",
            risk_impact="critical",
            status="pending_approval",
            requested_by_agent="response_agent",
        ),
        ResponseAction(
            action_code="ACT-004",
            incident_id=inc3.id,
            action_type="quarantine_artifact",
            target_resource="ci-runner-219.corp.local:/tmp/invoice_macro_updater.exe",
            title="Quarantine Unsigned PE Binary on Build Runner",
            description="Isolate binary in read-only vault and block SHA-256 across endpoints.",
            recommendation_reason="Malware Random Forest classified binary suspicious (91%).",
            risk_impact="medium",
            status="approved",
            requested_by_agent="response_agent",
            reviewed_by_id=admin_user.id,
            review_notes="Approved during morning SOC standup; runner image clean.",
            reviewed_at=now - timedelta(hours=12),
        ),
    ]
    db.add_all(resp_actions)

    # 10. Network Nodes & Connections
    nodes = [
        NetworkNode(
            node_code="NODE-EXT-PHISH",
            label="External Relay (185.220.101.44)",
            node_type="external_source",
            ip_address="185.220.101.44",
            risk_level="malicious",
            pos_x=60,
            pos_y=120,
            metadata_json={"asn": "AS205100", "threat": "Phishing Relay"},
        ),
        NetworkNode(
            node_code="NODE-EXT-BRUTE",
            label="External Scanner (91.132.147.88)",
            node_type="external_source",
            ip_address="91.132.147.88",
            risk_level="suspicious",
            pos_x=60,
            pos_y=320,
            metadata_json={"asn": "AS49981", "threat": "Brute Force"},
        ),
        NetworkNode(
            node_code="NODE-FW-EDGE",
            label="Perimeter Firewall & MX",
            node_type="firewall",
            ip_address="10.10.1.10",
            asset_id=assets[0].id,
            risk_level="suspicious",
            pos_x=320,
            pos_y=210,
            metadata_json={"role": "Edge Inspection"},
        ),
        NetworkNode(
            node_code="NODE-SRV-IDP",
            label="Identity & SSO Core",
            node_type="server",
            ip_address="10.20.4.15",
            asset_id=assets[1].id,
            risk_level="suspicious",
            pos_x=600,
            pos_y=310,
            metadata_json={"service": "OAuth2 / LDAP"},
        ),
        NetworkNode(
            node_code="NODE-EP-FIN",
            label="Finance VP Workstation",
            node_type="endpoint",
            ip_address="10.30.18.104",
            asset_id=assets[2].id,
            risk_level="compromised",
            pos_x=600,
            pos_y=100,
            metadata_json={"user": "r.keller@corp.local"},
        ),
        NetworkNode(
            node_code="NODE-DB-TREASURY",
            label="Treasury Ledger DB",
            node_type="database",
            ip_address="10.40.8.22",
            asset_id=assets[3].id,
            risk_level="normal",
            pos_x=880,
            pos_y=210,
            metadata_json={"engine": "PostgreSQL 16"},
        ),
        NetworkNode(
            node_code="NODE-EP-CI",
            label="DevOps Build Runner",
            node_type="internal_device",
            ip_address="10.50.12.219",
            asset_id=assets[5].id,
            risk_level="normal",
            pos_x=320,
            pos_y=410,
            metadata_json={"zone": "CI/CD VLAN"},
        ),
    ]
    db.add_all(nodes)
    db.flush()

    conns = [
        NetworkConnection(
            source_node_id=nodes[0].id,
            target_node_id=nodes[2].id,
            protocol="SMTP",
            port=25,
            traffic_status="suspicious",
            bandwidth_kbps=412.0,
            metadata_json={"incident": "INC-001"},
        ),
        NetworkConnection(
            source_node_id=nodes[2].id,
            target_node_id=nodes[4].id,
            protocol="HTTPS",
            port=443,
            traffic_status="anomalous",
            bandwidth_kbps=185.0,
            metadata_json={"incident": "INC-001"},
        ),
        NetworkConnection(
            source_node_id=nodes[1].id,
            target_node_id=nodes[3].id,
            protocol="SSH/HTTPS",
            port=443,
            traffic_status="suspicious",
            bandwidth_kbps=620.0,
            metadata_json={"incident": "INC-002"},
        ),
        NetworkConnection(
            source_node_id=nodes[3].id,
            target_node_id=nodes[5].id,
            protocol="TLS",
            port=5432,
            traffic_status="normal",
            bandwidth_kbps=94.0,
            metadata_json={"policy": "Allow-IAM-DB"},
        ),
        NetworkConnection(
            source_node_id=nodes[4].id,
            target_node_id=nodes[5].id,
            protocol="TLS",
            port=5432,
            traffic_status="normal",
            bandwidth_kbps=52.0,
            metadata_json={"policy": "Finance-Read"},
        ),
        NetworkConnection(
            source_node_id=nodes[6].id,
            target_node_id=nodes[3].id,
            protocol="HTTPS",
            port=443,
            traffic_status="normal",
            bandwidth_kbps=78.0,
            metadata_json={"policy": "CI-Auth"},
        ),
    ]
    db.add_all(conns)

    # 11. Notifications
    db.add_all(
        [
            Notification(
                user_id=analyst_user.id,
                incident_id=inc1.id,
                severity="critical",
                title="Approval Required: ACT-001 (INC-001)",
                message="Response Agent recommends blocking micr0soft-sso-verify.com and 185.220.101.44.",
            ),
            Notification(
                user_id=analyst_user.id,
                incident_id=inc2.id,
                severity="high",
                title="Intrusion Anomaly Detected on idp-core-01",
                message="Isolation Forest flagged off-hours login sequence for svc-backup.",
            ),
        ]
    )

    # 12. Application Settings
    db.add_all(
        [
            ApplicationSetting(
                setting_key="demo_mode",
                setting_value="true",
                value_type="bool",
                category="system",
                description="Operate platform with deterministic fallbacks when external API keys are absent",
                updated_by_id=admin_user.id,
            ),
            ApplicationSetting(
                setting_key="gemini_model",
                setting_value="gemini-2.0-flash",
                value_type="string",
                category="ai",
                description="Primary Google Gemini model identifier for Security Assistant",
                updated_by_id=admin_user.id,
            ),
            ApplicationSetting(
                setting_key="require_human_approval",
                setting_value="true",
                value_type="bool",
                category="security",
                description="Enforce human analyst sign-off before executing containment actions",
                updated_by_id=admin_user.id,
            ),
            ApplicationSetting(
                setting_key="auto_correlate_iocs",
                setting_value="true",
                value_type="bool",
                category="agents",
                description="Automatically invoke Threat Intelligence Agent on extracted indicators",
                updated_by_id=admin_user.id,
            ),
        ]
    )

    # 13. Audit Logs
    db.add_all(
        [
            AuditLog(
                actor_user_id=admin_user.id,
                actor_username="admin",
                actor_role="admin",
                category="response_approval",
                action="approved_response_action",
                resource_type="response_action",
                resource_id="ACT-004",
                status="success",
                ip_address="10.20.1.5",
                details_json={"incident_code": "INC-003", "target": "ci-runner-219.corp.local"},
                created_at=now - timedelta(hours=12),
            ),
            AuditLog(
                actor_user_id=analyst_user.id,
                actor_username="analyst",
                actor_role="analyst",
                category="investigation",
                action="added_analyst_note",
                resource_type="incident",
                resource_id="INC-001",
                status="success",
                ip_address="10.20.1.14",
                details_json={"summary": "Verified Finance VP endpoint telemetry"},
                created_at=now - timedelta(hours=2, minutes=40),
            ),
        ]
    )

    # 14. Chat Session + Messages + Context + Agent Call
    seed_session = ChatSession(
        session_code="CHAT-SEED-001",
        user_id=analyst_user.id,
        title="INC-001 Spear-Phishing Triage",
        incident_id=inc1.id,
        mode="fallback",
    )
    db.add(seed_session)
    db.flush()

    db.add(
        ChatContext(
            session_id=seed_session.id,
            context_type="incident",
            reference_id="INC-001",
            context_snapshot_json={"incident_code": "INC-001", "severity": "critical", "risk_score": 92.4},
        )
    )
    m1 = ChatMessage(
        session_id=seed_session.id,
        sender="user",
        content="Summarize current evidence for INC-001.",
        model_mode="user",
        is_fallback=False,
    )
    m2 = ChatMessage(
        session_id=seed_session.id,
        sender="assistant",
        content=(
            "Automated CyberSentinel Assistant Summary for INC-001: "
            "Classified as CRITICAL (Risk Score 92.4/100) based on a 94% Phishing Random Forest prediction, "
            "sender/reply-to domain mismatch (micr0soft-sso-verify.com vs external-relay.ru), and an unencrypted "
            "credential harvest URL targeting Finance VP r.keller@corp.local. Two response actions (ACT-001, ACT-002) "
            "await human approval."
        ),
        structured_payload_json={
            "incident_summary": "Spear-phishing email targeting Finance VP workstation AST-EP-104.",
            "threat_classification": "Credential Harvesting / Spear-Phishing (CRITICAL)",
            "supporting_evidence": [
                "Sender micr0soft-sso-verify.com vs Reply-To external-relay.ru",
                "URL http://micr0soft-sso-verify.com/login/oauth?token=99182 (no HTTPS)",
                "Relay IP 185.220.101.44 flagged in simulated threat intel",
            ],
            "ml_prediction": "Phishing Random Forest: phishing (94.0% probability)",
            "risk_assessment": "92.4/100 Critical (executive target + active harvest URL)",
            "required_approvals": ["ACT-001: Block domain & IP", "ACT-002: Revoke OAuth sessions"],
        },
        evidence_refs_json=[
            {"type": "incident", "id": "INC-001"},
            {"type": "event", "id": "EVT-2026-1001"},
            {"type": "action", "id": "ACT-001"},
        ],
        model_mode="deterministic_fallback",
        is_fallback=True,
    )
    db.add_all([m1, m2])
    db.flush()

    db.add(
        ChatAgentCall(
            session_id=seed_session.id,
            message_id=m2.id,
            agent_name="investigation_agent",
            execution_id=exec_records[4].id,
            status="completed",
            summary="Retrieved INC-001 findings and correlated evidence.",
            duration_ms=145,
        )
    )

    db.commit()
    ext = _seed_phase2_extensions(db)
    return {"roles": 3, "users": 3, "assets": len(assets), "events": len(events), "incidents": 4, **ext}


if __name__ == "__main__":
    session = SessionLocal()
    try:
        res = seed_database(session)
        print("Seed result:", res)
    finally:
        session.close()
