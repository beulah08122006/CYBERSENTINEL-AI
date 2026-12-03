import operator
from typing import Annotated, Any, Optional, TypedDict
from pydantic import BaseModel, Field


class InvestigationPlan(BaseModel):
    plan_id: str
    priority: str
    selected_agents: list[str] = Field(default_factory=list)
    planned_steps: list[dict[str, Any]] = Field(default_factory=list)
    rationale: str


class DetectionOutput(BaseModel):
    category: str
    priority: str
    extracted_ips: list[str] = Field(default_factory=list)
    extracted_domains: list[str] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    extracted_hashes: list[str] = Field(default_factory=list)
    suspicious_patterns: list[str] = Field(default_factory=list)
    confidence_category: str = "medium"
    summary: str


class PhishingOutput(BaseModel):
    sender_domain: str = ""
    reply_domain: str = ""
    domain_mismatch: bool = False
    extracted_urls: list[str] = Field(default_factory=list)
    url_characteristics: list[dict[str, Any]] = Field(default_factory=list)
    attachment_metadata: list[dict[str, Any]] = Field(default_factory=list)
    social_engineering_indicators: list[str] = Field(default_factory=list)
    ml_prediction: dict[str, Any] = Field(default_factory=dict)
    confidence_category: str = "medium"
    summary: str


class ThreatIntelOutput(BaseModel):
    matched_indicators: list[dict[str, Any]] = Field(default_factory=list)
    new_indicators: list[dict[str, Any]] = Field(default_factory=list)
    external_findings: list[dict[str, Any]] = Field(default_factory=list)
    unavailable_providers: list[str] = Field(default_factory=list)
    intelligence_sources: list[str] = Field(default_factory=list)
    confidence_category: str = "medium"
    summary: str


class InvestigationOutput(BaseModel):
    correlated_events: list[dict[str, Any]] = Field(default_factory=list)
    related_incidents: list[dict[str, Any]] = Field(default_factory=list)
    memory_hits: list[dict[str, Any]] = Field(default_factory=list)
    mitre_techniques: list[dict[str, Any]] = Field(default_factory=list)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    attack_sequence: list[dict[str, Any]] = Field(default_factory=list)
    confidence_category: str = "medium"
    summary: str


class VerificationOutput(BaseModel):
    data_retrieved: bool = True
    sources_verified: list[str] = Field(default_factory=list)
    conflicts_detected: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    needs_followup: bool = False
    confidence_category: str = "medium"
    summary: str


class RiskAssessmentOutput(BaseModel):
    risk_score: float
    severity: str
    confidence: float
    confidence_category: str = "medium"
    scoring_factors: list[str] = Field(default_factory=list)
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)
    uncertainty_notes: list[str] = Field(default_factory=list)
    summary: str


class ResponseOutput(BaseModel):
    recommended_actions: list[dict[str, Any]] = Field(default_factory=list)
    requires_human_approval: bool = True
    skipped_reason: Optional[str] = None
    summary: str


def merge_dicts(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    merged = dict(left or {})
    merged.update(right or {})
    return merged


class CyberSentinelState(TypedDict, total=False):
    workflow_run_id: str
    trigger_type: str  # phishing | intrusion | malware | incident_investigate | general
    payload: dict[str, Any]
    actor_user_id: Optional[int]
    incident_id: Optional[int]
    incident_code: Optional[str]
    security_event_id: Optional[int]
    asset_id: Optional[int]

    investigation_plan: dict[str, Any]
    route_targets: list[str]
    detection_output: dict[str, Any]
    phishing_output: dict[str, Any]
    threat_intel_output: dict[str, Any]
    investigation_output: dict[str, Any]
    verification_output: dict[str, Any]
    followup_done: bool
    risk_output: dict[str, Any]
    response_output: dict[str, Any]

    ml_result: dict[str, Any]
    agent_traces: Annotated[list[dict[str, Any]], operator.add]
    findings_buffer: Annotated[list[dict[str, Any]], operator.add]
    evidence_items: Annotated[list[dict[str, Any]], operator.add]
    errors: Annotated[list[str], operator.add]
    retry_counts: Annotated[dict[str, int], merge_dicts]
    final_summary: dict[str, Any]
