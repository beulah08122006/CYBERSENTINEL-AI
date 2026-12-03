"""Phase 2 platform tables and provenance columns

Revision ID: 0002_phase2_platform_tables
Revises: 0001_initial_schema
Create Date: 2026-11-26 15:30:00
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0002_phase2_platform_tables"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Add provenance & evidence columns to existing tables safely
    op.add_column("assets", sa.Column("exposure_level", sa.String(length=24), nullable=False, server_default="internal"))
    op.add_column("assets", sa.Column("software_stack_json", sa.JSON(), nullable=True))

    op.add_column("security_events", sa.Column("source_origin", sa.String(length=24), nullable=False, server_default="demo"))
    op.add_column("security_events", sa.Column("event_hash", sa.String(length=64), nullable=True))
    op.add_column("security_events", sa.Column("mitre_techniques_json", sa.JSON(), nullable=True))
    op.create_index("ix_security_events_source_origin", "security_events", ["source_origin"])
    op.create_index("ix_security_events_event_hash", "security_events", ["event_hash"])

    op.add_column("incidents", sa.Column("mitre_techniques_json", sa.JSON(), nullable=True))
    op.add_column("incidents", sa.Column("correlation_reason", sa.Text(), nullable=True))
    op.add_column("incidents", sa.Column("risk_breakdown_json", sa.JSON(), nullable=True))

    op.add_column("agent_findings", sa.Column("confidence_category", sa.String(length=32), nullable=False, server_default="medium"))
    op.add_column("agent_findings", sa.Column("evidence_id", sa.String(length=48), nullable=True))
    op.add_column("agent_findings", sa.Column("verification_status", sa.String(length=32), nullable=False, server_default="verified"))
    op.add_column("agent_findings", sa.Column("source_attribution", sa.String(length=120), nullable=False, server_default="CyberSentinel Agent"))
    op.create_index("ix_agent_findings_evidence_id", "agent_findings", ["evidence_id"])

    # New tables
    op.create_table(
        "permissions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("code", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code"),
    )
    op.create_index("ix_permissions_code", "permissions", ["code"])
    op.create_index("ix_permissions_category", "permissions", ["category"])

    op.create_table(
        "agent_tasks",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("task_code", sa.String(length=48), nullable=False),
        sa.Column("workflow_run_id", sa.String(length=48), nullable=False),
        sa.Column("execution_id", sa.Integer(), nullable=True),
        sa.Column("incident_id", sa.Integer(), nullable=True),
        sa.Column("agent_name", sa.String(length=64), nullable=False),
        sa.Column("task_type", sa.String(length=64), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("depends_on_json", sa.JSON(), nullable=False),
        sa.Column("input_payload_json", sa.JSON(), nullable=False),
        sa.Column("output_summary_json", sa.JSON(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["execution_id"], ["agent_executions.id"]),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("task_code"),
    )
    op.create_index("ix_agent_tasks_task_code", "agent_tasks", ["task_code"])
    op.create_index("ix_agent_tasks_workflow_run_id", "agent_tasks", ["workflow_run_id"])
    op.create_index("ix_agent_tasks_agent_name", "agent_tasks", ["agent_name"])
    op.create_index("ix_agent_tasks_status", "agent_tasks", ["status"])

    op.create_table(
        "threat_intelligence_sources",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("provider_key", sa.String(length=48), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("provider_type", sa.String(length=24), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("is_configured", sa.Boolean(), nullable=False),
        sa.Column("health_status", sa.String(length=24), nullable=False),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("requests_today", sa.Integer(), nullable=False),
        sa.Column("rate_limit_note", sa.String(length=120), nullable=False),
        sa.Column("config_json", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("provider_key"),
    )
    op.create_index("ix_threat_intelligence_sources_provider_key", "threat_intelligence_sources", ["provider_key"])
    op.create_index("ix_threat_intelligence_sources_health_status", "threat_intelligence_sources", ["health_status"])

    op.create_table(
        "intelligence_sync_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("sync_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("records_fetched", sa.Integer(), nullable=False),
        sa.Column("records_upserted", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("synced_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["source_id"], ["threat_intelligence_sources.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_intelligence_sync_logs_source_id", "intelligence_sync_logs", ["source_id"])
    op.create_index("ix_intelligence_sync_logs_status", "intelligence_sync_logs", ["status"])
    op.create_index("ix_intelligence_sync_logs_synced_at", "intelligence_sync_logs", ["synced_at"])

    op.create_table(
        "response_approvals",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("response_action_id", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("reviewer_id", sa.Integer(), nullable=True),
        sa.Column("reviewer_username", sa.String(length=64), nullable=False),
        sa.Column("reviewer_role", sa.String(length=50), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.ForeignKeyConstraint(["response_action_id"], ["response_actions.id"]),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_approvals_response_action_id", "response_approvals", ["response_action_id"])
    op.create_index("ix_response_approvals_incident_id", "response_approvals", ["incident_id"])
    op.create_index("ix_response_approvals_decision", "response_approvals", ["decision"])

    op.create_table(
        "datasets",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("dataset_code", sa.String(length=48), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("domain", sa.String(length=40), nullable=False),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("license_info", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("current_version", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("dataset_code"),
    )
    op.create_index("ix_datasets_dataset_code", "datasets", ["dataset_code"])
    op.create_index("ix_datasets_domain", "datasets", ["domain"])

    op.create_table(
        "dataset_versions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("dataset_id", sa.Integer(), nullable=False),
        sa.Column("version_tag", sa.String(length=32), nullable=False),
        sa.Column("file_path", sa.String(length=255), nullable=False),
        sa.Column("sha256_checksum", sa.String(length=64), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("label_distribution_json", sa.JSON(), nullable=False),
        sa.Column("missing_values_count", sa.Integer(), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), nullable=False),
        sa.Column("quality_status", sa.String(length=24), nullable=False),
        sa.Column("split_strategy", sa.String(length=64), nullable=False),
        sa.Column("train_count", sa.Integer(), nullable=False),
        sa.Column("test_count", sa.Integer(), nullable=False),
        sa.Column("provenance_notes", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["dataset_id"], ["datasets.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_dataset_versions_dataset_id", "dataset_versions", ["dataset_id"])

    op.create_table(
        "dataset_records_metadata",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("version_id", sa.Integer(), nullable=False),
        sa.Column("schema_columns_json", sa.JSON(), nullable=False),
        sa.Column("feature_stats_json", sa.JSON(), nullable=False),
        sa.Column("validation_errors_json", sa.JSON(), nullable=False),
        sa.Column("imbalance_ratio", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["version_id"], ["dataset_versions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_dataset_records_metadata_version_id", "dataset_records_metadata", ["version_id"])

    op.create_table(
        "model_registry",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("model_key", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("domain", sa.String(length=40), nullable=False),
        sa.Column("algorithm", sa.String(length=80), nullable=False),
        sa.Column("current_version", sa.String(length=32), nullable=False),
        sa.Column("artifact_path", sa.String(length=255), nullable=False),
        sa.Column("dataset_version_id", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("is_production", sa.Boolean(), nullable=False),
        sa.Column("last_trained_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["dataset_version_id"], ["dataset_versions.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("model_key"),
    )
    op.create_index("ix_model_registry_model_key", "model_registry", ["model_key"])

    op.create_table(
        "model_training_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("run_code", sa.String(length=48), nullable=False),
        sa.Column("model_id", sa.Integer(), nullable=False),
        sa.Column("dataset_version_id", sa.Integer(), nullable=True),
        sa.Column("algorithm", sa.String(length=80), nullable=False),
        sa.Column("hyperparameters_json", sa.JSON(), nullable=False),
        sa.Column("train_rows", sa.Integer(), nullable=False),
        sa.Column("test_rows", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["dataset_version_id"], ["dataset_versions.id"]),
        sa.ForeignKeyConstraint(["model_id"], ["model_registry.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_code"),
    )
    op.create_index("ix_model_training_runs_run_code", "model_training_runs", ["run_code"])
    op.create_index("ix_model_training_runs_model_id", "model_training_runs", ["model_id"])

    op.create_table(
        "model_evaluations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("training_run_id", sa.Integer(), nullable=False),
        sa.Column("model_id", sa.Integer(), nullable=False),
        sa.Column("accuracy", sa.Float(), nullable=False),
        sa.Column("precision_score", sa.Float(), nullable=False),
        sa.Column("recall_score", sa.Float(), nullable=False),
        sa.Column("f1_score", sa.Float(), nullable=False),
        sa.Column("roc_auc", sa.Float(), nullable=True),
        sa.Column("pr_auc", sa.Float(), nullable=True),
        sa.Column("false_positive_rate", sa.Float(), nullable=True),
        sa.Column("false_negative_rate", sa.Float(), nullable=True),
        sa.Column("brier_score", sa.Float(), nullable=True),
        sa.Column("confusion_matrix_json", sa.JSON(), nullable=False),
        sa.Column("per_class_metrics_json", sa.JSON(), nullable=False),
        sa.Column("cv_scores_json", sa.JSON(), nullable=False),
        sa.Column("feature_importances_json", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["model_id"], ["model_registry.id"]),
        sa.ForeignKeyConstraint(["training_run_id"], ["model_training_runs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_evaluations_model_id", "model_evaluations", ["model_id"])

    op.create_table(
        "model_predictions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("model_id", sa.Integer(), nullable=True),
        sa.Column("model_key", sa.String(length=64), nullable=False),
        sa.Column("security_event_id", sa.Integer(), nullable=True),
        sa.Column("prediction_label", sa.String(length=48), nullable=False),
        sa.Column("probability", sa.Float(), nullable=False),
        sa.Column("confidence_category", sa.String(length=32), nullable=False),
        sa.Column("prediction_source", sa.String(length=32), nullable=False),
        sa.Column("feature_values_json", sa.JSON(), nullable=False),
        sa.Column("explanation_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["model_id"], ["model_registry.id"]),
        sa.ForeignKeyConstraint(["security_event_id"], ["security_events.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_predictions_model_key", "model_predictions", ["model_key"])
    op.create_index("ix_model_predictions_created_at", "model_predictions", ["created_at"])

    op.create_table(
        "model_drift_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("model_id", sa.Integer(), nullable=False),
        sa.Column("drift_type", sa.String(length=40), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("drift_score", sa.Float(), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("requires_retraining", sa.Boolean(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["model_id"], ["model_registry.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_drift_events_model_id", "model_drift_events", ["model_id"])

    op.create_table(
        "voice_session_metadata",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("session_code", sa.String(length=48), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("chat_session_id", sa.Integer(), nullable=True),
        sa.Column("mode", sa.String(length=32), nullable=False),
        sa.Column("language", sa.String(length=24), nullable=False),
        sa.Column("stt_provider", sa.String(length=48), nullable=False),
        sa.Column("tts_voice", sa.String(length=120), nullable=False),
        sa.Column("speech_rate", sa.Float(), nullable=False),
        sa.Column("utterance_count", sa.Integer(), nullable=False),
        sa.Column("last_transcript_preview", sa.String(length=255), nullable=False),
        sa.Column("consent_acknowledged", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["chat_session_id"], ["chat_sessions.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("session_code"),
    )
    op.create_index("ix_voice_session_metadata_session_code", "voice_session_metadata", ["session_code"])
    op.create_index("ix_voice_session_metadata_user_id", "voice_session_metadata", ["user_id"])

    op.create_table(
        "investigation_memory",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("scope", sa.String(length=24), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=True),
        sa.Column("indicator_value", sa.String(length=255), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigation_memory_user_id", "investigation_memory", ["user_id"])
    op.create_index("ix_investigation_memory_indicator_value", "investigation_memory", ["indicator_value"])


def downgrade() -> None:
    op.drop_table("investigation_memory")
    op.drop_table("voice_session_metadata")
    op.drop_table("model_drift_events")
    op.drop_table("model_predictions")
    op.drop_table("model_evaluations")
    op.drop_table("model_training_runs")
    op.drop_table("model_registry")
    op.drop_table("dataset_records_metadata")
    op.drop_table("dataset_versions")
    op.drop_table("datasets")
    op.drop_table("response_approvals")
    op.drop_table("intelligence_sync_logs")
    op.drop_table("threat_intelligence_sources")
    op.drop_table("agent_tasks")
    op.drop_table("permissions")

    op.drop_index("ix_agent_findings_evidence_id", table_name="agent_findings")
    op.drop_column("agent_findings", "source_attribution")
    op.drop_column("agent_findings", "verification_status")
    op.drop_column("agent_findings", "evidence_id")
    op.drop_column("agent_findings", "confidence_category")

    op.drop_column("incidents", "risk_breakdown_json")
    op.drop_column("incidents", "correlation_reason")
    op.drop_column("incidents", "mitre_techniques_json")

    op.drop_index("ix_security_events_event_hash", table_name="security_events")
    op.drop_index("ix_security_events_source_origin", table_name="security_events")
    op.drop_column("security_events", "mitre_techniques_json")
    op.drop_column("security_events", "event_hash")
    op.drop_column("security_events", "source_origin")

    op.drop_column("assets", "software_stack_json")
    op.drop_column("assets", "exposure_level")
