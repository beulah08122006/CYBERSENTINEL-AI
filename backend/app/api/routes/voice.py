import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models import ChatSession, User, VoiceSessionMetadata
from app.security.auth import get_current_user, record_audit_log

router = APIRouter(prefix="/api/voice", tags=["Voice Intelligence"])


class VoiceSessionRequest(BaseModel):
    chat_session_id: Optional[int] = None
    mode: str = Field(default="push_to_talk", pattern="^(push_to_talk|conversational)$")
    language: str = Field(default="en-US", min_length=2, max_length=24)
    stt_provider: str = Field(default="web_speech_api", max_length=48)
    tts_voice: str = Field(default="default", max_length=120)
    speech_rate: float = Field(default=1.0, ge=0.5, le=2.0)
    transcript_preview: str = Field(default="", max_length=255)
    consent_acknowledged: bool = True


@router.get("/sessions")
def list_voice_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(VoiceSessionMetadata)
        .filter(VoiceSessionMetadata.user_id == current_user.id)
        .order_by(VoiceSessionMetadata.updated_at.desc())
        .limit(20)
        .all()
    )
    return {
        "privacy_policy": "Metadata only. Raw microphone audio is never persisted on disk or in MySQL.",
        "voice_sessions": [
            {
                "id": r.id,
                "session_code": r.session_code,
                "chat_session_id": r.chat_session_id,
                "mode": r.mode,
                "language": r.language,
                "stt_provider": r.stt_provider,
                "tts_voice": r.tts_voice,
                "speech_rate": r.speech_rate,
                "utterance_count": r.utterance_count,
                "last_transcript_preview": r.last_transcript_preview,
                "consent_acknowledged": r.consent_acknowledged,
                "updated_at": r.updated_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/sessions")
def upsert_voice_session_metadata(
    req: VoiceSessionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not req.consent_acknowledged:
        raise HTTPException(status_code=400, detail="Explicit microphone consent is required")

    if req.chat_session_id:
        cs = (
            db.query(ChatSession)
            .filter(ChatSession.id == req.chat_session_id, ChatSession.user_id == current_user.id)
            .first()
        )
        if not cs:
            raise HTTPException(status_code=404, detail="Chat session not found")

    existing = None
    if req.chat_session_id:
        existing = (
            db.query(VoiceSessionMetadata)
            .filter(
                VoiceSessionMetadata.user_id == current_user.id,
                VoiceSessionMetadata.chat_session_id == req.chat_session_id,
            )
            .first()
        )

    if existing:
        existing.mode = req.mode
        existing.language = req.language
        existing.tts_voice = req.tts_voice
        existing.speech_rate = req.speech_rate
        existing.utterance_count = int(existing.utterance_count or 0) + (1 if req.transcript_preview.strip() else 0)
        if req.transcript_preview.strip():
            existing.last_transcript_preview = req.transcript_preview.strip()[:255]
        db.commit()
        db.refresh(existing)
        rec = existing
    else:
        rec = VoiceSessionMetadata(
            session_code=f"VOICE-{uuid.uuid4().hex[:8].upper()}",
            user_id=current_user.id,
            chat_session_id=req.chat_session_id,
            mode=req.mode,
            language=req.language,
            stt_provider=req.stt_provider,
            tts_voice=req.tts_voice,
            speech_rate=req.speech_rate,
            utterance_count=1 if req.transcript_preview.strip() else 0,
            last_transcript_preview=req.transcript_preview.strip()[:255],
            consent_acknowledged=True,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

    record_audit_log(
        db,
        category="investigation",
        action="voice_metadata_recorded",
        resource_type="voice_session",
        resource_id=rec.session_code,
        user=current_user,
        details={"mode": rec.mode, "language": rec.language, "utterance_count": rec.utterance_count},
    )
    return {
        "session_code": rec.session_code,
        "mode": rec.mode,
        "language": rec.language,
        "utterance_count": rec.utterance_count,
    }
