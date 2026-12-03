from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.chatbot.assistant_service import create_chat_session, process_chat_message
from app.chatbot.llm_provider import llm_client
from app.database.session import get_db
from app.models import ChatAgentCall, ChatMessage, ChatSession, Incident, User
from app.security.auth import get_current_user

router = APIRouter(prefix="/api/chat", tags=["Security Assistant"])


class CreateSessionRequest(BaseModel):
    title: Optional[str] = None
    incident_code: Optional[str] = None


class ChatMessageRequest(BaseModel):
    content: str = Field(min_length=1, max_length=6000)
    incident_code: Optional[str] = None
    delegate_agents: bool = False


class QuickAskRequest(BaseModel):
    session_id: Optional[int] = None
    content: str = Field(min_length=1, max_length=6000)
    incident_code: Optional[str] = None
    delegate_agents: bool = False


@router.post("/sessions")
def create_session(
    req: CreateSessionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = create_chat_session(
        db, user=current_user, title=req.title, incident_code=req.incident_code
    )
    return {
        "id": sess.id,
        "session_code": sess.session_code,
        "title": sess.title,
        "incident_id": sess.incident_id,
        "mode": sess.mode,
        "created_at": sess.created_at.isoformat(),
    }


@router.get("/sessions")
def list_sessions(
    q: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(ChatSession).filter(ChatSession.user_id == current_user.id)
    if q:
        query = query.filter(ChatSession.title.contains(q.strip()))
    rows = query.order_by(ChatSession.updated_at.desc()).all()
    incidents_map = {i.id: i.incident_code for i in db.query(Incident).all()}
    return {
        "sessions": [
            {
                "id": s.id,
                "session_code": s.session_code,
                "title": s.title,
                "incident_code": incidents_map.get(s.incident_id),
                "mode": s.mode,
                "created_at": s.created_at.isoformat(),
                "updated_at": s.updated_at.isoformat(),
            }
            for s in rows
        ]
    }


@router.get("/sessions/{session_id}")
def get_session(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = (
        db.query(ChatSession)
        .filter(ChatSession.id == session_id, ChatSession.user_id == current_user.id)
        .first()
    )
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")
    inc = db.query(Incident).filter(Incident.id == sess.incident_id).first() if sess.incident_id else None
    return {
        "id": sess.id,
        "session_code": sess.session_code,
        "title": sess.title,
        "incident_code": inc.incident_code if inc else None,
        "mode": sess.mode,
        "created_at": sess.created_at.isoformat(),
    }


@router.get("/sessions/{session_id}/messages")
def get_session_messages(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = (
        db.query(ChatSession)
        .filter(ChatSession.id == session_id, ChatSession.user_id == current_user.id)
        .first()
    )
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")

    msgs = (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == sess.id)
        .order_by(ChatMessage.created_at.asc())
        .all()
    )
    calls = (
        db.query(ChatAgentCall)
        .filter(ChatAgentCall.session_id == sess.id)
        .all()
    )
    calls_by_msg: dict[int, list] = {}
    for c in calls:
        if c.message_id:
            calls_by_msg.setdefault(c.message_id, []).append(
                {
                    "agent_name": c.agent_name,
                    "status": c.status,
                    "summary": c.summary,
                    "duration_ms": c.duration_ms,
                }
            )

    return {
        "session_id": sess.id,
        "messages": [
            {
                "id": m.id,
                "sender": m.sender,
                "content": m.content,
                "structured_payload": m.structured_payload_json,
                "evidence_refs": m.evidence_refs_json or [],
                "model_mode": m.model_mode,
                "is_fallback": m.is_fallback,
                "agent_calls": calls_by_msg.get(m.id, []),
                "created_at": m.created_at.isoformat(),
            }
            for m in msgs
        ],
    }


@router.post("/sessions/{session_id}/messages")
def send_session_message(
    session_id: int,
    req: ChatMessageRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = (
        db.query(ChatSession)
        .filter(ChatSession.id == session_id, ChatSession.user_id == current_user.id)
        .first()
    )
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")

    return process_chat_message(
        db,
        session=sess,
        user=current_user,
        content=req.content,
        incident_code_override=req.incident_code,
        force_delegate=req.delegate_agents,
    )


@router.post("/ask")
def ask_assistant(
    req: QuickAskRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = None
    if req.session_id:
        sess = (
            db.query(ChatSession)
            .filter(ChatSession.id == req.session_id, ChatSession.user_id == current_user.id)
            .first()
        )
    if sess is None:
        sess = create_chat_session(
            db,
            user=current_user,
            title=req.content[:64],
            incident_code=req.incident_code,
        )
    return process_chat_message(
        db,
        session=sess,
        user=current_user,
        content=req.content,
        incident_code_override=req.incident_code,
        force_delegate=req.delegate_agents,
    )


@router.post("/investigate")
def investigate_via_assistant(
    req: QuickAskRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = None
    if req.session_id:
        sess = (
            db.query(ChatSession)
            .filter(ChatSession.id == req.session_id, ChatSession.user_id == current_user.id)
            .first()
        )
    if sess is None:
        sess = create_chat_session(
            db,
            user=current_user,
            title=f"Investigation: {req.incident_code or req.content[:40]}",
            incident_code=req.incident_code,
        )
    return process_chat_message(
        db,
        session=sess,
        user=current_user,
        content=req.content,
        incident_code_override=req.incident_code,
        force_delegate=True,
    )


@router.delete("/sessions/{session_id}")
def delete_session(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = (
        db.query(ChatSession)
        .filter(ChatSession.id == session_id, ChatSession.user_id == current_user.id)
        .first()
    )
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")
    db.delete(sess)
    db.commit()
    return {"status": "deleted", "session_id": session_id}


@router.delete("/sessions/{session_id}/messages")
def clear_session_messages(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = (
        db.query(ChatSession)
        .filter(ChatSession.id == session_id, ChatSession.user_id == current_user.id)
        .first()
    )
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")
    db.query(ChatAgentCall).filter(ChatAgentCall.session_id == sess.id).delete()
    db.query(ChatMessage).filter(ChatMessage.session_id == sess.id).delete()
    db.commit()
    return {"status": "cleared", "session_id": session_id}


@router.get("/provider-status")
def get_chatbot_provider_status(current_user: User = Depends(get_current_user)):
    return llm_client.get_status()
