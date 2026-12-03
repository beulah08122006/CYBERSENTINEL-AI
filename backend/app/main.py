import asyncio
import logging
from datetime import datetime, timezone
from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import text
from sqlalchemy.orm import joinedload
from app.api.routes import (
    agents,
    auth,
    chat,
    dashboard,
    datasets,
    events,
    hunting,
    incidents,
    intelligence,
    labs,
    models,
    network,
    operations,
    responses,
    voice,
)
from app.core.config import get_settings
from app.core.websocket import ws_manager
from app.database.session import engine, get_db
from app.models import User
from app.security.auth import decode_access_token

settings = get_settings()
logger = logging.getLogger("cybersentinel")
if "change-in-production" in settings.JWT_SECRET_KEY or "replace-with" in settings.JWT_SECRET_KEY:
    if settings.APP_ENV.lower() == "production":
        raise RuntimeError("Insecure default JWT_SECRET_KEY is forbidden when APP_ENV=production")
    logger.warning("Using development default JWT_SECRET_KEY; set a strong secret in .env before production deployment.")

limiter = Limiter(key_func=get_remote_address, default_limits=[settings.RATE_LIMIT_DEFAULT])

app = FastAPI(
    title="CYBERSENTINEL AI API",
    description="Autonomous Multi-Agent Cyber Threat Detection, Investigation, Intelligence and Response System",
    version="1.0.0",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=()"
    if request.url.path.startswith("/api/auth"):
        response.headers["Cache-Control"] = "no-store"
    return response

for router in [
    auth.router,
    dashboard.router,
    events.router,
    datasets.router,
    models.router,
    agents.router,
    labs.router,
    intelligence.router,
    incidents.router,
    responses.router,
    network.router,
    operations.router,
    hunting.router,
    chat.router,
    voice.router,
]:
    app.include_router(router)


@app.get("/api/health")
def health_check():
    db_ok = False
    db_err = None
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception as exc:
        db_err = str(exc)

    return {
        "status": "ok" if db_ok else "degraded",
        "service": settings.APP_NAME,
        "demo_mode": settings.DEMO_MODE,
        "database": "connected" if db_ok else "unavailable",
        "database_error": db_err,
    }


@app.websocket("/ws/soc")
async def soc_websocket(websocket: WebSocket, token: str = Query(default="")):
    if not token:
        await websocket.close(code=4401, reason="Authentication token required")
        return

    try:
        payload = decode_access_token(token)
        username = payload.get("sub")
        if not username:
            await websocket.close(code=4401, reason="Invalid token subject")
            return
        db_gen = app.dependency_overrides.get(get_db, get_db)()
        db = next(db_gen)
        try:
            user = (
                db.query(User)
                .options(joinedload(User.role))
                .filter(User.username == username)
                .first()
            )
            if not user or not user.is_active:
                await websocket.close(code=4401, reason="Account disabled or not found")
                return
            role_name = user.role.name if user.role else "viewer"
        finally:
            try:
                next(db_gen)
            except StopIteration:
                pass
    except Exception:
        await websocket.close(code=4401, reason="Invalid or expired token")
        return

    await ws_manager.connect(websocket, username=username, role=role_name)
    try:
        await websocket.send_json(
            {
                "type": "soc_connected",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {"status": "streaming", "username": username, "role": role_name},
            }
        )
        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                if msg == "ping":
                    await websocket.send_json(
                        {
                            "type": "pong",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "payload": {"ok": True},
                        }
                    )
            except asyncio.TimeoutError:
                await websocket.send_json(
                    {
                        "type": "heartbeat",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "payload": {"status": "alive"},
                    }
                )
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)
