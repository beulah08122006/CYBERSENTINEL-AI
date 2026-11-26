from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from app.api.routes import (
    agents,
    auth,
    chat,
    dashboard,
    incidents,
    intelligence,
    labs,
    network,
    operations,
    responses,
)
from app.core.config import get_settings
from app.core.websocket import ws_manager

settings = get_settings()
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

for router in [
    auth.router,
    dashboard.router,
    agents.router,
    labs.router,
    intelligence.router,
    incidents.router,
    responses.router,
    network.router,
    operations.router,
    chat.router,
]:
    app.include_router(router)


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "demo_mode": settings.DEMO_MODE,
    }


@app.websocket("/ws/soc")
async def soc_websocket(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "soc_connected", "payload": {"status": "streaming"}})
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong", "payload": {"ok": True}})
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)
