from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session, joinedload
from app.core.config import get_settings
from app.database.session import get_db
from app.models import User
from app.schemas.auth import LoginRequest, TokenResponse, UserProfile
from app.security.auth import (
    create_access_token,
    get_current_user,
    record_audit_log,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
settings = get_settings()


def _serialize_user(user: User) -> UserProfile:
    return UserProfile(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role.name if user.role else "viewer",
        permissions=user.role.permissions_json if user.role else {},
        is_active=user.is_active,
        last_login_at=user.last_login_at,
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    user = (
        db.query(User)
        .options(joinedload(User.role))
        .filter(User.username == payload.username.strip())
        .first()
    )
    if not user or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            category="auth",
            action="login_failed",
            resource_type="user",
            resource_id=payload.username,
            status_value="failed",
            ip_address=client_ip,
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token = create_access_token(
        {
            "sub": user.username,
            "uid": user.id,
            "role": user.role.name if user.role else "viewer",
        }
    )

    record_audit_log(
        db,
        category="auth",
        action="login_success",
        resource_type="user",
        resource_id=str(user.id),
        status_value="success",
        user=user,
        ip_address=client_ip,
    )

    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
        user=_serialize_user(user),
    )


@router.post("/logout")
def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    record_audit_log(
        db,
        category="auth",
        action="logout",
        resource_type="user",
        resource_id=str(current_user.id),
        status_value="success",
        user=current_user,
        ip_address=client_ip,
    )
    return {"status": "logged_out", "username": current_user.username}


@router.get("/me", response_model=UserProfile)
def get_me(current_user: User = Depends(get_current_user)):
    return _serialize_user(current_user)
