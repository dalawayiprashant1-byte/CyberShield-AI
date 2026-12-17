from __future__ import annotations

import smtplib
from datetime import timedelta, timezone
from email.message import EmailMessage

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.api.deps import (
    bearer_scheme,
    enforce_rate_limit,
    get_client_ip,
    get_current_user,
    record_audit_log,
)
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_secure_token,
    hash_password,
    hash_token,
    utcnow,
    verify_password,
)
from app.models.models import User, UserSession, VerificationToken
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    ProfileUpdateRequest,
    RefreshRequest,
    RegisterRequest,
    SessionOut,
    UserPublic,
    VerifyEmailRequest,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
settings = get_settings()


def _to_user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        preferred_language=user.preferred_language,
        is_active=user.is_active,
        is_verified=user.is_verified,
        save_scan_history=user.save_scan_history,
        allow_external_intel=user.allow_external_intel,
        created_at=user.created_at,
    )


def _send_email_if_configured(to_email: str, subject: str, body: str) -> bool:
    if not settings.smtp_host.strip() or not settings.smtp_user.strip():
        return False
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.smtp_from
        msg["To"] = to_email
        msg.set_content(body)
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            server.starttls()
            if settings.smtp_password:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        return True
    except Exception:
        return False


def _issue_session_tokens(user: User, request: Request, db: Session) -> tuple[str, str, object]:
    jti = generate_secure_token(24)
    access_token, access_exp = create_access_token(user.id, user.role, jti)
    refresh_token, refresh_exp = create_refresh_token(user.id, jti)

    session = UserSession(
        user_id=user.id,
        jti=jti,
        refresh_token_hash=hash_token(refresh_token),
        ip_address=get_client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:250],
        expires_at=refresh_exp,
    )
    db.add(session)
    db.commit()
    return access_token, refresh_token, access_exp


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("auth_register", settings.auth_rate_limit_per_minute))],
)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="user",
        preferred_language=payload.preferred_language,
        save_scan_history=payload.save_scan_history,
        allow_external_intel=payload.allow_external_intel,
        is_verified=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    raw_verify_token = generate_secure_token(24)
    db.add(
        VerificationToken(
            user_id=user.id,
            token_hash=hash_token(raw_verify_token),
            purpose="email_verify",
            expires_at=utcnow() + timedelta(hours=24),
        )
    )
    db.commit()

    sent = _send_email_if_configured(
        user.email,
        "Verify your CyberShield AI account",
        f"Your CyberShield email verification token is:\n\n{raw_verify_token}\n\nExpires in 24 hours.",
    )

    access_token, refresh_token, expires_at = _issue_session_tokens(user, request, db)
    record_audit_log(
        db,
        action="user_registered",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        ip_address=get_client_ip(request),
    )

    preview = raw_verify_token if (not sent and settings.app_env in {"development", "test"}) else None
    return AuthResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_at=expires_at,
        user=_to_user_public(user),
        verification_token_preview=preview,
    )


@router.post(
    "/login",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_rate_limit("auth_login", settings.auth_rate_limit_per_minute))],
)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    ip = get_client_ip(request)

    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This account has been deactivated.")

    if user.locked_until:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > utcnow():
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= 5:
            user.locked_until = utcnow() + timedelta(minutes=15)
            user.failed_login_attempts = 0
        db.commit()
        record_audit_log(
            db,
            action="login_failed",
            resource_type="user",
            resource_id=user.id,
            actor_user_id=user.id,
            ip_address=ip,
            severity="warning",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

    access_token, refresh_token, expires_at = _issue_session_tokens(user, request, db)
    record_audit_log(
        db,
        action="login_success",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        ip_address=ip,
    )
    return AuthResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_at=expires_at,
        user=_to_user_public(user),
    )


@router.post("/refresh", response_model=AuthResponse)
def refresh_session(payload: RefreshRequest, request: Request, db: Session = Depends(get_db)):
    try:
        claims = decode_token(payload.refresh_token)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.") from exc

    if claims.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type.")

    jti = claims.get("jti")
    session = db.query(UserSession).filter(UserSession.jti == jti).first()
    if not session or session.revoked or session.refresh_token_hash != hash_token(payload.refresh_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh session revoked or invalid.")

    exp = session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh session expired.")

    user = db.query(User).filter(User.id == session.user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not active.")

    # Rotate session on refresh
    session.revoked = True
    db.commit()
    access_token, new_refresh, expires_at = _issue_session_tokens(user, request, db)
    return AuthResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_at=expires_at,
        user=_to_user_public(user),
    )


@router.post("/logout")
def logout(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if credentials and credentials.credentials:
        claims = decode_token(credentials.credentials)
        jti = claims.get("jti")
        session = db.query(UserSession).filter(UserSession.jti == jti, UserSession.user_id == user.id).first()
        if session:
            session.revoked = True
            db.commit()
    record_audit_log(
        db,
        action="logout",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        ip_address=get_client_ip(request),
    )
    return {"message": "Logged out and session revoked."}


@router.post("/verify-email")
def verify_email(payload: VerifyEmailRequest, request: Request, db: Session = Depends(get_db)):
    record = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.token_hash == hash_token(payload.token.strip()),
            VerificationToken.purpose == "email_verify",
            VerificationToken.used.is_(False),
        )
        .first()
    )
    if not record:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or already used token.")
    exp = record.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Verification token expired.")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    user.is_verified = True
    record.used = True
    db.commit()
    record_audit_log(
        db,
        action="email_verified",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        ip_address=get_client_ip(request),
    )
    return {"message": "Email successfully verified."}


@router.post(
    "/password-reset/request",
    dependencies=[Depends(enforce_rate_limit("auth_reset", settings.auth_rate_limit_per_minute))],
)
def request_password_reset(payload: PasswordResetRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    preview = None
    if user:
        raw_token = generate_secure_token(24)
        db.add(
            VerificationToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                purpose="password_reset",
                expires_at=utcnow() + timedelta(hours=1),
            )
        )
        db.commit()
        sent = _send_email_if_configured(
            user.email,
            "CyberShield AI Password Reset",
            f"Use this password reset token within 1 hour:\n\n{raw_token}",
        )
        if not sent and settings.app_env in {"development", "test"}:
            preview = raw_token
    return {
        "message": "If an account exists for that email, reset instructions have been processed.",
        "reset_token_preview": preview,
    }


@router.post("/password-reset/confirm")
def confirm_password_reset(payload: PasswordResetConfirmRequest, request: Request, db: Session = Depends(get_db)):
    record = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.token_hash == hash_token(payload.token.strip()),
            VerificationToken.purpose == "password_reset",
            VerificationToken.used.is_(False),
        )
        .first()
    )
    if not record:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or used reset token.")
    exp = record.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token expired.")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    user.password_hash = hash_password(payload.new_password)
    record.used = True
    # Revoke all active sessions after password reset
    db.query(UserSession).filter(UserSession.user_id == user.id).update({"revoked": True})
    db.commit()
    record_audit_log(
        db,
        action="password_reset",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        ip_address=get_client_ip(request),
    )
    return {"message": "Password updated and existing sessions revoked."}


@router.get("/me", response_model=UserPublic)
def get_me(user: User = Depends(get_current_user)):
    return _to_user_public(user)


@router.patch("/me", response_model=UserPublic)
def update_me(
    payload: ProfileUpdateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.preferred_language is not None:
        user.preferred_language = payload.preferred_language
    if payload.save_scan_history is not None:
        user.save_scan_history = payload.save_scan_history
    if payload.allow_external_intel is not None:
        user.allow_external_intel = payload.allow_external_intel
    db.commit()
    db.refresh(user)
    return _to_user_public(user)


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id)
        .order_by(UserSession.created_at.desc())
        .limit(20)
        .all()
    )
    return [
        SessionOut(
            id=r.id,
            ip_address=r.ip_address,
            user_agent=r.user_agent,
            revoked=r.revoked,
            expires_at=r.expires_at,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/sessions/{session_id}/revoke")
def revoke_session(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(UserSession).filter(UserSession.id == session_id, UserSession.user_id == user.id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    row.revoked = True
    db.commit()
    return {"message": "Session revoked."}
