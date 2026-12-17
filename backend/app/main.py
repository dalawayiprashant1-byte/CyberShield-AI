from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.deps import get_client_ip
from app.api.routes import admin, auth, history, safety, scans
from app.core.config import ROOT_DIR, get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import rate_limiter, utcnow
from app.models.models import ScanRecord
from app.services.scan_service import delete_stored_scan_file
from app.services.seed_data import seed_initial_data


FRONTEND_DIST_DIR = ROOT_DIR / "frontend" / "dist"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened security response headers and enforce global IP rate limits."""

    async def dispatch(self, request: Request, call_next):
        settings = get_settings()
        client_ip = get_client_ip(request)
        path = request.url.path
        if path.startswith("/api/") and not path.startswith("/api/v1/health"):
            allowed, retry_after = rate_limiter.check(
                f"global:{client_ip}", settings.rate_limit_per_minute, 60
            )
            if not allowed:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": f"Global rate limit exceeded. Retry in {retry_after}s."},
                    headers={"Retry-After": str(retry_after)},
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(self)"
        if settings.app_env == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if not path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; object-src 'none'; frame-ancestors 'none';"
            )
        return response


def purge_expired_scans() -> int:
    db = SessionLocal()
    try:
        now = utcnow()
        expired = (
            db.query(ScanRecord)
            .filter(ScanRecord.expires_at.isnot(None), ScanRecord.expires_at < now)
            .all()
        )
        count = len(expired)
        for rec in expired:
            delete_stored_scan_file(rec)
            db.delete(rec)
        if count:
            db.commit()
        return count
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    purge_expired_scans()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="CyberShield AI — Public Cybersecurity Awareness & Threat Detection API",
        version="1.0.0",
        description="STOP. SCAN. VERIFY. STAY SAFE. Multi-engine threat analysis and public cyber safety platform.",
        lifespan=lifespan,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Guest-Session"],
    )

    @app.get("/api/v1/health", tags=["System"])
    def health_check():
        return {
            "status": "ok",
            "service": settings.app_name,
            "environment": settings.app_env,
        }

    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(scans.router, prefix="/api/v1")
    app.include_router(history.router, prefix="/api/v1")
    app.include_router(safety.router, prefix="/api/v1")
    app.include_router(admin.router, prefix="/api/v1")

    # Serve unified React SPA from frontend/dist when built so one single link serves everything
    dist_resolved = FRONTEND_DIST_DIR.resolve()
    assets_dir = FRONTEND_DIST_DIR / "assets"
    index_file = FRONTEND_DIST_DIR / "index.html"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

    if index_file.is_file():
        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API endpoint not found.")
            if full_path:
                candidate = (FRONTEND_DIST_DIR / full_path).resolve()
                if candidate.is_relative_to(dist_resolved) and candidate.is_file():
                    return FileResponse(candidate)
            return FileResponse(index_file)

    return app


app = create_app()
