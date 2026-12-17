# CyberShield AI — Production & Staging Deployment Guide

## 1. Prerequisites
- Docker & Docker Compose v2 (for containerized staging/production), OR
- Python 3.14+ & Node.js 20+ & PostgreSQL 16+ (for bare-metal hosting)

## 2. Generate Production Secrets
Never reuse development defaults in `.env`.
```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
```
Set:
- `APP_ENV=production`
- `SECRET_KEY=<generated 64-hex secret>`
- `DATABASE_URL=postgresql+psycopg://cybershield:<STRONG_PASS>@<HOST>:5432/cybershield`
- `CORS_ORIGINS=https://your-domain.example`
- `ADMIN_BOOTSTRAP_EMAIL` & `ADMIN_BOOTSTRAP_PASSWORD` (only for initial admin provisioning, then remove password or rotate immediately)

## 3. Database Migrations
Run Alembic migrations against PostgreSQL:
```bash
cd backend
alembic upgrade head
```
Or reference the equivalent DDL in `database/schema.sql`.

## 4. Network & SSRF Isolation (Production Hardening)
- Keep `ALLOW_ACTIVE_URL_FETCH=false` unless the backend container sits inside a dedicated egress-filtered subnet blocking RFC1918, loopback, and cloud metadata IPs (`169.254.169.254`).
- Terminate TLS (HTTPS) in front of Nginx using Let's Encrypt / cloud load balancer with HSTS enabled.
- Configure log rotation and schedule periodic purging of expired guest records & quarantined files.

## 5. Docker Deployment
```bash
cd deployment
docker compose up -d --build
```
Include ClamAV malware scanning:
```bash
cd deployment
docker compose --profile antivirus up -d --build
```
