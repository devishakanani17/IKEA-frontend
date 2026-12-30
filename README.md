# Shaily ACMS Authentication Starter

A local-first starter for User ID + Password authentication with five roles:
`super_admin`, `admin`, `compliance_manager`, `operator`, `viewer`.

## Included
- FastAPI + SQLAlchemy + PostgreSQL
- Argon2 password hashing
- JWT session in HttpOnly cookie
- CSRF double-submit cookie/header for authenticated state-changing requests
- Role checks on backend routes
- Admin user creation and admin-assisted password reset
- Company-email OTP password reset (SMTP)
- React + Vite login, forgot-password, OTP reset and role dashboard
- Docker Compose for local development

## Important scope
This is a starter, not a production-certified deployment. It has not been integrated with the existing Shaily ACMS repository or tested against Shaily's server/network. Before production:
1. Obtain Shaily IT/security approval for hosting, VPN, DNS, TLS certificates, email delivery and account policies.
2. Replace development secrets; use a secret manager or protected server-side environment files.
3. Configure HTTPS and set `COOKIE_SECURE=true`.
4. Add rate limiting / account lockout at the reverse proxy or API layer, security monitoring, audit retention and alerting.
5. Use Alembic migrations instead of `create_all()` for production schema changes.
6. Add MFA if company policy requires it.
7. Review role permissions with Shaily's process owner. The sample permissions are illustrative.
8. Configure reliable SMTP. OTP reset will not deliver mail until SMTP settings are configured.
9. Back up PostgreSQL and test restore.
10. Do not expose PostgreSQL to the internet. Remote staff should use the approved company VPN or approved zero-trust access.

## Run locally with Docker
1. Copy `.env.example` to `.env`.
2. Set long random values for `SECRET_KEY` and `CSRF_SECRET`.
3. Set `BOOTSTRAP_ADMIN_USER_ID`, `BOOTSTRAP_ADMIN_EMAIL`, and `BOOTSTRAP_ADMIN_PASSWORD`.
4. Run:
   ```bash
   docker compose up --build
   ```
5. Open `http://localhost:5173`.

The bootstrap super-admin is created on API startup only if no user exists. Remove bootstrap credentials from the environment after initial setup and rotate the password immediately.

## API overview
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `POST /api/auth/change-password`
- `POST /api/auth/forgot-password`
- `POST /api/auth/reset-password-otp`
- `GET /api/admin/users` (Admin / Super Admin)
- `POST /api/admin/users` (Admin / Super Admin)
- `POST /api/admin/users/{user_id}/reset-password` (Admin / Super Admin)
- `GET /api/health`

## Role policy sample
- Super Admin: user and role administration; all app modules
- Admin: user administration; operational modules
- Compliance Manager: review/approve compliance work
- Operator: upload and process documents
- Viewer: read-only access to permitted reports

The sample endpoints demonstrate authentication and role enforcement. Connect the existing compliance automation through separate authorized API endpoints and background jobs; do not execute long PDF/BOM processing inside a login request.
