import secrets
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, HTTPException, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import text
from .database import Base, engine, get_db, SessionLocal
from .models import Role, User, PasswordResetOTP
from .schemas import LoginIn, UserOut, CreateUserIn, ChangePasswordIn, ForgotPasswordIn, ResetOTPIn
from .security import hash_password, verify_password, create_token, csrf_value
from .dependencies import current_user, require_csrf, allow_roles
from .config import settings
from .emailer import send_otp_email
from pydantic import ValidationError

app = FastAPI(title="Shaily ACMS Authentication API", version="0.1.0")
# Development only. Production should serve frontend and API on the same HTTPS origin.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)

ROLE_DESCRIPTIONS = {
    "super_admin": "Full system administration",
    "admin": "User administration and operational access",
    "compliance_manager": "Compliance review and approvals",
    "operator": "Document upload and processing",
    "viewer": "Read-only report access",
}

def seed_initial_data():
    Base.metadata.create_all(bind=engine)  # Starter convenience; use Alembic migrations in production.
    db = SessionLocal()
    try:
        for name, desc in ROLE_DESCRIPTIONS.items():
            if not db.query(Role).filter_by(name=name).first():
                db.add(Role(name=name, description=desc))
        db.commit()
        if settings.bootstrap_admin_user_id and settings.bootstrap_admin_password:
            if db.query(User).count() == 0:
                role = db.query(Role).filter_by(name="super_admin").one()
                db.add(User(
                    user_id=settings.bootstrap_admin_user_id.strip(),
                    full_name=settings.bootstrap_admin_name,
                    email=settings.bootstrap_admin_email.lower().strip(),
                    password_hash=hash_password(settings.bootstrap_admin_password),
                    role_id=role.id,
                    is_active=True,
                    force_password_change=True,
                ))
                db.commit()
    finally:
        db.close()

@app.on_event("startup")
def startup():
    seed_initial_data()

def user_out(user: User):
    return {
        "user_id": user.user_id,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role.name,
        "force_password_change": user.force_password_change,
    }

def set_auth_cookies(response: Response, user_id: str):
    token = create_token(user_id)
    csrf = csrf_value()
    response.set_cookie(
        "acms_session", token, httlponly=True, secure=settings.cookie_secure,
        samesite=settings.cookie_samesite, max_age=settings.access_token_minutes * 60,
        path="/",
    )
    response.set_cookie(
        "acms_csrf", csrf, httponly=False, secure=settings.cookie_secure,
        samesite=settings.cookie_samesite, max_age=settings.access_token_minutes * 60,
        path="/",
    )

def clear_auth_cookies(response: Response):
    response.delete_cookie("acms_session", path="/", secure=settings.cookie_secure, samesite=settings.cookie_samesite)
    response.delete_cookie("acms_csrf", path="/", secure=settings.cookie_secure, samesite=settings.cookie_samesite)

@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok"}

@app.post("/api/auth/login")
def login(data: LoginIn, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).options(joinedload(User.role)).filter(
        User.user_id == data.user_id.strip()
    ).first()
    if not user or not user.is_active or not verify_password(data.password, user.password_hash):
        # Use the same message for unknown IDs and wrong passwords.
        raise HTTPException(status_code=401, detail="Invalid User ID or password")
    set_auth_cookies(response, user.user_id)
    return {"user": user_out(user)}

@app.post("/api/auth/logout")
def logout(response: Response, _: None = Depends(require_csrf), user: User = Depends(current_user)):
    clear_auth_cookies(response)
    return {"message": "Signed out"}

@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return {"user": user_out(user)}

@app.post("/api/auth/change-password")
def change_password(data: ChangePasswordIn, _: None = Depends(require_csrf),
                    user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if data.current_password == data.new_password:
        raise HTTPException(status_code=400, detail="Choose a different password")
    user.password_hash = hash_password(data.new_password)
    user.force_password_change = False
    db.commit()
    return {"message": "Password changed"}

@app.post("/api/auth/forgot-password")
def forgot_password(data: ForgotPasswordIn, db: Session = Depends(get_db)):
    # Same response regardless of whether the account exists, to reduce account enumeration.
    user = db.query(User).filter(
        User.user_id == data.user_id.strip(),
        User.email == data.email.lower().strip(),
        User.is_active.is_(True),
    ).first()
    if user:
        otp = f"{secrets.randbelow(1_000_000):06d}"
        db.query(PasswordResetOTP).filter_by(user_id=user.id, used=False).update({"used": True})
        record = PasswordResetOTP(
            user_id=user.id,
            otp_hash=hash_password(otp),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.otp_ttl_minutes),
            attempts=0,
            used=False,
        )
        db.add(record)
        db.commit()
        try:
            send_otp_email(user.email, otp)
        except Exception:
            db.delete(record)
            db.commit()
            # Avoid returning SMTP details to the client.
            raise HTTPException(status_code=503, detail="Email service is unavailable. Contact an ACMS administrator.")
    return {"message": "If the User ID and registered email match, a reset code will be sent."}

@app.post("/api/auth/reset-password-otp")
def reset_password_otp(data: ResetOTPIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(
        User.user_id == data.user_id.strip(),
        User.email == data.email.lower().strip(),
        User.is_active.is_(True),
    ).first()
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired reset code")
    record = db.query(PasswordResetOTP).filter_by(user_id=user.id, used=False).order_by(PasswordResetOTP.id.desc()).first()
    now = datetime.now(timezone.utc)
    if not record or record.expires_at.replace(tzinfo=timezone.utc) < now or record.attempts >= 5:
        raise HTTPException(status_code=400, detail="Invalid or expired reset code")
    record.attempts += 1
    if not verify_password(data.otp, record.otp_hash):
        db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired reset code")
    record.used = True
    user.password_hash = hash_password(data.new_password)
    user.force_password_change = False
    db.commit()
    return {"message": "Password reset successfully. Please sign in again."}

@app.get("/api/admin/users")
def list_users(_: None = Depends(require_csrf),
               admin: User = Depends(allow_roles("super_admin", "admin")),
               db: Session = Depends(get_db)):
    users = db.query(User).options(joinedload(User.role)).order_by(User.id).all()
    return {"users": [user_out(u) for u in users]}

@app.post("/api/admin/users")
def create_user(data: CreateUserIn, _: None = Depends(require_csrf),
                admin: User = Depends(allow_roles("super_admin", "admin")),
                db: Session = Depends(get_db)):
    role = db.query(Role).filter_by(name=data.role).first()
    if not role:
        raise HTTPException(status_code=400, detail="Unknown role")
    if admin.role.name == "admin" and data.role == "super_admin":
        raise HTTPException(status_code=403, detail="Only a Super Admin can create another Super Admin")
    if db.query(User).filter((User.user_id == data.user_id.strip()) | (User.email == data.email.lower().strip())).first():
        raise HTTPException(status_code=409, detail="User ID or email already exists")
    user = User(
        user_id=data.user_id.strip(),
        full_name=data.full_name.strip(),
        email=data.email.lower().strip(),
        password_hash=hash_password(data.temporary_password),
        role_id=role.id,
        is_active=True,
        force_password_change=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"user": user_out(user), "message": "User created. Share the temporary password through an approved secure channel."}

@app.post("/api/admin/users/{target_user_id}/reset-password")
def admin_reset_password(target_user_id: str, _: None = Depends(require_csrf),
                         admin: User = Depends(allow_roles("super_admin", "admin")),
                         db: Session = Depends(get_db)):
    target = db.query(User).options(joinedload(User.role)).filter_by(user_id=target_user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if admin.role.name == "admin" and target.role.name == "super_admin":
        raise HTTPException(status_code=403, detail="Only a Super Admin can reset a Super Admin password")
    temporary_password = secrets.token_urlsafe(18)
    target.password_hash = hash_password(temporary_password)
    target.force_password_change = True
    db.query(PasswordResetOTP).filter_by(user_id=target.id, used=False).update({"used": True})
    db.commit()
    # Returned once to the authorized admin. In production, consider a secure invitation flow instead.
    return {"temporary_password": temporary_password, "message": "Give this temporary password to the employee through an approved secure channel."}

@app.get("/api/dashboard")
def dashboard(user: User = Depends(current_user)):
    # Illustrative role landing page; connect real ACMS data with object-level authorization.
    cards = {
        "super_admin": ["User Management", "System Settings", "All Compliance Projects", "Audit Logs"],
        "admin": ["User Management", "Project Overview", "Processing Activity"],
        "compliance_manager": ["Review Queue", "Approvals", "Compliance Reports"],
        "operator": ["Upload PDOC", "Upload BOM", "Run Compliance Processing", "My Jobs"],
        "viewer": ["Permitted Compliance Reports", "Project Status"],
    }
    return {"role": user.role.name, "cards": cards.get(user.role.name, [])}
