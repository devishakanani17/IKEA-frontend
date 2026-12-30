import hmac
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from .database import get_db
from .models import User
from .security import read_token
from .config import settings

def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get("acms_session")
    user_id = read_token(token) if token else None
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Please sign in")
    user = db.query(User).filter(User.user_id == user_id, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="Please sign in")
    return user

def require_csrf(request: Request):
    cookie = request.cookies.get("acms_csrf", "")
    header = request.headers.get("X-CSRF-Token", "")
    if not cookie or not header or not hmac.compare_digest(cookie, header):
        raise HTTPException(status_code=403, detail="CSRF validation failed")

def allow_roles(*roles: str):
    def checker(user: User = Depends(current_user)):
        if user.role.name not in roles:
            raise HTTPException(status_code=403, detail="You do not have permission")
        return user
    return checker
