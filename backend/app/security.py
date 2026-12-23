"""Password hashing, JWT (access + refresh), RBAC dependencies, auth rate limiting."""
import time, hmac, os
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import bcrypt, jwt
from fastapi import Depends, HTTPException, Request, Header
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from .config import JWT_SECRET, ACCESS_MIN, REFRESH_DAYS
from .db import get_db
from .models import Account

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)
COLLECTOR_KEY = os.getenv("COLLECTOR_API_KEY", "collector-dev-key")

def hash_pw(p: str) -> str:
    return bcrypt.hashpw(p.encode()[:72], bcrypt.gensalt(rounds=10)).decode()

def verify_pw(p: str, h: str) -> bool:
    try:
        return bcrypt.checkpw(p.encode()[:72], h.encode())
    except ValueError:
        return False

def make_token(sub: str, role: str, kind: str, minutes: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": sub, "role": role, "typ": kind, "iat": now, "exp": now + timedelta(minutes=minutes)}, JWT_SECRET, algorithm="HS256")

def issue_pair(acc: Account) -> dict:
    return {"access_token": make_token(acc.username, acc.role, "access", ACCESS_MIN),
            "refresh_token": make_token(acc.username, acc.role, "refresh", REFRESH_DAYS * 1440),
            "token_type": "bearer", "role": acc.role, "username": acc.username, "expires_in": ACCESS_MIN * 60}

def decode(token: str, kind: str = "access") -> dict:
    try:
        p = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired")
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")
    if p.get("typ") != kind:
        raise HTTPException(401, "Wrong token type")
    return p

def current_account(token: str | None = Depends(oauth2), db: Session = Depends(get_db)) -> Account:
    if not token:
        raise HTTPException(401, "Not authenticated")
    p = decode(token)
    acc = db.query(Account).filter_by(username=p["sub"], active=True).first()
    if not acc:
        raise HTTPException(401, "Account disabled")
    return acc

def require(*roles: str):
    """RBAC enforced server side. admin implicitly satisfies everything."""
    def dep(acc: Account = Depends(current_account)) -> Account:
        if acc.role != "admin" and acc.role not in roles:
            raise HTTPException(403, f"Requires role: {', '.join(roles)}")
        return acc
    return dep

def ingest_actor(request: Request, x_api_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> str:
    """Collectors authenticate with X-API-Key; humans with a JWT (analyst+)."""
    if x_api_key is not None:
        if hmac.compare_digest(x_api_key, COLLECTOR_KEY):
            return "collector"
        raise HTTPException(401, "Bad API key")
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Not authenticated")
    p = decode(auth[7:])
    if p["role"] not in ("admin", "analyst"):
        raise HTTPException(403, "Requires analyst")
    return p["sub"]

_hits: dict[str, deque] = defaultdict(deque)
def rate_limit(request: Request, limit: int = 10, window: int = 60):
    key = request.client.host if request.client else "x"
    q = _hits[key]; now = time.time()
    while q and q[0] < now - window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "Too many attempts, slow down")
    q.append(now)
