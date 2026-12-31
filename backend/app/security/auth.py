"""Who is asking, and what may they do?

EVIDENTIA_AUTH_MODE=password  people sign in with a username and password. The browser then keeps a session cookie for 30 days.
EVIDENTIA_AUTH_MODE=token     the same, kept as a separate name for older installations.
EVIDENTIA_AUTH_MODE=disabled  every request acts as a local admin. For automated tests only.

Scripts can send "Authorization: Bearer <token>" instead, with tokens configured as name:role:token.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database.models import AuditLog
from app.database.session import get_db
from app.security import accounts

PERMISSIONS = {
    "viewer": {"read"},
    "analyst": {"read", "read_raw", "write", "investigate"},
    "admin": {"read", "read_raw", "write", "investigate", "delete", "audit", "train"},
}


@dataclass(frozen=True)
class User:
    name: str
    role: str

    def can(self, permission: str) -> bool:
        return permission in PERMISSIONS.get(self.role, set())


def _tokens() -> list[tuple[str, str, str]]:
    entries = [t.strip().split(":", 2) for t in get_settings().auth_tokens.split(",") if t.strip()]
    return [(e[0], e[1], e[2]) for e in entries if len(e) == 3 and e[1] in PERMISSIONS and len(e[2]) >= 16]


def identify(request: Request, db: Session) -> User | None:
    """The person behind a request, or None."""
    mode = get_settings().auth_mode
    if mode == "disabled":
        return User("local-analyst", "admin")
    if mode not in ("password", "token"):
        raise HTTPException(500, "EVIDENTIA_AUTH_MODE must be 'password', 'token' or 'disabled'.")
    supplied = request.headers.get("authorization", "")
    supplied = supplied[7:].strip() if supplied.lower().startswith("bearer ") else ""
    match = None
    for name, role, token in _tokens():  # compare with every token so timing says nothing about which one matched
        if hmac.compare_digest(token.encode(), supplied.encode()):
            match = User(name, role)
    if match is None and (account := accounts.from_session(db, request.cookies.get(accounts.COOKIE))):
        match = User(account.username, account.role)
    return match


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = identify(request, db)
    if user is None:
        raise HTTPException(401, "Please sign in.", headers={"WWW-Authenticate": "Bearer"})
    return user


def require(permission: str):
    def check(user: User = Depends(current_user)) -> User:
        if not user.can(permission):
            raise HTTPException(403, f"Your role ({user.role}) does not allow this action.")
        return user
    return check


def audit(db: Session, user: User, action: str, target: str | None = None, **details) -> None:
    db.add(AuditLog(actor=user.name, role=user.role, action=action, target=target, details=details))
    db.commit()
