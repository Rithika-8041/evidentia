"""Accounts and sessions stored in PostgreSQL."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from datetime import datetime, timedelta, timezone
from time import monotonic

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.database.models import Account, LoginSession

COOKIE = "evidentia_session"
SESSION_DAYS = 30
MAX_FAILURES, LOCK_SECONDS = 5, 300
_failures: dict[str, list[float]] = {}
_lock = threading.Lock()


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}:{_scrypt(password, salt).hex()}"


_DUMMY = hash_password(secrets.token_hex(8))


def check_password(password: str, stored: str) -> bool:
    salt, digest = stored.split(":")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)).hex(), digest)


def any_exist(db: Session) -> bool:
    return bool(db.scalar(select(func.count()).select_from(Account)))


def locked(username: str) -> bool:
    with _lock:
        recent = [t for t in _failures.get(username, []) if monotonic() - t < LOCK_SECONDS]
        if recent:
            _failures[username] = recent
        else:
            _failures.pop(username, None)
        return len(recent) >= MAX_FAILURES


def verify(db: Session, username: str, password: str) -> Account | None:
    account = db.scalar(select(Account).where(Account.username == username))
    # Hash even for unknown names, so the response time does not reveal which accounts exist.
    ok = check_password(password, account.password_hash if account else _DUMMY) and account is not None
    with _lock:
        if ok:
            _failures.pop(username, None)
        else:
            _failures.setdefault(username, []).append(monotonic())
    return account if ok else None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(db: Session, account: Account) -> str:
    """Only a hash is stored, so a copy of the database can't be used to take over a session."""
    now = datetime.now(timezone.utc)
    db.execute(delete(LoginSession).where(LoginSession.expires_at < now))
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=_digest(token), account_id=account.id, expires_at=now + timedelta(days=SESSION_DAYS)))
    db.commit()
    return token


def from_session(db: Session, token: str | None) -> Account | None:
    if not token:
        return None
    return db.scalar(select(Account).join(LoginSession, LoginSession.account_id == Account.id)
                     .where(LoginSession.token_hash == _digest(token), LoginSession.expires_at > datetime.now(timezone.utc)))


def end_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(LoginSession).where(LoginSession.token_hash == _digest(token)))
        db.commit()
