"""First-time setup, sign in and sign out."""
import hmac

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database.models import Account
from app.database.session import get_db
from app.security import accounts
from app.security.auth import User, audit, identify

router = APIRouter(prefix="/auth", tags=["sign-in"])


class Credentials(BaseModel):
    username: str = Field(min_length=2, max_length=40, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(max_length=200)


class NewAccount(Credentials):
    setup_code: str = Field("", max_length=200)


def _sign_in(db: Session, response: Response, account: Account) -> dict:
    token = accounts.start_session(db, account)
    response.set_cookie(accounts.COOKIE, token, max_age=accounts.SESSION_DAYS * 86400, httponly=True, samesite="lax",
                        secure=get_settings().cookie_secure, path="/")
    return {"name": account.username, "role": account.role}


@router.get("/status")
def status(request: Request, db: Session = Depends(get_db)):
    user = identify(request, db)
    return {"user": {"name": user.name, "role": user.role} if user else None, "needs_setup": user is None and not accounts.any_exist(db),
            "needs_setup_code": bool(get_settings().setup_code)}


@router.post("/setup", status_code=201)
def setup(body: NewAccount, response: Response, db: Session = Depends(get_db)):
    """Create the first account. Works once: as soon as an account exists, this is closed."""
    db.execute(text("LOCK TABLE accounts IN EXCLUSIVE MODE"))  # two simultaneous requests must not both succeed
    if accounts.any_exist(db):
        raise HTTPException(409, "An account already exists. Please sign in.")
    settings = get_settings()
    if settings.cookie_secure and not settings.setup_code:
        raise HTTPException(403, "This site is public. Set EVIDENTIA_SETUP_CODE on the server before creating the first account.")
    if settings.setup_code and not hmac.compare_digest(body.setup_code.strip().encode(), settings.setup_code.strip().encode()):
        raise HTTPException(403, "The setup code is wrong. It is the EVIDENTIA_SETUP_CODE value on the server.")
    if len(body.password) < 8:
        raise HTTPException(422, "Use a password with at least 8 characters.")
    account = Account(username=body.username.lower(), password_hash=accounts.hash_password(body.password), role="admin")
    db.add(account)
    db.commit()
    audit(db, User(account.username, "admin"), "account.create")
    return _sign_in(db, response, account)


@router.post("/login")
def login(body: Credentials, response: Response, db: Session = Depends(get_db)):
    name = body.username.lower()
    if accounts.locked(name):
        raise HTTPException(429, "Too many wrong passwords. Wait 5 minutes and try again.")
    account = accounts.verify(db, name, body.password)
    if account is None:
        audit(db, User(name, "none"), "account.login_failed")
        raise HTTPException(401, "The username or password is wrong.")
    audit(db, User(name, account.role), "account.login")
    return _sign_in(db, response, account)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    accounts.end_session(db, request.cookies.get(accounts.COOKIE))
    response.delete_cookie(accounts.COOKIE, path="/")
