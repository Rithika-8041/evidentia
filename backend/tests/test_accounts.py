import pytest
from sqlalchemy import delete, select

from app.database.models import Account, LoginSession
from app.database.session import SessionLocal
from app.security import accounts
from tests.conftest import API

ME = {"username": "Rithika", "password": "correct horse"}


@pytest.fixture
def signed_out(client, settings):
    settings(auth_mode="password")
    accounts._failures.clear()
    with SessionLocal() as db:
        db.execute(delete(Account))
        db.commit()
    client.cookies.clear()
    yield client
    client.cookies.clear()


def test_setup_works_once_then_sign_in(signed_out):
    c = signed_out
    assert c.get(f"{API}/auth/status").json() == {"user": None, "needs_setup": True, "needs_setup_code": False}
    assert c.get(f"{API}/cases").status_code == 401
    assert c.post(f"{API}/auth/setup", json={**ME, "password": "short"}).status_code == 422
    r = c.post(f"{API}/auth/setup", json=ME)
    assert r.json() == {"name": "rithika", "role": "admin"}
    assert "httponly" in r.headers["set-cookie"].lower() and "samesite=lax" in r.headers["set-cookie"].lower()
    assert c.get(f"{API}/cases").status_code == 200
    assert c.post(f"{API}/auth/setup", json={**ME, "username": "other"}).status_code == 409
    old = c.cookies.get(accounts.COOKIE)
    c.post(f"{API}/auth/logout")
    c.cookies.set(accounts.COOKIE, old)
    assert c.get(f"{API}/cases").status_code == 401, "signing out must end the session on the server"
    c.cookies.clear()
    assert c.post(f"{API}/auth/login", json=ME).status_code == 200
    assert c.get(f"{API}/auth/status").json()["user"]["name"] == "rithika"


def test_nothing_secret_is_stored(signed_out):
    signed_out.post(f"{API}/auth/setup", json=ME)
    with SessionLocal() as db:
        assert ME["password"] not in db.scalar(select(Account.password_hash))
        assert signed_out.cookies.get(accounts.COOKIE) not in db.scalars(select(LoginSession.token_hash)).all()


def test_wrong_passwords_lock_the_account(signed_out):
    c = signed_out
    c.post(f"{API}/auth/setup", json=ME)
    c.cookies.clear()
    codes = [c.post(f"{API}/auth/login", json={**ME, "password": "wrong"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    assert c.post(f"{API}/auth/login", json=ME).status_code == 429
    assert c.post(f"{API}/auth/login", json={"username": "nobody", "password": "x"}).json()["detail"] == "The username or password is wrong."


def test_older_token_setting_still_works(signed_out, settings):
    settings(auth_mode="token", auth_tokens="rithika:admin:an-older-token-0001")
    assert signed_out.get(f"{API}/cases", headers={"Authorization": "Bearer an-older-token-0001"}).status_code == 200
    assert signed_out.post(f"{API}/auth/setup", json=ME).status_code == 201
    assert signed_out.get(f"{API}/cases").status_code == 200


def test_public_site_needs_the_setup_code(signed_out, monkeypatch):
    from app.config import get_settings
    s = get_settings()
    monkeypatch.setattr(s, "cookie_secure", True)
    assert signed_out.post(f"{API}/auth/setup", json=ME).status_code == 403  # public, but no code configured
    monkeypatch.setattr(s, "setup_code", "long-random-code")
    assert signed_out.get(f"{API}/auth/status").json()["needs_setup_code"] is True
    assert signed_out.post(f"{API}/auth/setup", json={**ME, "setup_code": "guess"}).status_code == 403
    assert signed_out.post(f"{API}/auth/setup", json={**ME, "setup_code": "long-random-code"}).status_code == 201


def test_hosted_database_address_gets_the_driver():
    from app.config import Settings
    for prefix in ("postgres://", "postgresql://"):
        assert Settings(database_url=prefix + "u:p@h/d?sslmode=require").database_url == "postgresql+psycopg://u:p@h/d?sslmode=require"
