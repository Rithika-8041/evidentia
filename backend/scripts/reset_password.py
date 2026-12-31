"""Set a new password for an account:  python -m scripts.reset_password rithika"""
import getpass
import sys

from sqlalchemy import delete, select

from app.database.models import Account, LoginSession
from app.database.session import SessionLocal
from app.security.accounts import hash_password


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python -m scripts.reset_password <username>")
    with SessionLocal() as db:
        account = db.scalar(select(Account).where(Account.username == sys.argv[1].lower()))
        if account is None:
            raise SystemExit(f"There is no account '{sys.argv[1]}'. Accounts: {', '.join(db.scalars(select(Account.username))) or 'none'}")
        password = getpass.getpass("New password (at least 8 characters): ")
        if len(password) < 8:
            raise SystemExit("That is too short.")
        account.password_hash = hash_password(password)
        db.execute(delete(LoginSession).where(LoginSession.account_id == account.id))
        db.commit()
        print("Password changed. Other devices were signed out.")


if __name__ == "__main__":
    main()
