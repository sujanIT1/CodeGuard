"""Step 9.1: create accounts from the terminal. Passwords are typed in, never passed as arguments.

    python -m app.cli create-user sujan --role admin
"""
import argparse
import getpass
import sys

from sqlalchemy import select

from app import models  # noqa: F401
from app.db import Base, SessionLocal, engine
from app.models import User
from app.services.auth import MIN_PASSWORD, clean_username, create_user, hash_password


def ask_password() -> str:
    first = getpass.getpass(f"Password (at least {MIN_PASSWORD} characters): ")
    if first != getpass.getpass("Repeat password: "):
        sys.exit("The two passwords are different. Nothing was changed.")
    return first


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user", help="add an account")
    cu.add_argument("username")
    cu.add_argument("--role", choices=["admin", "user"], default="user")
    rp = sub.add_parser("reset-password", help="set a new password for an account")
    rp.add_argument("username")
    args = parser.parse_args(argv)

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        try:
            if args.cmd == "create-user":
                user = create_user(db, args.username, ask_password(), args.role)
                print(f"Created {user.role} account '{user.username}'.")
            else:
                user = db.scalar(select(User).where(User.username == clean_username(args.username)))
                if user is None:
                    sys.exit("No account with that username.")
                password = ask_password()
                if len(password) < MIN_PASSWORD:
                    sys.exit(f"Password must be at least {MIN_PASSWORD} characters.")
                user.password_hash = hash_password(password)
                db.commit()
                print(f"Password updated for '{user.username}'.")
        except ValueError as e:
            sys.exit(str(e))


if __name__ == "__main__":
    main()