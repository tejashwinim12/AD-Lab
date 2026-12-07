"""
Create or reset dashboard accounts. The password is typed (hidden) and never
printed or stored in plain text.

    python -m backend.create_admin                         # create the 'admin' account
    python -m backend.create_admin --username alice --role Analyst
    python -m backend.create_admin --reset-password admin  # change a password
    python -m backend.create_admin --disable bob           # block an account
"""

import argparse
import getpass
import sys

from pwdlib import PasswordHash

from backend.auth import validate_password
from backend.database import Base, SessionLocal, engine
from backend.models import AuthUser

hasher = PasswordHash.recommended()


def ask_password(username):
    while True:
        password = getpass.getpass(f"New password for '{username}': ")
        problem = validate_password(password, username)
        if problem:
            print(problem)
            continue
        if getpass.getpass("Repeat it: ") != password:
            print("Passwords don't match.")
            continue
        return password


def main(argv=None):
    parser = argparse.ArgumentParser(description="Manage dashboard accounts.")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--role", choices=["Admin", "Analyst"], default="Admin")
    parser.add_argument("--reset-password", metavar="USERNAME")
    parser.add_argument("--disable", metavar="USERNAME")
    args = parser.parse_args(argv)

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if args.disable:
            user = db.query(AuthUser).filter(AuthUser.username == args.disable).first()
            if user is None:
                sys.exit(f"No account named '{args.disable}'.")
            user.enabled = False
            db.commit()
            print(f"Account '{args.disable}' disabled. Its sessions stop working now.")
            return

        if args.reset_password:
            user = db.query(AuthUser).filter(AuthUser.username == args.reset_password).first()
            if user is None:
                sys.exit(f"No account named '{args.reset_password}'.")
            user.password_hash = hasher.hash(ask_password(user.username))
            user.enabled = True
            db.commit()
            print(f"Password for '{user.username}' changed.")
            return

        if db.query(AuthUser).filter(AuthUser.username == args.username).first():
            sys.exit(
                f"Account '{args.username}' already exists. "
                f"To change its password: python -m backend.create_admin --reset-password {args.username}"
            )
        db.add(AuthUser(
            username=args.username,
            password_hash=hasher.hash(ask_password(args.username)),
            role=args.role,
            enabled=True,
        ))
        db.commit()
        print(f"{args.role} account '{args.username}' created.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
