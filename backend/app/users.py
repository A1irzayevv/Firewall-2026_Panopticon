"""Manage user accounts.

  python -m app.users list
  python -m app.users add <username>       (asks for the password)
  python -m app.users passwd <username>    (asks for the new password; logs the user out)
  python -m app.users remove <username>
  python -m app.users hash                 (asks for a password; prints the .env line for the admin)

With Docker:  docker compose exec backend python -m app.users add alice
For scripts, pass --password-stdin and pipe the password in.
"""

import argparse
import getpass
import sys

from app.core.config import settings
from app.core.passwords import hash_password, password_problem
from app.db import ScanDB


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    if getpass.getpass("Repeat password: ") != first:
        sys.exit("Passwords don't match")
    return first


def _new_password_hash(from_stdin: bool) -> str:
    password = _read_password(from_stdin)
    if problem := password_problem(password):
        sys.exit(problem)
    return hash_password(password)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.users", description="Manage user accounts")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show all usernames")
    for cmd, text in (("add", "create a user"), ("passwd", "change a password")):
        p = sub.add_parser(cmd, help=text)
        p.add_argument("username")
        p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    sub.add_parser("remove", help="delete a user").add_argument("username")
    p = sub.add_parser("hash", help="print PANOPTICON_ADMIN_PASSWORD_HASH for .env")
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    args = parser.parse_args(argv)

    if args.command == "hash":
        # Single quotes stop Docker Compose from treating each $ in the hash as a variable
        print(f"PANOPTICON_ADMIN_PASSWORD_HASH='{_new_password_hash(args.password_stdin)}'")
        return 0

    settings.ensure_dirs()
    db = ScanDB(settings.db_path)

    if args.command == "list":
        for name in db.list_users():
            print(name)
    elif args.command == "add":
        if db.password_hash(args.username) is not None:
            sys.exit(f"User '{args.username.strip().lower()}' already exists")
        try:
            name = db.create_user(args.username, _new_password_hash(args.password_stdin))
        except ValueError as e:
            sys.exit(str(e))
        print(f"Created user '{name}'")
    elif args.command == "passwd":
        if db.password_hash(args.username) is None:
            sys.exit(f"No user '{args.username}'")
        db.set_password(args.username, _new_password_hash(args.password_stdin))
        print("Password changed; that user's sessions were ended")
    elif args.command == "remove":
        if not db.delete_user(args.username):
            sys.exit(f"No user '{args.username}'")
        print(f"Removed '{args.username}' (their scans are kept but hidden)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
