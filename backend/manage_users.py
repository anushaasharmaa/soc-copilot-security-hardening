"""
Create, change or remove SOC Copilot users from the command line.

    python manage_users.py add alice --role analyst     (asks for the password, never echoes it)
    python manage_users.py list
    python manage_users.py remove alice

Passwords are typed interactively so they never appear in shell history, code or the repository.
"""
import argparse
import getpass
import sys

from flask import Flask

from config import Config
from security.auth import ROLES, add_user, load_users, save_users


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="add a user or reset their password/role")
    add.add_argument("username")
    add.add_argument("--role", choices=ROLES, default="analyst")
    sub.add_parser("list", help="list users and roles")
    rm = sub.add_parser("remove", help="delete a user (their tokens stop working immediately)")
    rm.add_argument("username")
    args = parser.parse_args()

    app = Flask(__name__)
    app.config.from_object(Config)
    with app.app_context():
        if args.command == "add":
            password = getpass.getpass("Password (min 12 characters): ")
            if password != getpass.getpass("Repeat password: "):
                print("Passwords do not match.", file=sys.stderr)
                return 1
            try:
                add_user(args.username, password, args.role)
            except ValueError as exc:
                print(exc, file=sys.stderr)
                return 1
            print(f"Saved user '{args.username}' with role '{args.role}'.")
        elif args.command == "list":
            for name, info in sorted(load_users().items()):
                print(f"{name:20} {info['role']}")
        elif args.command == "remove":
            users = load_users()
            if users.pop(args.username, None) is None:
                print("No such user.", file=sys.stderr)
                return 1
            save_users(users)
            print(f"Removed '{args.username}'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
