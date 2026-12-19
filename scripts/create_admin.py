"""Create (or change) the administrator login of the NeuralNova dashboard.

Asks for a username and a password and writes to .env:
* ADMIN_USERNAME
* ADMIN_PASSWORD_HASH  (bcrypt hash; the password itself is never stored)
* JWT_SECRET_KEY       (a new random key, only if it is missing or still "change-me")

Run from the project root (with venv active):
    python scripts/create_admin.py
"""
import getpass
import re
import secrets
import shutil
import sys
from pathlib import Path

import bcrypt

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
EXAMPLE = ROOT / ".env.example"


def set_values(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        line = f"{key}={value}"
        pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
        if pattern.search(text):
            text = pattern.sub(lambda _: line, text, count=1)
        else:
            text = text.rstrip("\n") + "\n" + line + "\n"
    return text


def current_value(text: str, key: str) -> str:
    match = re.search(rf"^{re.escape(key)}=(.*)$", text, re.MULTILINE)
    return match.group(1).strip().strip("'\"") if match else ""


def main() -> int:
    if not ENV.exists():
        shutil.copy(EXAMPLE, ENV)
        print("Created .env from .env.example")
    text = ENV.read_text(encoding="utf-8")

    username = input("Admin username [admin]: ").strip() or "admin"
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        print("Username: 3-32 letters, digits, '.', '_' or '-'.")
        return 1
    password = getpass.getpass("New password (min 8 characters, hidden while typing): ")
    if len(password) < 8:
        print("Password is too short (min 8 characters).")
        return 1
    if getpass.getpass("Repeat the password: ") != password:
        print("The two passwords are different. Nothing was changed.")
        return 1

    values = {
        "ADMIN_USERNAME": username,
        # single quotes: the "$" signs of the bcrypt hash are kept exactly
        "ADMIN_PASSWORD_HASH": "'" + bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode() + "'",
    }
    secret = current_value(text, "JWT_SECRET_KEY")
    if not secret or secret == "change-me" or len(secret) < 32:
        values["JWT_SECRET_KEY"] = secrets.token_hex(32)
    ENV.write_text(set_values(text, values), encoding="utf-8")
    print(f"\nSaved in .env: ADMIN_USERNAME={username}, ADMIN_PASSWORD_HASH=<bcrypt hash>"
          + (", JWT_SECRET_KEY=<new random key>" if "JWT_SECRET_KEY" in values else ""))
    print("Restart the backend (uvicorn) so it reads the new values.")
    print("\nADMIN CREATED OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
