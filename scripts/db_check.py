"""Manual check of the MongoDB connection (MOD-08).

Connects with MONGO_URI from .env, creates the indexes, writes one test log
entry, reads it back and shows how many documents each collection has.

Run from the project root (with venv active):
    python scripts/db_check.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules.database import Database, DatabaseError  # noqa: E402


def main() -> int:
    db = Database()
    print(f"Connecting to {db._safe_uri()} (database {db.db_name})...")
    try:
        db.connect()
    except DatabaseError as exc:
        print("DATABASE CHECK FAILED:", exc)
        return 1
    info = db.client.server_info()
    print(f"MongoDB server version: {info['version']}")
    log_id = db.log_event("db_check", "Database check from scripts/db_check.py")
    last = db.get_logs(limit=1)[0]
    if last["id"] != log_id:
        print("DATABASE CHECK FAILED: the test entry could not be read back")
        return 1
    print("Write and read: OK")
    for name in ("threats", "scans", "urls", "system_logs", "blocked_ips", "traffic_stats"):
        print(f"  {name:14s} {db.db[name].count_documents({}):>8} documents")
    print(f"Old data is deleted after {db.retention_days} days")
    db.close()
    print("\nDATABASE CHECK OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
