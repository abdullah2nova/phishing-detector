"""Seed a DISPOSABLE rehearsal database with sample data through the real API.

Used by scripts/backup/rehearsal.sh only. Accounts, sessions, audit events and
analyses are created the way production creates them (registration, sign-in,
analysis requests as the runtime role, signed identities), so the restore is
checked against realistic rows -- never against real user data.

    REHEARSAL_DB=<name> DB_IDENTITY_KEY=<throwaway> python scripts/backup/seed_sample.py --users 3 [--limits]

Connection: libpq environment; the runtime role's password from the password file.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("APP_ENV", "testing")

from sqlalchemy.engine import URL  # noqa: E402

MESSAGES = (
    "URGENT: your mailbox is full, verify your password at http://mail-quota-check.example/login",
    "Hi, the minutes from Tuesday's meeting are attached. See you next week.",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=3)
    parser.add_argument("--prefix", default="seed")
    parser.add_argument("--limits", action="store_true", help="count rate limits in the database (schema 0005+)")
    parser.add_argument("--soc", action="store_true", help="seed incidents on the migrated SOC schema")
    options = parser.parse_args()
    database = os.environ["REHEARSAL_DB"]
    if not database.startswith("phishguard_rehearsal_"):
        raise SystemExit("REHEARSAL_DB must name a phishguard_rehearsal_* database")

    from app import create_app
    from config import TestingConfig

    url = URL.create("postgresql+psycopg", username=os.environ.get("REHEARSAL_RUNTIME_USER", "phishguard_app"),
                     host=os.environ.get("PGHOST") or None,
                     port=int(os.environ["PGPORT"]) if os.environ.get("PGPORT") else None, database=database)
    settings = {
        "HISTORY_BACKEND": "database", "DATABASE_URL": url.render_as_string(hide_password=False),
        "ENABLE_SOC_INCIDENTS": options.soc,
        "AUTH_ENABLED": True, "DB_IDENTITY_KEY": os.environ["DB_IDENTITY_KEY"],
        "DB_IDENTITY_KEY_ID": os.environ.get("DB_IDENTITY_KEY_ID", "k1"), "DB_STARTUP_CHECK": False,
        "RATE_LIMIT_BACKEND": "database" if options.limits else "memory", "RATE_LIMIT": 50, "USER_RATE_LIMIT": 50,
    }
    app = create_app(type("RehearsalSeedConfig", (TestingConfig,), settings))
    created = 0
    try:
        for n in range(options.users):
            client = app.test_client()
            email = f"{options.prefix}-{n}@rehearsal.example"
            response = client.post("/api/auth/register", json={"email": email, "password": f"Rehearsal-Pass-{n}-x9!"})
            if response.status_code != 201:
                raise SystemExit(f"registration failed: HTTP {response.status_code}")
            headers = {"X-CSRF-Token": response.get_json()["csrf_token"]}
            for index, message in enumerate(MESSAGES):
                analyzed = client.post("/api/analyze", json={"message": message}, headers=headers)
                created += analyzed.status_code == 200
                if options.soc and index == 0 and analyzed.status_code == 200:
                    incident = client.post("/api/incidents", json={"analysis_id": analyzed.get_json()["id"]}, headers=headers)
                    if incident.status_code != 201:
                        raise SystemExit(f"SOC escalation failed: HTTP {incident.status_code}")
            status = client.post("/api/url-check", json={"url": f"http://login-{n}.example/verify"},
                                 headers=headers).status_code
            created += status == 200
    finally:
        app.extensions["database"].dispose()
    expected = options.users * (len(MESSAGES) + 1)
    print(f"seed: {options.users} accounts, {created} analyses")
    return 0 if created == expected else 1


if __name__ == "__main__":
    sys.exit(main())
