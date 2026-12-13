"""Test-session isolation.

Runs before any test module imports ``config``. The test process must never
reach a developer or production database by accident, so:

* APP_ENV is forced to ``testing`` (``create_app()`` without arguments then
  uses the in-memory TestingConfig), and
* application database settings inherited from the shell are removed.

PostgreSQL integration tests opt in explicitly via TEST_DATABASE_URL, which
must name a dedicated database whose name contains "test".
"""

from __future__ import annotations

import os

os.environ["APP_ENV"] = "testing"
for _name in ("DATABASE_URL", "MIGRATION_DATABASE_URL", "HISTORY_BACKEND", "DB_IDENTITY_KEY", "DB_IDENTITY_KEY_ID"):
    os.environ.pop(_name, None)
