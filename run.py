"""Development-server entry point.

Run with:      python run.py
Or:            flask --app run run --debug
Optional AI:   export ANTHROPIC_API_KEY=sk-ant-...   (before running)

For production, serve ``wsgi:app`` with a production WSGI server behind a
TLS-terminating reverse proxy.
"""

from __future__ import annotations

import os

# Load a local, git-ignored .env for development before configuration is
# read. Existing environment variables always win. (The `flask` CLI does
# this automatically; wsgi.py deliberately does not -- production uses real
# environment variables or a secret manager.)
try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional convenience
    pass
else:
    load_dotenv(override=False)

from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
