"""Development-server entry point.

Run with:      python run.py
Or:            flask --app run run --debug
Optional AI:   export ANTHROPIC_API_KEY=sk-ant-...   (before running)

For production, serve ``wsgi:app`` with a production WSGI server behind a
TLS-terminating reverse proxy.
"""

from __future__ import annotations

import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
