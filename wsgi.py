"""Production WSGI entry point: ``gunicorn wsgi:app`` (settings in gunicorn.conf.py).

Serve it behind a TLS-terminating reverse proxy (docs/DEPLOYMENT.md). It
reads configuration from real environment variables only -- no .env file --
and ``run.py`` remains a local-development convenience only.
"""

from app import create_app

app = create_app()
