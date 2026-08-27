"""Production WSGI entry point.

Deploy this callable behind a production WSGI server and a TLS-terminating
reverse proxy; ``run.py`` remains a local-development convenience only.
"""

from app import create_app

app = create_app()
