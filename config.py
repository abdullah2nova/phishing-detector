"""Application configuration, read from environment variables."""

from __future__ import annotations

import os


class Config:
    DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    JSON_SORT_KEYS = False

    # Honored by services/history_service.py if you wire it through; kept
    # here as the single place future config should be added.
    MAX_HISTORY_ITEMS = int(os.environ.get("MAX_HISTORY_ITEMS", "1000"))
