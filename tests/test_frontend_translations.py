"""The interface translates backend URL-signal text it knows about.

frontend/src/i18n/backendText.ts lists the fixed titles and descriptions the
URL engine emits (app/engine/catalog.py), so the Arabic interface can show
them in Arabic. A signal added or reworded there without updating that list
would silently fall back to English, so this test reads both and compares
them. Earlier engine versions' texts stay listed too: stored history still
carries them.
"""

import ast
from pathlib import Path

from app.engine.catalog import TEXT, all_text

ROOT = Path(__file__).resolve().parent.parent
URL_SERVICE = ROOT / "app" / "services" / "url_intelligence.py"
FRONTEND_LIST = ROOT / "frontend" / "src" / "i18n" / "backendText.ts"


def _listed(text: str, listed: str) -> bool:
    return repr(text) in listed or f'"{text}"' in listed


def test_every_url_signal_text_is_listed_for_translation():
    texts = all_text()
    assert len(texts) > 30
    listed = FRONTEND_LIST.read_text(encoding="utf-8")
    missing = sorted(text for text in texts if not _listed(text, listed))
    assert missing == []


def test_every_text_has_a_title_and_a_description():
    for code, (title, description) in TEXT.items():
        assert title and description, code
        assert title != description, code


def test_the_url_service_emits_no_text_outside_the_catalogue():
    """Signal text comes from the catalogue, never from literals in the service."""
    tree = ast.parse(URL_SERVICE.read_text(encoding="utf-8"))
    calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "ThreatSignal"
    ]
    assert calls, "the URL service builds ThreatSignal objects"
    for call in calls:
        for keyword in call.keywords:
            if keyword.arg in ("title", "description"):
                assert not isinstance(keyword.value, ast.Constant), keyword.arg
