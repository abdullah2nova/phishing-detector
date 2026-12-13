"""The interface translates backend URL-signal text it knows about.

frontend/src/i18n/backendText.ts lists the fixed titles and descriptions the
URL engine emits in its ``signals`` list (app/engine/catalog.py), so the
Arabic interface can show them in Arabic. A signal added or reworded there
without updating that list would silently fall back to English, so this test
reads both and compares them. Earlier engine versions' texts stay listed too:
stored history still carries them.

The engine's assessment block carries its own Arabic (catalog.TEXT_AR); for
URL codes that Arabic must say the same as the interface's ar.ts entry.
"""

import ast
import json
import re
from pathlib import Path

from app.engine import catalog
from app.engine.catalog import TEXT, TEXT_AR, all_text
from app.engine.correlation import RULES as CORRELATION_RULES
from app.engine.linguistics import RULES as LANGUAGE_RULES
from app.engine.urls import RULES as URL_RULES

ROOT = Path(__file__).resolve().parent.parent
URL_SERVICE = ROOT / "app" / "services" / "url_intelligence.py"
FRONTEND_LIST = ROOT / "frontend" / "src" / "i18n" / "backendText.ts"
ARABIC = ROOT / "frontend" / "src" / "i18n" / "ar.ts"


def _listed(text: str, listed: str) -> bool:
    return repr(text) in listed or f'"{text}"' in listed


def test_every_url_signal_text_is_listed_for_translation():
    texts = all_text(set(URL_RULES))
    assert len(texts) > 30
    listed = FRONTEND_LIST.read_text(encoding="utf-8")
    missing = sorted(text for text in texts if not _listed(text, listed))
    assert missing == []


def test_every_code_has_english_and_arabic_text():
    codes = set(URL_RULES) | set(LANGUAGE_RULES) | set(CORRELATION_RULES)
    assert codes - set(TEXT) == set()
    assert set(TEXT) == set(TEXT_AR)
    for code in TEXT:
        title, description = TEXT[code]
        title_ar, description_ar = TEXT_AR[code]
        assert title and description and title_ar and description_ar, code
        assert re.search("[\u0600-\u06ff]", title_ar + description_ar), code
    for table in (catalog.RECOMMENDATIONS, catalog.STATEMENTS, catalog.GOALS):
        for code, (english, arabic) in table.items():
            assert english and re.search("[\u0600-\u06ff]", arabic), code


def test_url_arabic_matches_the_interface():
    arabic = ARABIC.read_text(encoding="utf-8")
    for code in URL_RULES:
        for english, translated in zip(TEXT[code], TEXT_AR[code]):
            match = re.search(re.escape(json.dumps(english, ensure_ascii=False)) + r': ("(?:[^"\\]|\\.)*")', arabic)
            assert match, english
            assert json.loads(match.group(1)) == translated, code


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
