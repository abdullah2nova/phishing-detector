"""The interface translates backend URL-signal text it knows about.

frontend/src/i18n/backendText.ts lists the fixed titles and descriptions the
URL engine emits, so the Arabic interface can show them in Arabic. A signal
added or reworded here without updating that list would silently fall back to
English, so this test reads both and compares them.
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "app" / "services" / "url_intelligence.py"
FRONTEND_LIST = ROOT / "frontend" / "src" / "i18n" / "backendText.ts"


def _string_values(node: ast.AST) -> list[str]:
    """Literal strings a title/description argument can evaluate to."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return _string_values(node.body) + _string_values(node.orelse)
    raise AssertionError(f"signal text is not a literal: {ast.unparse(node)}")


def _engine_signal_text() -> set[str]:
    tree = ast.parse(ENGINE.read_text(encoding="utf-8"))
    texts: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_signal":
            title, description = node.args[4], node.args[5]
            texts.update(_string_values(title))
            texts.update(_string_values(description))
    return texts


def test_every_url_signal_text_is_listed_for_translation():
    texts = _engine_signal_text()
    assert len(texts) > 30
    listed = FRONTEND_LIST.read_text(encoding="utf-8")
    missing = sorted(text for text in texts if repr(text) not in listed and f'"{text}"' not in listed)
    assert missing == []
