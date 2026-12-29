"""Render aggregate JSON reports into a single offline HTML dashboard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

TEMPLATE = Path(__file__).with_name("dashboard.template.html")

def render(fixture: dict, sms: dict) -> str:
    data = json.dumps({"sms": sms, "fixture": fixture}, ensure_ascii=True, allow_nan=False)
    return TEMPLATE.read_text(encoding="utf-8").replace("/*REPORTS*/null", data.replace("<", "\\u003c"))

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fixture", type=Path, required=True)
    p.add_argument("--sms", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.output.write_text(render(json.loads(args.fixture.read_text(encoding="utf-8")),
                                  json.loads(args.sms.read_text(encoding="utf-8"))), encoding="utf-8")

if __name__ == "__main__":
    main()
