"""Measure the rule engine on the labelled synthetic dataset (app/demo/dataset.json).

    python scripts/evaluate_rules.py                       # current rules
    python scripts/evaluate_rules.py --baseline-ref 953d4f4  # also the message rules at a Git commit
    python scripts/evaluate_rules.py --json                  # machine-readable

A message counts as flagged when its level is MEDIUM or HIGH. "Message
rules" is the keyword and behavior-pattern layers alone (the layers that
changed between rule versions); "full" adds the offline URL engine. The AI
layer is always off here, so results are deterministic and cost nothing.

The dataset is small, self-authored and synthetic: the numbers describe
this set and these rules, not real-world detection or false-positive rates.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import types
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
os.environ["ANTHROPIC_API_KEY"] = ""  # never call the AI layer from an evaluation

from app.demo import load_dataset  # noqa: E402
from app.services import phishing_analyzer  # noqa: E402
from app.services.threat_classifier import classify_message  # noqa: E402
from app.utils.scoring import risk_level  # noqa: E402

FLAGGED = ("MEDIUM", "HIGH")


def _analyzer_at(ref: str) -> types.ModuleType:
    """The message-rules module as it was at ``ref`` (read with git show, never checked out)."""
    source = subprocess.run(
        ["git", "show", f"{ref}:app/services/phishing_analyzer.py"],
        cwd=REPO, check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout
    module = types.ModuleType(f"phishing_analyzer_{ref}")
    exec(compile(source, f"{ref}:phishing_analyzer.py", "exec"), module.__dict__)  # noqa: S102 - our own repository
    return module


def _message_rules_level(analyzer: types.ModuleType, text: str) -> str:
    keyword_score, _ = analyzer.analyze_message(text)
    pattern_score = int(analyzer.analyze_behavior_patterns(text)["score"])
    return risk_level(min(100, max(keyword_score, pattern_score)))


def evaluate(baseline_ref: str | None = None) -> dict:
    samples = [sample for sample in load_dataset()["samples"] if sample["kind"] == "message"]
    baseline = _analyzer_at(baseline_ref) if baseline_ref else None
    systems = {"message_rules": lambda text: _message_rules_level(phishing_analyzer, text),
               "full": lambda text: classify_message(text).overall_level}
    if baseline is not None:
        systems = {f"baseline_message_rules@{baseline_ref}": lambda text: _message_rules_level(baseline, text), **systems}

    report: dict = {"dataset_version": load_dataset()["version"], "systems": {}, "misses": {}, "false_positives": {}}
    for name, level_of in systems.items():
        table: dict = defaultdict(lambda: {"phishing": 0, "flagged": 0, "high": 0, "legitimate": 0, "false_positives": 0})
        misses, false_positives = [], []
        for sample in samples:
            level = level_of(sample["text"])
            for group in (sample["language"], "all"):
                row = table[group]
                if sample["label"] == "phishing":
                    row["phishing"] += 1
                    row["flagged"] += level in FLAGGED
                    row["high"] += level == "HIGH"
                else:
                    row["legitimate"] += 1
                    row["false_positives"] += level in FLAGGED
            if sample["label"] == "phishing" and level not in FLAGGED:
                misses.append(sample["id"])
            if sample["label"] == "legitimate" and level in FLAGGED:
                false_positives.append(sample["id"])
        report["systems"][name] = dict(sorted(table.items()))
        report["misses"][name] = misses
        report["false_positives"][name] = false_positives
    return report


def _print(report: dict) -> None:
    print(f"Dataset {report['dataset_version']} (synthetic, self-authored). Flagged = MEDIUM or HIGH.\n")
    for name, table in report["systems"].items():
        print(name)
        print(f"  {'language':<9} {'phishing flagged':>17} {'of which HIGH':>14} {'legitimate flagged':>19}")
        for group, row in table.items():
            print(f"  {group:<9} {row['flagged']:>7}/{row['phishing']:<9} {row['high']:>14} "
                  f"{row['false_positives']:>9}/{row['legitimate']:<9}")
        print(f"  missed: {', '.join(report['misses'][name]) or 'none'}")
        print(f"  false positives: {', '.join(report['false_positives'][name]) or 'none'}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--baseline-ref", help="Git commit whose message rules to compare against")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args()
    report = evaluate(args.baseline_ref)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
