"""Conservative, evidence-based hold decision. No deployment functionality."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def assess(external, calibrated, candidate_report):
    digests = {external["model_sha256"], calibrated["model_sha256"], candidate_report["artifact_sha256"]}
    if len(digests) != 1:
        raise ValueError("Mismatched model identities")
    evidence = external["results"]
    # Existing 0.85 validation floor is reused here as a prospective review
    # threshold, not a statistically optimized production policy.
    reasons = ["no_independent_negative_ground_truth",
               "no_verified_saudi_dialect_stratification",
               "no_real_traffic_shadow_slo_or_privacy_review",
               "calibration_reuses_prior_research_distribution"]
    for lang in ("english", "arabic"):
        data = evidence[lang]["candidate"]
        if data["coverage"] < .90:
            reasons.append(lang + "_coverage_below_90_percent")
        if data["all_positive_flag_rate"] < .85:
            reasons.append(lang + "_reported_positive_flag_rate_below_85_percent")
    return {"status": "HOLD", "candidate_sha256": next(iter(digests)),
            "reasons": reasons, "review_floors": {"coverage": .90, "reported_positive_flag_rate": .85},
            "allowed": ["offline research", "local synthetic fixture trials"],
            "not_allowed_by_this_gate": ["production decisions", "automatic rollout", "probability claims on real traffic"],
            "production_promotion_allowed": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("external", "calibration", "candidate", "report"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    result = assess(*(json.loads(path.read_text(encoding="utf-8")) for path in (a.external, a.calibration, a.candidate)))
    with a.report.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
