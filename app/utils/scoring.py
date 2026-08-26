"""Shared scoring utilities used across analysis services."""

from __future__ import annotations


def risk_level(score: int) -> str:
    """Map a 0-100 risk score to a coarse severity label."""
    if score >= 50:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"
