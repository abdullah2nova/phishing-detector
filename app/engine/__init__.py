"""Deterministic bilingual (Arabic/English) phishing detection engine.

No layer calls a network service or an AI model; every result can be
reproduced from the input text and the versioned local data in ``data/``.

Layers:
  A. text         input intelligence: normalisation that keeps the original,
                  scripts, language and dialect hints, sentences, entities,
                  obfuscation
  B/C. linguistics  what the message asks for and how it pressures the reader
  D. urls         structural URL inspection, public suffixes, brand domains
  E. correlation  how the claims, requests and link destinations relate
  F. assessment   evidence-based risk, confidence and recommendations
"""
