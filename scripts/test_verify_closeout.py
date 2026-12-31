"""Offline closeout integrity regression checks (no CI API or credentials)."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts.verify_closeout import FILES, MANIFEST, ROOT, verify


class CloseoutChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for path in (*FILES, MANIFEST, "VERSION"):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)

    def mutate_manifest(self, fn):
        path = self.root / MANIFEST
        data = json.loads(path.read_bytes())
        fn(data)
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_snapshot_matches_all_artifacts_and_stays_hold(self):
        result = verify(self.root)
        self.assertEqual(result["status"], "evidence_integrity_pass")
        self.assertEqual(result["artifact_count"], 7)
        self.assertEqual(result["production_ml"], "HOLD")
        self.assertFalse(result["historical_ci_logs_rechecked"])
        self.assertFalse(result["deployment_authorized"])

    def test_changed_artifact_fails(self):
        path = self.root / FILES[5]
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_unexpected_manifest_path_fails(self):
        self.mutate_manifest(lambda data: data["artifact_sha256"].update({"../not-evidence": "a" * 64}))
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_rehashed_fake_production_gate_fails(self):
        path = self.root / FILES[5]
        report = json.loads(path.read_bytes())
        report["production_promotion_allowed"] = True
        path.write_text(json.dumps(report), encoding="utf-8")
        self.mutate_manifest(lambda data: data["artifact_sha256"].update(
            {FILES[5]: hashlib.sha256(path.read_bytes()).hexdigest()}))
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_falsified_load_totals_fail(self):
        self.mutate_manifest(lambda data: data["load_smoke"]["saturation"].update({"http_429": 0}))
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_falsified_native_status_fails(self):
        self.mutate_manifest(lambda data: data["disposition"].update({"native_arabic_holdout": "passed"}))
        with self.assertRaises(ValueError):
            verify(self.root)
