"""Fast fixture-only contract tests; no model downloads, no research SMS."""
import csv
import tempfile
import unittest
from pathlib import Path
import numpy as np

from pg_lab.arabic_validation import (PRIVATE_FIELDS, choose_policy, contrast_rows,
    cross_split_audit, decisions, fixture_rows, private_rows, run, triage)
from pg_lab.data import Row
from pg_lab.local_transformer import local_encoder, snapshot_digest


class Phase42Checks(unittest.TestCase):
    def test_fixed_scenario_splits(self):
        rows=fixture_rows()
        self.assertEqual(len(rows),104)
        self.assertEqual(len({r.group for r in rows}),13)
        self.assertEqual(len([r for r in rows if r.split=="test"]),32)
        self.assertEqual(len(contrast_rows()),16)

    def test_policy_rejects_bad_scores(self):
        with self.assertRaises(ValueError):
            choose_policy([0,1],[0,float("nan")])

    def test_review_not_counted_as_detection(self):
        r=triage([0,1],["review","review"])
        self.assertEqual(r["automatic_coverage"],0)
        self.assertEqual(r["positive_flag_rate"],0)
        self.assertEqual(r["review_rate"],1)
        self.assertEqual(decisions([.1,.9],(None,None)),["review","review"])

    def test_validation_policy_avoids_bad_calls(self):
        y=[0,1,0,1]
        limits=choose_policy(y,[.05,.95,.1,.9])
        r=triage(y,decisions([.05,.95,.1,.9],limits))
        self.assertEqual(r["automatic_coverage"],1)
        self.assertEqual(r["false_clear_rate_all_smishing"],0)
        self.assertEqual(r["false_flag_rate_all_ham"],0)

    def test_campaign_split_leakage(self):
        rows=fixture_rows()
        r=rows[-1]
        rows[-1]=Row(r.text,r.label,r.language,rows[0].group,r.split)
        with self.assertRaises(ValueError):
            cross_split_audit(rows)

    def test_private_source_and_time_gates(self):
        def oid(n):return f"{n:032x}"
        records=[]
        for i,p in enumerate(("train","val","test")):
            for j,label in enumerate(("ham","smishing")):
                records.append(dict(zip(PRIVATE_FIELDS,[
                    oid(i*2+j+1),oid(i+20),"consented","ar","saudi","sms",oid(i+30),p,
                    oid(70),oid(71),label,label,f"2026-0{i+1}",
                    ("مراجعة موعد","طلب بطاقة","جدول دراسي","رمز تحقق","شحنة وصلت","حوالة خاصة")[i*2+j]
                ])))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"case.csv"
            def write():
                with path.open("w",encoding="utf-8",newline="") as f:
                    w=csv.DictWriter(f,fieldnames=PRIVATE_FIELDS);w.writeheader();w.writerows(records)
            write()
            self.assertEqual(len(private_rows(path)[0]),6)
            records[-1]["provenance_id"]=records[0]["provenance_id"]
            write()
            with self.assertRaises(ValueError):private_rows(path)
            records[-1]["provenance_id"]=records[-2]["provenance_id"]
            records[-1]["observed_month"]="2026-01"
            write()
            with self.assertRaises(ValueError):private_rows(path)

    def test_local_snapshot_rejects_pickle_or_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            for fname in ("config.json","vocab.txt","model.safetensors"):
                (p/fname).write_bytes(b"fixture")
            sha=snapshot_digest(p)
            self.assertEqual(len(sha),64)
            with self.assertRaises(ValueError):
                local_encoder(p,"0"*64)
            (p/"pytorch_model.bin").write_bytes(b"fixture")
            with self.assertRaises(ValueError):
                snapshot_digest(p)

    def test_optional_encoder_contract_with_fake_vectors(self):
        # Test wiring only: fake vector function is not a pretrained model.
        report=run(fixture_rows(),encoder=lambda texts:np.array([[len(t),sum(c.isascii() for c in t)] for t in texts],dtype=float))
        self.assertIn("local_transformer_frozen",report["results"]["test"]["overall"])

    def test_run_no_private_content_or_promotion(self):
        report=run(fixture_rows(),contrast=contrast_rows())
        self.assertFalse(report["production_promotion_allowed"])
        self.assertEqual(report["results"]["test"]["overall"]["rules"]["n"],32)
        self.assertEqual(report["posthoc_contrast"]["n"],16)
        self.assertNotIn(fixture_rows()[0].text,str(report))


if __name__=="__main__":
    unittest.main()
