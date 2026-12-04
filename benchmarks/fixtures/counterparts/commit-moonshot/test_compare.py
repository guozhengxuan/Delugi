import copy
import unittest
from verify import compare, read_document

class CompareTest(unittest.TestCase):
    def setUp(self):
        self.doc = read_document()
        self.report = {"schema":"commit-moonshot/candidate-results-v1","cases":[]}
        for c in self.doc["cases"]:
            by_id = {b["fixture_id"]:label for label,b in c["blocks"].items()}
            self.report["cases"].append({
                "case":c["case"], "observer":c["observer"],
                "steps":[{"name":s["name"],"effects":copy.deepcopy(s["required_effects"]),"output_tx_ids":list(s["output_tx_ids"])} for s in c["steps"]],
                "certificates":[{"name":r["name"],"kind":r["kind"],"view":r["view"],"block_label":by_id.get(r["block"]),
                                 "signers":[v["signer"] for v in r["votes"]],"raw_evidence_sha256":"ab"*32} for r in c["certificates"]],
            })
    def test_checker_format(self):
        compare(self.doc, self.report)
    def test_early_release(self):
        self.report["cases"][1]["steps"][3]["output_tx_ids"].append("too-early")
        with self.assertRaisesRegex(ValueError, "wrong tx prefix"): compare(self.doc,self.report)
    def test_wrong_ancestor_order(self):
        self.report["cases"][1]["steps"][5]["output_tx_ids"].reverse()
        with self.assertRaisesRegex(ValueError, "wrong tx prefix"): compare(self.doc,self.report)
    def test_missing_amplification(self):
        self.report["cases"][1]["steps"][1]["effects"]=[]
        with self.assertRaisesRegex(ValueError, "missing protocol event"):compare(self.doc,self.report)
    def test_duplicate_signer(self):
        self.report["cases"][0]["certificates"][0]["signers"]=[0,1,1]
        with self.assertRaisesRegex(ValueError, "unexpected scheduled proof signers"):compare(self.doc,self.report)
    def test_wrong_block(self):
        self.report["cases"][0]["certificates"][2]["block_label"]="H1"
        with self.assertRaisesRegex(ValueError, "wrong certificate payload"):compare(self.doc,self.report)
    def test_unbound_evidence(self):
        self.report["cases"][1]["certificates"][0]["raw_evidence_sha256"]=""
        with self.assertRaisesRegex(ValueError, "missing raw proof digest"):compare(self.doc,self.report)
if __name__=="__main__":
    unittest.main()
