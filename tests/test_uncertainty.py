import unittest
from umber_finch import uncertainty as u

class UncertaintyTests(unittest.TestCase):
    def test_perfect_test(self):
        self.assertAlmostEqual(u.information_gain(.5,1,1),1)
    def test_uninformative(self):
        self.assertAlmostEqual(u.information_gain(.35,.4,.6),0)
    def test_certainty(self):
        self.assertEqual(u.information_gain(0,.8,.9),0)
    def test_invalid_probability(self):
        for p in [True,float("nan"),1.1,-.1]:
            with self.assertRaises(ValueError):
                u.information_gain(p,1,1)
    def test_rank(self):
        doc={"schema":"umber-finch.assumption-plan/v1","tasks":[
            {"id":"test-a","prior":.5,"sensitivity":1,"specificity":1,"cost":2},
            {"id":"test-b","prior":.5,"sensitivity":1,"specificity":1,"cost":1}]}
        self.assertEqual(u.plan(doc)["tasks"][0]["id"],"test-b")
    def forecasts(self):
        return {"schema":"umber-finch.forecasts/v1","cases":[
            {"id":"case-a","family":"family-a","split":"development","label":0,"probability":.1},
            {"id":"case-b","family":"family-b","split":"holdout","label":1,"probability":.8},
            {"id":"case-c","family":"family-c","split":"holdout","label":0,"probability":.2}]}
    def test_scoring(self):
        doc=self.forecasts()
        pin=u.calibration(doc)["holdout_sha256"]
        r=u.calibration(doc,pin)
        self.assertAlmostEqual(r["brier"],.04)
        self.assertAlmostEqual(r["ece_10_bins"],.2)
    def test_prediction_changes_do_not_change_pin(self):
        doc=self.forecasts()
        pin=u.calibration(doc)["holdout_sha256"]
        doc["cases"][1]["probability"]=.1
        self.assertEqual(u.calibration(doc,pin)["holdout_sha256"],pin)
        doc["cases"][1]["label"]=0
        with self.assertRaises(ValueError):
            u.calibration(doc,pin)
    def test_family_leakage(self):
        doc=self.forecasts()
        doc["cases"][1]["family"]="family-a"
        with self.assertRaises(ValueError):
            u.calibration(doc)
