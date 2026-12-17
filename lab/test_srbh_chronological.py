import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import srbh_chronological as s


class ThreeBatchTests(unittest.TestCase):
    def setUp(self):
        self.cfg=json.loads(s.PROTOCOL.read_bytes())

    def test_midnight_is_utc(self):
        self.assertEqual(s.utc_day("17/Jul/2020:00:05:00 +0100"),"2020-07-16")

    def test_learning_requires_distinct_days_and_paths(self):
        f=("POST",1,1,1)
        rows=[(str(i),(1,"one","route1",f)) for i in range(5)]
        self.assertFalse(s.fit({},rows,self.cfg))
        rows[-1]=("4",(1,"two","route2",f))
        self.assertEqual(s.fit({},rows,self.cfg),{f:1})
        self.assertFalse(s.fit({},rows+[("5",(0,"one","route1",f))],self.cfg))

    def test_new_false_block_rejects_detection_gain(self):
        f,g=("GET",0,1,0),("POST",1,0,1)
        rows=[(str(i),(0,"one","route1",f)) for i in range(30)]
        rows.extend((str(30+i),(1,"one","route2",g)) for i in range(10))
        with tempfile.TemporaryDirectory() as d, patch.object(s,"OUT",Path(d)):
            self.assertTrue(s.evaluate(rows,{},{g:1},"pairs.csv",self.cfg)["passes"])
            rows.append(("40",(0,"one","route2",g)))
            self.assertFalse(s.evaluate(rows,{},{g:1},"pairs.csv",self.cfg)["passes"])


if __name__=="__main__":
    unittest.main()
