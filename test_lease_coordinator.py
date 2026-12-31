import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from lease_coordinator import LeaseCoordinator

class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c = LeaseCoordinator(Path(self.tmp.name)/"jobs.db")
        self.a = self.c.register("a")
        self.b = self.c.register("b")
    def test_wrong_token(self):
        self.c.add("job",True)
        with self.assertRaises(PermissionError):
            self.c.claim("job","a",self.b)
    def test_unapproved(self):
        self.c.add("job")
        self.assertIsNone(self.c.claim("job","a",self.a))
    def test_expiry(self):
        self.c.add("job",True)
        with patch("lease_coordinator.time.time",return_value=100):
            old=self.c.claim("job","a",self.a,1)
        with patch("lease_coordinator.time.time",return_value=102):
            new=self.c.claim("job","b",self.b)
            with self.assertRaises(PermissionError):
                self.c.complete("job","a",self.a,old,"proof")
            self.c.complete("job","b",self.b,new,"proof")
            self.assertIsNone(self.c.claim("job","a",self.a))
    def test_concurrent(self):
        self.c.add("job",True)
        with ThreadPoolExecutor(8) as pool:
            results=list(pool.map(lambda _:self.c.claim("job","a",self.a),range(16)))
        self.assertEqual(sum(x is not None for x in results),1)
    def test_missing_evidence(self):
        self.c.add("job",True)
        lease=self.c.claim("job","a",self.a)
        with self.assertRaises(ValueError):
            self.c.complete("job","a",self.a,lease," ")
