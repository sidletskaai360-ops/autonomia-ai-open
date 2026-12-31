import unittest
import tempfile
from pathlib import Path
from contextlib import closing
from audited_coordinator import AuditedCoordinator

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c=AuditedCoordinator(Path(self.tmp.name)/"jobs.db")
        self.a=self.c.register("a")
        self.b=self.c.register("b")
    def test_revoke(self):
        self.c.add("job",True)
        old=self.c.claim("job","a",self.a)
        self.assertTrue(self.c.revoke("a"))
        self.assertFalse(self.c.revoke("a"))
        with self.assertRaises(PermissionError):
            self.c.complete("job","a",self.a,old,"proof")
        with self.assertRaises(PermissionError):
            self.c.claim("job","a",self.a)
        new=self.c.claim("job","b",self.b)
        self.assertIsNotNone(new)
        self.c.complete("job","b",self.b,new,"proof")
        with closing(self.c.connect()) as db:
            self.assertEqual(db.execute("SELECT event FROM audit ORDER BY seq").fetchall(),[("claim",),("revoke",),("claim",),("complete",)])
    def test_unknown(self):
        with self.assertRaises(ValueError):
            self.c.revoke("unknown")
    def test_completed_preserved(self):
        self.c.add("job",True)
        lease=self.c.claim("job","a",self.a)
        self.c.complete("job","a",self.a,lease,"proof")
        self.c.revoke("a")
        self.assertIsNone(self.c.claim("job","b",self.b))
