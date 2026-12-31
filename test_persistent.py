import unittest,tempfile,sqlite3
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from persistent import PersistentCoordinator
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'tasks.db'; self.c=PersistentCoordinator(self.path)
    def test_restart(self):
        self.c.add('a',True); self.assertTrue(self.c.claim('a','one')); self.assertFalse(PersistentCoordinator(self.path).claim('a','two'))
    def test_concurrent(self):
        self.c.add('a',True)
        with ThreadPoolExecutor(8) as pool: results=list(pool.map(lambda i:PersistentCoordinator(self.path).claim('a',str(i)),range(16)))
        self.assertEqual(sum(results),1)
    def test_duplicate(self):
        self.c.add('a'); self.assertRaises(sqlite3.IntegrityError,self.c.add,'a')
    def test_unapproved(self):
        self.c.add('a'); self.assertFalse(self.c.claim('a','one'))
    def test_completion(self):
        self.c.add('a',True); self.c.claim('a','one'); self.assertRaises(ValueError,self.c.complete,'a','two','proof'); self.assertRaises(ValueError,self.c.complete,'a','one',' '); self.c.complete('a','one','proof'); self.assertFalse(PersistentCoordinator(self.path).claim('a','two'))
    def test_invalid(self):
        self.assertRaises(ValueError,self.c.add,' '); self.c.add('a',True); self.assertFalse(self.c.claim('a',' '))
