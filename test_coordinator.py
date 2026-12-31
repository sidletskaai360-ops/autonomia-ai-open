import unittest
from coordinator import Coordinator

class Tests(unittest.TestCase):
    def setUp(self):
        self.c = Coordinator()
    def test_approval(self):
        self.c.add('a')
        self.assertFalse(self.c.claim('a','agent'))
    def test_duplicate(self):
        self.c.add('a')
        with self.assertRaises(ValueError): self.c.add('a')
    def test_exclusive(self):
        self.c.add('a',True)
        self.assertTrue(self.c.claim('a','one'))
        self.assertFalse(self.c.claim('a','two'))
    def test_evidence(self):
        self.c.add('a',True)
        self.c.claim('a','one')
        with self.assertRaises(ValueError): self.c.complete('a','one',' ')
        with self.assertRaises(ValueError): self.c.complete('a','two','proof')
        self.c.complete('a','one','proof')
        self.assertFalse(self.c.claim('a','two'))
