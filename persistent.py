import sqlite3
from contextlib import closing

class PersistentCoordinator:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, approved INTEGER NOT NULL CHECK(approved IN (0,1)), owner TEXT, evidence TEXT)')
    def connect(self):
        return sqlite3.connect(self.path, timeout=5)
    def add(self, key, approved=False):
        if not isinstance(key,str) or not key.strip(): raise ValueError('invalid key')
        with closing(self.connect()) as db, db:
            db.execute('INSERT INTO tasks(id,approved) VALUES (?,?)',(key,int(approved)))
    def claim(self,key,agent):
        if not isinstance(agent,str) or not agent.strip(): return False
        with closing(self.connect()) as db, db:
            return db.execute('UPDATE tasks SET owner=? WHERE id=? AND approved=1 AND owner IS NULL AND evidence IS NULL',(agent,key)).rowcount==1
    def complete(self,key,agent,evidence):
        if not isinstance(agent,str) or not agent.strip() or not isinstance(evidence,str) or not evidence.strip(): raise ValueError('invalid completion')
        with closing(self.connect()) as db, db:
            if db.execute('UPDATE tasks SET evidence=?,owner=NULL WHERE id=? AND owner=? AND evidence IS NULL',(evidence,key,agent)).rowcount!=1: raise ValueError('invalid completion')
