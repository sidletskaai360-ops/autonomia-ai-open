"""Historical SQLite example. Never modifies the protected v0.6 schema."""
import sqlite3
from contextlib import closing
from schema_guard import PERSISTENT, initialize, require_family, connect_database
from lease_coordinator import bounded_text, MAX_ID_BYTES, MAX_EVIDENCE_BYTES

class PersistentCoordinator:
    def __init__(self,path):
        self.path=path
        self.writable=initialize(path,PERSISTENT,(
            "CREATE TABLE tasks (id TEXT PRIMARY KEY,approved INTEGER NOT NULL CHECK(approved IN (0,1)),owner TEXT,evidence TEXT)",
        ),legacy_read_only=True)
    def connect(self):
        return connect_database(self.path,self.writable)
    def add(self,key,approved=False):
        if not self.writable:
            # Explicit refusal; historical API cannot add a second namespace.
            return False
        bounded_text(key,MAX_ID_BYTES,"job")
        if type(approved) is not bool:
            raise ValueError("invalid approval")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            require_family(db,PERSISTENT)
            db.execute("INSERT INTO tasks(id,approved) VALUES (?,?)",(key,int(approved)))
    def claim(self,key,agent):
        if not self.writable:
            return False
        try:
            bounded_text(key,MAX_ID_BYTES,"job")
            bounded_text(agent,MAX_ID_BYTES,"agent")
        except ValueError:
            return False
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            require_family(db,PERSISTENT)
            return db.execute("UPDATE tasks SET owner=? WHERE id=? AND approved=1 AND owner IS NULL AND evidence IS NULL",(agent,key)).rowcount==1
    def complete(self,key,agent,evidence):
        if not self.writable:
            raise PermissionError("historical coordinator cannot write this database")
        bounded_text(key,MAX_ID_BYTES,"job")
        bounded_text(agent,MAX_ID_BYTES,"agent")
        bounded_text(evidence,MAX_EVIDENCE_BYTES,"evidence")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            require_family(db,PERSISTENT)
            if db.execute("UPDATE tasks SET evidence=?,owner=NULL WHERE id=? AND owner=? AND evidence IS NULL",(evidence,key,agent)).rowcount!=1:
                raise ValueError("invalid completion")
