"""Experimental local lease coordinator; trusted host and database required."""
import sqlite3
import secrets
import hashlib
import hmac
import time
from contextlib import closing

class LeaseCoordinator:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS agents (name TEXT PRIMARY KEY, digest TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, approved INTEGER NOT NULL CHECK(approved IN (0,1)), owner TEXT, lease TEXT, expires REAL, evidence TEXT)")
    def connect(self):
        return sqlite3.connect(self.path, timeout=5)
    def register(self, name):
        # Trusted administrator operation; never expose directly to agents.
        if not isinstance(name, str) or not name.strip():
            raise ValueError("invalid name")
        token = secrets.token_urlsafe(32)
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO agents VALUES (?,?)", (name, self.digest(token)))
        return token
    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode()).hexdigest()
    def authenticate(self, db, name, token):
        row = db.execute("SELECT digest FROM agents WHERE name=?", (name,)).fetchone()
        if not isinstance(token, str) or not row or not hmac.compare_digest(row[0], self.digest(token)):
            raise PermissionError("invalid credentials")
    def add(self, key, approved=False):
        # Trusted administrator operation.
        if not isinstance(key, str) or not key.strip() or type(approved) is not bool:
            raise ValueError("invalid job")
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO jobs(id,approved) VALUES (?,?)", (key,int(approved)))
    def claim(self, key, name, token, seconds=60):
        if type(seconds) is not int or not 1 <= seconds <= 3600:
            raise ValueError("invalid lease duration")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self.authenticate(db,name,token)
            now = time.time()
            lease = secrets.token_urlsafe(32)
            changed = db.execute("UPDATE jobs SET owner=?,lease=?,expires=? WHERE id=? AND approved=1 AND evidence IS NULL AND (owner IS NULL OR expires<=?)", (name,lease,now+seconds,key,now)).rowcount
            return lease if changed == 1 else None
    def complete(self,key,name,token,lease,evidence):
        if not isinstance(evidence,str) or not evidence.strip():
            raise ValueError("missing evidence")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self.authenticate(db,name,token)
            changed = db.execute("UPDATE jobs SET evidence=?,owner=NULL,lease=NULL,expires=NULL WHERE id=? AND owner=? AND lease=? AND expires>? AND evidence IS NULL",(evidence,key,name,lease,time.time())).rowcount
            if changed != 1:
                raise PermissionError("invalid or expired lease")
