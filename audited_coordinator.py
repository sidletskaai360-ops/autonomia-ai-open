"""v0.4 experimental coordinator. Trusted local administrator only."""
from contextlib import closing
import time
from lease_coordinator import LeaseCoordinator

class AuditedCoordinator(LeaseCoordinator):
    def __init__(self,path):
        super().__init__(path)
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, event TEXT NOT NULL, agent TEXT, job TEXT, timestamp REAL NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS revoked (name TEXT PRIMARY KEY)")
            db.execute("CREATE TRIGGER IF NOT EXISTS audit_claim AFTER UPDATE OF lease ON jobs WHEN NEW.lease IS NOT NULL BEGIN INSERT INTO audit(event,agent,job,timestamp) VALUES ('claim',NEW.owner,NEW.id,unixepoch()); END")
            db.execute("CREATE TRIGGER IF NOT EXISTS audit_complete AFTER UPDATE OF evidence ON jobs WHEN NEW.evidence IS NOT NULL AND OLD.evidence IS NULL BEGIN INSERT INTO audit(event,agent,job,timestamp) VALUES ('complete',OLD.owner,NEW.id,unixepoch()); END")
    def authenticate(self,db,name,token):
        super().authenticate(db,name,token)
        if db.execute("SELECT 1 FROM revoked WHERE name=?",(name,)).fetchone():
            raise PermissionError("revoked agent")
    def revoke(self,name):
        # Trusted administrator only. Does not cancel external side effects.
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM agents WHERE name=?",(name,)).fetchone():
                raise ValueError("unknown agent")
            changed=db.execute("INSERT OR IGNORE INTO revoked VALUES (?)",(name,)).rowcount
            if changed:
                db.execute("UPDATE jobs SET owner=NULL,lease=NULL,expires=NULL WHERE owner=? AND evidence IS NULL",(name,))
                db.execute("INSERT INTO audit(event,agent,timestamp) VALUES ('revoke',?,?)",(name,time.time()))
            return bool(changed)
