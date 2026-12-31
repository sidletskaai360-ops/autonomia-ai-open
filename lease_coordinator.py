"""Local lease example; use AuditedCoordinator for v0.6 status and verification."""
import sqlite3
import secrets
import hashlib
import hmac
import time
import math
import re
from pathlib import Path
from contextlib import closing
from schema_guard import LEASE, initialize, require_family, connect_database

MAX_ID_BYTES = 128
MAX_EVIDENCE_BYTES = 8192
MAX_REFERENCE_BYTES = 2048
TOKEN_LEN = 43

def bounded_text(value, maximum, label):
    if not isinstance(value,str) or len(value)>maximum or not value.strip() or "\x00" in value:
        raise ValueError("invalid "+label)
    try:
        if len(value.encode("utf-8"))>maximum:
            raise ValueError("invalid "+label)
    except UnicodeError as exc:
        raise ValueError("invalid "+label) from exc
    return value

def principal(value):
    bounded_text(value,MAX_ID_BYTES,"principal")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*",value,flags=re.ASCII):
        raise ValueError("principal must use canonical lowercase ASCII")
    return value

def boot_id():
    """Linux kernel boot identity; never guess continuity on unknown hosts."""
    try:
        value=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError as exc:
        raise PermissionError("boot identity unavailable; Linux local host required") from exc
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",value):
        raise PermissionError("invalid boot identity")
    return value

def credential(value):
    return isinstance(value,str) and len(value)==TOKEN_LEN and all(c.isascii() and (c.isalnum() or c in "_-") for c in value)

BASE = (
    "CREATE TABLE agents (name TEXT PRIMARY KEY, digest TEXT NOT NULL)",
    "CREATE TABLE jobs (id TEXT PRIMARY KEY, approved INTEGER NOT NULL CHECK(approved IN (0,1)), owner TEXT, lease TEXT, expires REAL, evidence TEXT)",
    "CREATE TABLE revoked (name TEXT PRIMARY KEY)",
    "CREATE TABLE clock_state (id INTEGER PRIMARY KEY CHECK(id=1), wall REAL NOT NULL, mono REAL NOT NULL, logical REAL NOT NULL, boot TEXT NOT NULL)",
)

class LeaseCoordinator:
    family = LEASE
    schema = BASE
    def __init__(self,path):
        self.path = path
        self.writable = initialize(path,self.family,self.schema,legacy_read_only=self.family==LEASE)
    def connect(self):
        """Trusted-host database access; not an agent capability."""
        return connect_database(self.path,self.writable)
    def _check(self,db):
        require_family(db,self.family,self.schema)
    def _require_writable(self):
        if not self.writable:
            raise PermissionError("historical coordinator cannot write this database")
    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode()).hexdigest()
    def _reserve_name(self,db,name):
        # Hook for mutually exclusive roles in the audited schema.
        pass
    def register(self,name):
        self._require_writable()
        principal(name)
        token = secrets.token_urlsafe(32)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            self._reserve_name(db,name)
            db.execute("INSERT INTO agents VALUES (?,?)",(name,self.digest(token)))
            self._admin_event(db,"register_agent",name,None,"registered")
        return token
    def authenticate(self,db,name,token):
        principal(name)
        if not credential(token):
            raise PermissionError("invalid credentials")
        row = db.execute("SELECT digest FROM agents WHERE name=?",(name,)).fetchone()
        if not row or not hmac.compare_digest(row[0],self.digest(token)):
            raise PermissionError("invalid credentials")
        if db.execute("SELECT 1 FROM revoked WHERE name=?",(name,)).fetchone():
            raise PermissionError("revoked agent")
    def add(self,key,approved=False):
        self._require_writable()
        bounded_text(key,MAX_ID_BYTES,"job")
        if type(approved) is not bool:
            raise ValueError("invalid approval")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            db.execute("INSERT INTO jobs(id,approved) VALUES (?,?)",(key,int(approved)))
            self._admin_event(db,"add_job",None,key,"approved" if approved else "unapproved")
    def _admin_event(self,db,event,agent,job,detail):
        pass
    def _clock_inputs(self):
        wall,mono,boot=time.time(),time.monotonic(),boot_id()
        if not math.isfinite(wall) or not math.isfinite(mono) or mono<0:
            raise PermissionError("clock unavailable")
        return wall,mono,boot
    def _store_clock(self,db,wall,mono,logical,boot):
        db.execute("INSERT INTO clock_state VALUES (1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET wall=excluded.wall,mono=excluded.mono,logical=excluded.logical,boot=excluded.boot",(wall,mono,logical,boot))
    def _invalidate_leases(self,db):
        return db.execute("UPDATE jobs SET owner=NULL,lease=NULL,expires=NULL WHERE evidence IS NULL AND lease IS NOT NULL").rowcount
    def _now(self,db):
        wall,mono,boot=self._clock_inputs()
        old=db.execute("SELECT wall,mono,logical,boot FROM clock_state WHERE id=1").fetchone()
        if old and boot!=old[3]:
            # All outstanding permissions die before any new claim; retaining
            # the logical high-water prevents timestamp rollback.
            count=self._invalidate_leases(db)
            now=max(wall,old[2])
            self._admin_event(db,"boot_recovery",None,None,f"invalidated leases={count}")
        elif old:
            if wall<old[0] or mono<old[1]:
                raise PermissionError("clock moved backwards; administrator must reset_clock")
            now=max(wall,old[2]+(mono-old[1]))
        else:
            now=wall
        self._store_clock(db,wall,mono,now,boot)
        return now
    def reset_clock(self,reason):
        """Trusted administrator recovery; expire every active lease atomically."""
        self._require_writable()
        bounded_text(reason,MAX_REFERENCE_BYTES,"recovery reason")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            wall,mono,boot=self._clock_inputs()
            old=db.execute("SELECT logical FROM clock_state WHERE id=1").fetchone()
            count=self._invalidate_leases(db)
            self._store_clock(db,wall,mono,max(wall,old[0]) if old else wall,boot)
            self._admin_event(db,"clock_reset",None,None,f"invalidated leases={count}; {reason}")
            return count
    def claim(self,key,name,token,seconds=60):
        if not self.writable:
            # Legacy reads never claim work in a protected database.
            return None
        bounded_text(key,MAX_ID_BYTES,"job")
        if type(seconds) is not int or not 1<=seconds<=3600:
            raise ValueError("invalid lease duration")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            self.authenticate(db,name,token)
            now=self._now(db)
            lease=secrets.token_urlsafe(32)
            changed=db.execute("UPDATE jobs SET owner=?,lease=?,expires=? WHERE id=? AND approved=1 AND evidence IS NULL AND (owner IS NULL OR expires<=?)",(name,lease,now+seconds,key,now)).rowcount
            return lease if changed==1 else None
    def _record_claim(self,db,key,name,evidence,now):
        # Legacy example has no independent verification.
        pass
    def submit_claim(self,key,name,token,lease,evidence):
        self._require_writable()
        bounded_text(key,MAX_ID_BYTES,"job")
        bounded_text(evidence,MAX_EVIDENCE_BYTES,"claimed evidence")
        if not credential(lease):
            raise PermissionError("invalid lease")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            self.authenticate(db,name,token)
            now=self._now(db)
            changed=db.execute("UPDATE jobs SET evidence=?,owner=NULL,lease=NULL,expires=NULL WHERE id=? AND owner=? AND lease=? AND expires>? AND evidence IS NULL",(evidence,key,name,lease,now)).rowcount
            if changed==1:
                self._record_claim(db,key,name,evidence,now)
            # Even a rejected expired completion commits the observed high water.
        if changed!=1:
            raise PermissionError("invalid or expired lease")
    def complete(self,key,name,token,lease,evidence):
        """Compatibility alias: records an unverified claim, not completion."""
        return self.submit_claim(key,name,token,lease,evidence)
