"""Fail-closed schema identity and private local database creation."""
from contextlib import closing
import os
import re
import sqlite3
import stat
from pathlib import Path

SECURE = "autonomia.audited.v06"
LEASE = "autonomia.legacy.lease.v06"
PERSISTENT = "autonomia.legacy.persistent.v06"
KNOWN = {SECURE, LEASE, PERSISTENT}
MARKER_SQL = "CREATE TABLE autonomia_schema (family TEXT NOT NULL)"

def family(db):
    objects = db.execute("SELECT name,type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
    if not objects:
        return None
    if ("autonomia_schema", "table") not in objects:
        raise PermissionError("unmarked database; use a fresh database")
    rows = db.execute("SELECT family FROM autonomia_schema").fetchall()
    if len(rows) != 1 or rows[0][0] not in KNOWN:
        raise PermissionError("unknown database schema; no automatic migration")
    return rows[0][0]

def verify_objects(db, statements):
    # Check actual SQL definitions, not just names; trusted administrator can
    # still forge rows or restore a snapshot. No tamper-evident claim.
    normalize = lambda s: " ".join(s.split())
    expected = {}
    for sql in (MARKER_SQL, *statements):
        kind, name = re.match(r"CREATE (TABLE|TRIGGER) (\w+)", sql).groups()
        expected[(kind.lower(), name)] = normalize(sql)
    actual = {(kind,name):normalize(sql or "") for kind,name,sql in db.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
    if actual != expected:
        raise PermissionError("database schema objects changed; administrator review required")

def require_family(db, expected, statements=None):
    if family(db) != expected:
        raise PermissionError("incompatible database schema")
    if statements is not None:
        verify_objects(db, statements)

def private_path(path, create=False):
    p = os.fspath(path)
    if not isinstance(p,str) or p==":memory:" or p.startswith("file:") or not p:
        raise ValueError("a private local filesystem database path is required")
    if create:
        try:
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        except FileExistsError:
            pass
        else:
            try: os.fchmod(fd,0o600)
            finally: os.close(fd)
    st=os.lstat(p)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077:
        raise PermissionError("database must be a private owner-only regular file (0600)")
    return p

def initialize(path, expected, statements, legacy_read_only=False):
    """Serialize schema initialization; do not modify foreign or damaged DBs."""
    p=private_path(path,create=True)
    with closing(sqlite3.connect(p, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        actual = family(db)
        if actual == expected:
            verify_objects(db,statements)
            return True
        if actual is not None:
            if legacy_read_only and actual == SECURE:
                return False
            raise PermissionError("incompatible database schema")
        db.execute(MARKER_SQL)
        db.execute("INSERT INTO autonomia_schema VALUES (?)", (expected,))
        for statement in statements:
            db.execute(statement)
        verify_objects(db,statements)
        return True

def connect_database(path,writable):
    p=private_path(path)
    if writable:
        return sqlite3.connect(p,timeout=5)
    uri=Path(p).resolve().as_uri()+"?mode=ro"
    return sqlite3.connect(uri,uri=True,timeout=5)
