"""Independent v0.5 regression tests. Synthetic local fixtures only."""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from audited_coordinator import AuditedCoordinator
from lease_coordinator import LeaseCoordinator, MAX_ID_BYTES, MAX_EVIDENCE_BYTES, MAX_REFERENCE_BYTES
from persistent import PersistentCoordinator
from schema_guard import SECURE

class V05Regression(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"test.db"
        self.c=AuditedCoordinator(self.path)
        self.a=self.c.register("agent-a")
        self.b=self.c.register("agent-b")
    def submit(self, key="job", text="agent assertion"):
        self.c.add(key,True)
        lease=self.c.claim(key,"agent-a",self.a)
        self.c.complete(key,"agent-a",self.a,lease,text)
        return self.c.evidence_status(key)
    def test_readme_all_python_blocks(self):
        md=Path(__file__).with_name("README.md").read_text()
        blocks=re.findall(r"```python\n(.*?)```",md,re.S)
        self.assertEqual(len(blocks),2)
        # Run exact snippets in same clean local interpreter, not modified text.
        p=subprocess.run([sys.executable,"-c","\n".join(blocks)],cwd=self.tmp.name,env={"PATH":os.defpath,"PYTHONDONTWRITEBYTECODE":"1","PYTHONPATH":str(Path(__file__).resolve().parent)},capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,0,p.stderr)
    def test_revoked_agent_and_legacy_all_write_paths(self):
        self.c.add("job",True)
        old=self.c.claim("job","agent-a",self.a)
        self.assertTrue(self.c.revoke("agent-a"))
        legacy=LeaseCoordinator(self.path)
        self.assertFalse(legacy.writable)
        self.assertIsNone(legacy.claim("job","agent-a",self.a))
        self.assertIsNone(legacy.claim("job","agent-b",self.b))
        with self.assertRaises(PermissionError):legacy.complete("job","agent-a",self.a,old,"old")
        with self.assertRaises(PermissionError):legacy.register("other")
        with self.assertRaises(PermissionError):legacy.add("other",True)
        with closing(legacy.connect()) as db, self.assertRaises(sqlite3.OperationalError):
            db.execute("UPDATE jobs SET owner=NULL")
        with self.assertRaises(PermissionError):self.c.claim("job","agent-a",self.a)
        self.assertIsNotNone(self.c.claim("job","agent-b",self.b))
    def test_persistent_refuses_second_namespace(self):
        self.c.add("job",True)
        self.assertIsNotNone(self.c.claim("job","agent-a",self.a))
        legacy=PersistentCoordinator(self.path)
        self.assertFalse(legacy.writable)
        self.assertFalse(legacy.add("job",True))
        self.assertFalse(legacy.add("another",True))
        self.assertFalse(legacy.claim("job","agent-b"))
        with self.assertRaises(PermissionError):legacy.complete("job","agent-b","proof")
        with closing(legacy.connect()) as db, self.assertRaises(sqlite3.OperationalError):
            db.execute("CREATE TABLE tasks (id TEXT)")
        with closing(self.c.connect()) as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='tasks'").fetchone())
            self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0],1)
    def test_unmarked_legacy_db_rejected_without_mutation(self):
        p=Path(self.tmp.name)/"old.db"
        with closing(sqlite3.connect(p)) as db,db:
            db.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY)")
        before=p.read_bytes()
        with self.assertRaises(PermissionError):AuditedCoordinator(p)
        self.assertEqual(before,p.read_bytes())
    def test_reverse_schema_isolation(self):
        p=Path(self.tmp.name)/"legacy.db"
        c=PersistentCoordinator(p)
        c.add("job",True)
        with self.assertRaises(PermissionError):AuditedCoordinator(p)
        with self.assertRaises(PermissionError):LeaseCoordinator(p)
        self.assertTrue(c.claim("job","agent"))
    def test_clock_expiry_observation_survives_restart(self):
        self.c.add("job",True)
        with patch("lease_coordinator.time.time",return_value=100),patch("lease_coordinator.time.monotonic",return_value=10):
            lease=self.c.claim("job","agent-a",self.a,1)
        with patch("lease_coordinator.time.time",return_value=102),patch("lease_coordinator.time.monotonic",return_value=12):
            with self.assertRaises(PermissionError):self.c.complete("job","agent-a",self.a,lease,"proof")
        reopened=AuditedCoordinator(self.path)
        with patch("lease_coordinator.time.time",return_value=100),patch("lease_coordinator.time.monotonic",return_value=13):
            with self.assertRaises(PermissionError):reopened.complete("job","agent-a",self.a,lease,"proof")
        with closing(reopened.connect()) as db:
            self.assertEqual(db.execute("SELECT wall FROM clock_state").fetchone()[0],102)
    def test_monotonic_elapsed_with_frozen_wall(self):
        self.c.add("job",True)
        with patch("lease_coordinator.time.time",return_value=100),patch("lease_coordinator.time.monotonic",return_value=10):
            lease=self.c.claim("job","agent-a",self.a,1)
        with patch("lease_coordinator.time.time",return_value=100),patch("lease_coordinator.time.monotonic",return_value=12):
            with self.assertRaises(PermissionError):self.c.complete("job","agent-a",self.a,lease,"proof")
    def test_monotonic_regression_fails_closed(self):
        self.c.add("job",True)
        with patch("lease_coordinator.time.time",return_value=100),patch("lease_coordinator.time.monotonic",return_value=10):
            lease=self.c.claim("job","agent-a",self.a)
        with patch("lease_coordinator.time.time",return_value=101),patch("lease_coordinator.time.monotonic",return_value=1):
            with self.assertRaises(PermissionError):self.c.complete("job","agent-a",self.a,lease,"proof")
    def test_unverified_claim_is_not_attested(self):
        claim=self.submit(text="unverified assertion")
        self.assertEqual(claim["status"],"CLAIMED_UNVERIFIED")
        self.assertIsNone(claim["verifier"])
        self.assertEqual(claim["digest"],hashlib.sha256(b"unverified assertion").hexdigest())
        # The claimant cannot attest its own assertion with its ordinary token.
        with self.assertRaises(PermissionError):self.c.attest_evidence("job","agent-a",self.a,claim["digest"],"fake")
        self.assertEqual(self.c.evidence_status("job")["status"],"CLAIMED_UNVERIFIED")
    def test_attestation_bound_to_digest_and_principal(self):
        claim=self.submit()
        t=self.c.register_verifier("checker")
        with self.assertRaises(PermissionError):self.c.attest_evidence("job","checker",t,"0"*64,"checked")
        with self.assertRaises(PermissionError):self.c.attest_evidence("job","checker",self.a,claim["digest"],"checked")
        self.c.attest_evidence("job","checker",t,claim["digest"],"synthetic independent check")
        state=self.c.evidence_status("job")
        self.assertEqual(state["status"],"VERIFIER_ATTESTED")
        self.assertEqual(state["verifier"],"checker")
        self.assertEqual(state["digest"],claim["digest"])
        with self.assertRaises(PermissionError):self.c.attest_evidence("job","checker",t,claim["digest"],"duplicate")
    def test_assertion_integrity_mismatch_is_not_attested(self):
        claim=self.submit()
        t=self.c.register_verifier("checker")
        # Synthetic trusted-admin corruption; verify defensive read behavior,
        # not a claim that direct database tampering is prevented.
        with closing(self.c.connect()) as db, db:
            db.execute("UPDATE jobs SET evidence=? WHERE id=?",("changed","job"))
        self.assertEqual(self.c.evidence_status("job")["status"],"INTEGRITY_MISMATCH")
        with self.assertRaises(PermissionError):
            self.c.attest_evidence("job","checker",t,claim["digest"],"checked")
    def test_role_overlap_and_revoke_verifier(self):
        claim=self.submit()
        with self.assertRaises(ValueError):self.c.register_verifier("agent-a")
        t=self.c.register_verifier("checker")
        with self.assertRaises(ValueError):self.c.register("checker")
        with self.assertRaises(PermissionError):self.c.claim("job","checker",t)
        self.assertTrue(self.c.revoke("checker"))
        with self.assertRaises(PermissionError):self.c.attest_evidence("job","checker",t,claim["digest"],"checked")
        self.assertEqual(self.c.evidence_status("job")["status"],"CLAIMED_UNVERIFIED")
    def test_attestation_race_single_receipt(self):
        claim=self.submit()
        t=self.c.register_verifier("checker")
        def attempt(_):
            try:
                AuditedCoordinator(self.path).attest_evidence("job","checker",t,claim["digest"],"synthetic check")
                return True
            except PermissionError:return False
        with ThreadPoolExecutor(8) as ex:r=list(ex.map(attempt,range(16)))
        self.assertEqual(sum(r),1)
        with closing(self.c.connect()) as db:self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event='verify'").fetchone()[0],1)
    def test_limits_bytewise_and_no_partial_commit(self):
        with self.assertRaises(ValueError):self.c.register("é"*MAX_ID_BYTES)
        with self.assertRaises(ValueError):self.c.add("x"*(MAX_ID_BYTES+1),True)
        self.c.add("job",True)
        lease=self.c.claim("job","agent-a",self.a)
        with self.assertRaises(ValueError):self.c.complete("job","agent-a",self.a,lease,"é"*MAX_EVIDENCE_BYTES)
        with self.assertRaises(PermissionError):self.c.complete("job","agent-a",self.a,"x"*100000,"proof")
        self.assertIsNone(self.c.evidence_status("job"))
        self.c.complete("job","agent-a",self.a,lease,"x"*MAX_EVIDENCE_BYTES)
        claim=self.c.evidence_status("job")
        t=self.c.register_verifier("checker")
        with self.assertRaises(ValueError):self.c.attest_evidence("job","checker",t,claim["digest"],"é"*MAX_REFERENCE_BYTES)
        self.assertEqual(self.c.evidence_status("job")["status"],"CLAIMED_UNVERIFIED")
    def test_cross_process_atomic_claim(self):
        self.c.add("job",True)
        # All subprocesses use the same synthetic credential on stdin, not a real key.
        src="import sys,json; from audited_coordinator import AuditedCoordinator; p,t=json.load(sys.stdin); print(int(AuditedCoordinator(p).claim('job','agent-a',t) is not None))"
        def attempt(_):
            r=subprocess.run([sys.executable,"-c",src],input=json.dumps([str(self.path),self.a]),env={"PATH":os.defpath,"PYTHONDONTWRITEBYTECODE":"1","PYTHONPATH":str(Path(__file__).resolve().parent)},capture_output=True,text=True,timeout=15)
            if r.returncode:raise RuntimeError(r.stderr)
            return int(r.stdout.strip())
        with ThreadPoolExecutor(8) as ex:r=list(ex.map(attempt,range(16)))
        self.assertEqual(sum(r),1)
        with closing(self.c.connect()) as db:self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event='claim'").fetchone()[0],1)
    def test_reopen_retains_revocation_and_attestation(self):
        claim=self.submit()
        t=self.c.register_verifier("checker")
        self.c.attest_evidence("job","checker",t,claim["digest"],"checked synthetic fixture")
        self.c.revoke("agent-a")
        c=AuditedCoordinator(self.path)
        self.assertEqual(c.evidence_status("job")["status"],"VERIFIER_ATTESTED")
        with self.assertRaises(PermissionError):c.claim("job","agent-a",self.a)
        with closing(c.connect()) as db:self.assertEqual(db.execute("SELECT family FROM autonomia_schema").fetchone()[0],SECURE)

if __name__=="__main__":
    unittest.main()
