"""Synthetic v0.6 regression coverage; no real credentials or external actions."""
import hashlib
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from stat import S_IMODE
from unittest.mock import patch
from audited_coordinator import AuditedCoordinator as C
from lease_coordinator import LeaseCoordinator

@contextmanager
def clock(wall,mono,boot="boot-one"):
    with patch("lease_coordinator.time.time",return_value=wall),patch("lease_coordinator.time.monotonic",return_value=mono),patch("lease_coordinator.boot_id",return_value=boot):
        yield

class V06(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"test.db"
        self.c=C(self.path)
        self.a=self.c.register("a")
        self.b=self.c.register("b")
        self.v=self.c.register_verifier("v")
    def claim(self,key="j",text="assertion"):
        self.c.add(key,True)
        lease=self.c.claim(key,"a",self.a)
        self.c.submit_claim(key,"a",self.a,lease,text)
        return self.c.get_claim(key,"v",self.v)
    def attest(self,s,key="j"):
        self.c.attest_evidence(key,"v",self.v,s["digest"],"checked synthetic fixture",claim_id=s["claim_id"])
    def reject(self,s,key="j"):
        return self.c.reject_claim(key,"v",self.v,s["digest"],s["claim_id"],"insufficient")
    def test_boot_recovery_expires_all_active_leases_even_wall_rollback(self):
        self.c.add("j",True); self.c.add("k",True)
        with clock(10000,500000):
            old=self.c.claim("j","a",self.a,3600)
            old2=self.c.claim("k","a",self.a,3600)
        reopened=C(self.path)
        with clock(100,1,"boot-two"):
            with self.assertRaises(PermissionError): reopened.complete("j","a",self.a,old,"stale")
            with self.assertRaises(PermissionError): reopened.complete("k","a",self.a,old2,"stale")
            new=reopened.claim("j","b",self.b)
            self.assertNotEqual(old,new)
            reopened.complete("j","b",self.b,new,"new")
        with closing(reopened.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM admin_audit WHERE event='boot_recovery'").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT boot FROM clock_state").fetchone()[0],"boot-two")
    def test_boot_recovery_allows_verification_of_existing_claim(self):
        with clock(1000,500000): s=self.claim()
        with clock(1001,2,"boot-two"): self.attest(s)
        self.assertTrue(self.c.is_verified_completion("j"))
    def test_distinct_boot_larger_monotonic_does_not_wait(self):
        self.c.add("j",True)
        with clock(1000,1): old=self.c.claim("j","a",self.a,3600)
        with clock(1005,100000,"boot-two"):
            with self.assertRaises(PermissionError): self.c.complete("j","a",self.a,old,"old")
            self.assertIsNotNone(self.c.claim("j","a",self.a))
    def test_forward_jump_recovery_invalidates_without_erasing_revocation(self):
        self.c.add("j",True); self.c.add("k",True)
        with clock(10**10,10):
            old=self.c.claim("j","a",self.a,3600); self.c.revoke("b")
        with clock(2000,20):
            with self.assertRaises(PermissionError): self.c.claim("k","a",self.a)
            self.assertEqual(self.c.reset_clock("clock corrected by administrator"),1)
            with self.assertRaises(PermissionError): self.c.complete("j","a",self.a,old,"stale")
            with self.assertRaises(PermissionError): self.c.claim("j","b",self.b)
            new=self.c.claim("j","a",self.a)
            self.assertNotEqual(old,new)
            self.c.complete("j","a",self.a,new,"fresh")
        with closing(self.c.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM admin_audit WHERE event='clock_reset'").fetchone()[0],1)
    def test_reset_preserves_claim_and_attestation(self):
        s=self.claim(); self.attest(s)
        self.c.reset_clock("manual inspection")
        self.assertTrue(self.c.is_verified_completion("j"))
    def test_boot_recovery_race_exactly_one_new_lease(self):
        self.c.add("j",True)
        with clock(1000,1000): old=self.c.claim("j","a",self.a,3600)
        with clock(1001,2,"boot-two"):
            with ThreadPoolExecutor(8) as ex:
                result=list(ex.map(lambda _: C(self.path).claim("j","b",self.b),range(20)))
            self.assertEqual(sum(x is not None for x in result),1)
            with self.assertRaises(PermissionError): self.c.complete("j","a",self.a,old,"old")
        with closing(self.c.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM admin_audit WHERE event='boot_recovery'").fetchone()[0],1)
    def test_authorized_claim_access_and_revocation(self):
        text="exact submitted assertion"
        s=self.claim(text=text)
        self.assertEqual(s["claim_text"],text)
        self.assertEqual(s["digest"],hashlib.sha256(text.encode()).hexdigest())
        self.assertNotIn("claim_text",self.c.evidence_status("j"))
        for who,tok in (("a",self.a),("v",self.a),("v","invalid")):
            with self.assertRaises(PermissionError): self.c.get_claim("j",who,tok)
        self.c.revoke("v")
        with self.assertRaises(PermissionError): self.c.get_claim("j","v",self.v)
    def test_reject_reopens_archives_reason_and_allows_resubmit(self):
        s=self.claim(text=".")
        self.assertFalse(self.c.is_verified_completion("j"))
        self.assertTrue(self.reject(s))
        self.assertEqual(self.c.evidence_status("j")["status"],"REJECTED_REOPENED")
        self.assertFalse(self.c.is_verified_completion("j"))
        with closing(self.c.connect()) as db:
            self.assertEqual(db.execute("SELECT claim_text,reason,rejected_by FROM rejected_claims").fetchone(),(".","insufficient","v"))
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event='reject' AND claim_id=?",(s["claim_id"],)).fetchone()[0],1)
        lease=self.c.claim("j","b",self.b)
        self.c.submit_claim("j","b",self.b,lease,"adequate")
        new=self.c.get_claim("j","v",self.v)
        self.assertNotEqual(new["claim_id"],s["claim_id"])
        self.assertFalse(self.c.is_verified_completion("j"))
        self.attest(new)
        self.assertTrue(self.c.is_verified_completion("j"))
    def test_same_text_replay_rejected_after_reopening(self):
        s=self.claim(text="identical"); self.reject(s)
        lease=self.c.claim("j","a",self.a)
        self.c.submit_claim("j","a",self.a,lease,"identical")
        new=self.c.get_claim("j","v",self.v)
        self.assertEqual(s["digest"],new["digest"])
        with self.assertRaises(PermissionError): self.attest(s)
        with self.assertRaises(PermissionError): self.reject(s)
        with self.assertRaises(PermissionError): self.c.attest_evidence("j","v",self.v,s["digest"],"legacy replay")
        self.attest(new)
        self.assertTrue(self.c.is_verified_completion("j"))
    def test_reject_auth_and_revoked_submitter(self):
        s=self.claim()
        with self.assertRaises(PermissionError): self.c.reject_claim("j","a",self.a,s["digest"],s["claim_id"],"wrong")
        with self.assertRaises(PermissionError): self.c.reject_claim("j","v",self.v,"0"*64,s["claim_id"],"wrong")
        self.c.revoke("a")
        self.assertTrue(self.c.get_claim("j","v",self.v)["submitter_revoked"])
        with self.assertRaises(PermissionError): self.attest(s)
        self.reject(s)
        self.assertIsNotNone(self.c.claim("j","b",self.b))
    def test_reject_attest_race_single_decision(self):
        s=self.claim()
        def call(i):
            try:
                self.reject(s) if i%2 else self.attest(s)
                return True
            except PermissionError: return False
        with ThreadPoolExecutor(10) as ex: result=list(ex.map(call,range(20)))
        self.assertEqual(sum(result),1)
        state=self.c.evidence_status("j")
        self.assertIn(state["status"],("REJECTED_REOPENED","VERIFIER_ATTESTED"))
        with closing(self.c.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event IN ('verify','reject')").fetchone()[0],1)
    def test_attested_history_not_reopened_and_revocation_flags(self):
        s=self.claim(); self.attest(s)
        with self.assertRaises(PermissionError): self.reject(s)
        self.c.revoke("v")
        state=self.c.evidence_status("j")
        self.assertEqual(state["status"],"VERIFIER_ATTESTED")
        self.assertTrue(state["verifier_revoked"])
        self.assertFalse(self.c.is_verified_completion("j"))
        self.c.revoke("a")
        self.assertTrue(self.c.evidence_status("j")["submitter_revoked"])
    def test_identity_canonical(self):
        for name in ("A ","A"," a","а","a\0","a b"):
            with self.assertRaises(ValueError): self.c.register_verifier(name)
        with self.assertRaises(ValueError): self.c.register_verifier("a")
        with self.assertRaises(ValueError): self.c.register("v")
    def test_dropped_or_replaced_trigger_fail_closed(self):
        with closing(self.c.connect()) as db,db:
            db.execute("DROP TRIGGER audit_claim")
            db.execute("CREATE TRIGGER audit_claim AFTER UPDATE ON jobs BEGIN SELECT 1; END")
        with self.assertRaises(PermissionError): C(self.path)
        with self.assertRaises(PermissionError): self.c.add("j",True)
        with self.assertRaises(PermissionError): self.c.evidence_status("j")
    def test_simple_direct_forgery_detected_not_tamper_proof(self):
        self.claim()
        with closing(self.c.connect()) as db,db:
            db.execute("UPDATE evidence_claims SET verified_by='v',verification_reference='fake',verified_at=1")
        self.assertEqual(self.c.evidence_status("j")["status"],"INTEGRITY_MISMATCH")
        self.assertFalse(self.c.is_verified_completion("j"))
    def test_private_file_mode_and_unsafe_existing(self):
        self.assertEqual(S_IMODE(self.path.stat().st_mode),0o600)
        old=os.umask(0o022)
        try:
            p=Path(self.tmp.name)/"private.db"
            C(p)
            self.assertEqual(S_IMODE(p.stat().st_mode),0o600)
        finally: os.umask(old)
        os.chmod(p,0o644)
        with self.assertRaises(PermissionError): C(p)
        with self.assertRaises(PermissionError): self._symlink_refusal()
    def _symlink_refusal(self):
        link=self.path.parent/"link.db"
        link.symlink_to(self.path)
        C(link)
    def test_nul_and_surrogates_and_memory_path(self):
        with self.assertRaises(ValueError): C(":memory:")
        self.c.add("j",True); lease=self.c.claim("j","a",self.a)
        for bad in ("\ud800","x\x00y"):
            with self.assertRaises(ValueError): self.c.complete("j","a",self.a,lease,bad)
        self.assertIsNone(self.c.evidence_status("j"))
        self.c.submit_claim("j","a",self.a,lease,"correct")
    def test_admin_registration_and_approval_audit(self):
        self.c.add("j",False)
        with closing(self.c.connect()) as db:
            self.assertEqual(db.execute("SELECT event,detail FROM admin_audit WHERE event='add_job'").fetchone(),("add_job","unapproved"))
            self.assertEqual(db.execute("SELECT count(*) FROM admin_audit WHERE event LIKE 'register_%'").fetchone()[0],3)
    def test_v05_marker_refused_without_mutation(self):
        p=self.path.parent/"old.db"
        with closing(sqlite3.connect(p)) as db,db:
            db.execute("CREATE TABLE autonomia_schema (family TEXT NOT NULL)")
            db.execute("INSERT INTO autonomia_schema VALUES ('autonomia.audited.v05')")
        os.chmod(p,0o600); before=p.read_bytes()
        with self.assertRaises(PermissionError): C(p)
        self.assertEqual(before,p.read_bytes())
    def test_real_process_restart_same_boot_preserves_live_lease(self):
        self.c.add("j",True); lease=self.c.claim("j","a",self.a)
        # Child process, not OS reboot. Synthetic credentials passed on stdin.
        import json
        script="import json,sys;from audited_coordinator import AuditedCoordinator as C;p,t,l=json.load(sys.stdin);C(p).complete('j','a',t,l,'restarted process')"
        r=subprocess.run([sys.executable,"-c",script],input=json.dumps([str(self.path),self.a,lease]),text=True,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(self.c.get_claim("j","v",self.v)["claim_text"],"restarted process")
    def test_unchanged_boot_id_clock_regression_requires_reset(self):
        self.c.add("j",True)
        with clock(1000,500000): lease=self.c.claim("j","a",self.a)
        with clock(1001,1):
            with self.assertRaises(PermissionError): self.c.complete("j","a",self.a,lease,"old")
            self.c.reset_clock("review")
            with self.assertRaises(PermissionError): self.c.complete("j","a",self.a,lease,"old")
            self.assertIsNotNone(self.c.claim("j","a",self.a))

if __name__=="__main__":
    unittest.main()
