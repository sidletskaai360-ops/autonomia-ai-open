"""v0.6 experimental local-only coordinator. Trusted administrator required."""
from contextlib import closing
import hashlib
import hmac
import secrets
import time
from lease_coordinator import (LeaseCoordinator, BASE, bounded_text, credential,
                               principal, MAX_ID_BYTES, MAX_REFERENCE_BYTES)
from schema_guard import SECURE

AUDIT = (
    "CREATE TABLE audit (seq INTEGER PRIMARY KEY,event TEXT NOT NULL,agent TEXT,job TEXT,timestamp REAL NOT NULL,claim_id TEXT)",
    "CREATE TABLE admin_audit (seq INTEGER PRIMARY KEY,event TEXT NOT NULL,agent TEXT,job TEXT,timestamp REAL NOT NULL,detail TEXT NOT NULL)",
    "CREATE TABLE verifiers (name TEXT PRIMARY KEY,digest TEXT NOT NULL)",
    "CREATE TABLE evidence_claims (job TEXT PRIMARY KEY,submitter TEXT NOT NULL,digest TEXT NOT NULL,submitted_at REAL NOT NULL,verified_by TEXT,verification_reference TEXT,verified_at REAL,claim_id TEXT NOT NULL UNIQUE)",
    "CREATE TABLE rejected_claims (claim_id TEXT PRIMARY KEY,job TEXT NOT NULL,submitter TEXT NOT NULL,digest TEXT NOT NULL,claim_text TEXT NOT NULL,submitted_at REAL NOT NULL,rejected_by TEXT NOT NULL,reason TEXT NOT NULL,rejected_at REAL NOT NULL)",
    "CREATE TRIGGER audit_claim AFTER UPDATE OF lease ON jobs WHEN NEW.lease IS NOT NULL BEGIN INSERT INTO audit(event,agent,job,timestamp) VALUES ('claim',NEW.owner,NEW.id,unixepoch()); END",
    "CREATE TRIGGER audit_complete AFTER UPDATE OF evidence ON jobs WHEN NEW.evidence IS NOT NULL AND OLD.evidence IS NULL BEGIN INSERT INTO audit(event,agent,job,timestamp) VALUES ('complete',OLD.owner,NEW.id,unixepoch()); END",
)

def digest_text(text):
    if not isinstance(text,str):
        return None
    try: return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeError: return None

def valid_digest(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

class AuditedCoordinator(LeaseCoordinator):
    family=SECURE
    schema=BASE+AUDIT

    def _admin_event(self,db,event,agent,job,detail):
        db.execute("INSERT INTO admin_audit(event,agent,job,timestamp,detail) VALUES (?,?,?,?,?)",(event,agent,job,time.time(),detail))

    def _reserve_name(self,db,name):
        if db.execute("SELECT 1 FROM verifiers WHERE name=?",(name,)).fetchone():
            raise ValueError("principal already registered as verifier")

    def register_verifier(self,name):
        """Trusted administrator only. Verifier is a distinct local principal."""
        self._require_writable()
        principal(name)
        token=secrets.token_urlsafe(32)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            if db.execute("SELECT 1 FROM agents WHERE name=?",(name,)).fetchone():
                raise ValueError("principal already registered as agent")
            db.execute("INSERT INTO verifiers VALUES (?,?)",(name,self.digest(token)))
            self._admin_event(db,"register_verifier",name,None,"registered")
        return token

    def _revoked(self,db,name):
        return bool(name and db.execute("SELECT 1 FROM revoked WHERE name=?",(name,)).fetchone())

    def _auth_verifier(self,db,name,token):
        principal(name)
        if not credential(token):
            raise PermissionError("invalid verifier credentials")
        row=db.execute("SELECT digest FROM verifiers WHERE name=?",(name,)).fetchone()
        if not row or not hmac.compare_digest(row[0],self.digest(token)) or self._revoked(db,name):
            raise PermissionError("invalid or revoked verifier")

    def revoke(self,name):
        principal(name)
        self._require_writable()
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            if not db.execute("SELECT 1 FROM agents WHERE name=?",(name,)).fetchone() and not db.execute("SELECT 1 FROM verifiers WHERE name=?",(name,)).fetchone():
                raise ValueError("unknown principal")
            changed=db.execute("INSERT OR IGNORE INTO revoked VALUES (?)",(name,)).rowcount
            if changed:
                db.execute("UPDATE jobs SET owner=NULL,lease=NULL,expires=NULL WHERE owner=? AND evidence IS NULL",(name,))
                db.execute("INSERT INTO audit(event,agent,timestamp) VALUES ('revoke',?,?)",(name,time.time()))
            return bool(changed)

    def _record_claim(self,db,key,name,evidence,now):
        digest=digest_text(evidence)
        claim_id=secrets.token_urlsafe(32)
        db.execute("INSERT INTO evidence_claims(job,submitter,digest,submitted_at,claim_id) VALUES (?,?,?,?,?)",(key,name,digest,now,claim_id))
        # Bind the legacy 'complete' event to this particular submission.
        db.execute("UPDATE audit SET claim_id=? WHERE seq=(SELECT max(seq) FROM audit WHERE event='complete' AND job=?)",(claim_id,key))

    def _claim_row(self,db,key):
        return db.execute("""SELECT e.submitter,e.digest,e.submitted_at,e.verified_by,
            e.verification_reference,e.verified_at,j.evidence,e.claim_id
            FROM evidence_claims e JOIN jobs j ON e.job=j.id WHERE e.job=?""",(key,)).fetchone()

    def _status(self,db,key):
        row=self._claim_row(db,key)
        if not row:
            last=db.execute("SELECT claim_id,digest,submitter,rejected_by,reason,rejected_at FROM rejected_claims WHERE job=? ORDER BY rowid DESC LIMIT 1",(key,)).fetchone()
            if last:
                return {"status":"REJECTED_REOPENED","claim_id":last[0],"digest":last[1],"submitter":last[2],"rejected_by":last[3],"reason":last[4],"rejected_at":last[5],"verified_completion":False}
            return None
        actual=digest_text(row[6])
        integrity=bool(actual and valid_digest(row[1]) and hmac.compare_digest(actual,row[1]) and
            db.execute("SELECT 1 FROM agents WHERE name=?",(row[0],)).fetchone() and
            db.execute("SELECT 1 FROM audit WHERE claim_id=? AND event='complete' AND agent=? AND job=?",(row[7],row[0],key)).fetchone())
        if row[3] is not None:
            integrity=bool(integrity and row[3]!=row[0] and row[4] and row[5] is not None and
                db.execute("SELECT 1 FROM verifiers WHERE name=?",(row[3],)).fetchone() and
                db.execute("SELECT 1 FROM audit WHERE claim_id=? AND event='verify' AND agent=? AND job=?",(row[7],row[3],key)).fetchone())
        else:
            integrity=bool(integrity and row[4] is None and row[5] is None)
        status=("VERIFIER_ATTESTED" if row[3] else "CLAIMED_UNVERIFIED") if integrity else "INTEGRITY_MISMATCH"
        sr,vr=self._revoked(db,row[0]),self._revoked(db,row[3])
        return {"status":status,"submitter":row[0],"digest":row[1],"submitted_at":row[2],
            "verifier":row[3],"reference":row[4],"verified_at":row[5],"claim_id":row[7],
            "submitter_revoked":sr,"verifier_revoked":vr,
            "verified_completion":status=="VERIFIER_ATTESTED" and not sr and not vr}

    def evidence_status(self,key):
        """Trusted local metadata read; does not reveal the claim's actual text."""
        bounded_text(key,MAX_ID_BYTES,"job")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            self._check(db)
            return self._status(db,key)

    def is_verified_completion(self,key):
        """Fail-closed downstream gate; historical revoked attestations are not eligible."""
        state=self.evidence_status(key)
        return bool(state and state["verified_completion"])

    def get_claim(self,key,verifier,token):
        """Authorized verifier reads exact submitted text + digest + unique ID."""
        bounded_text(key,MAX_ID_BYTES,"job")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            self._check(db)
            self._auth_verifier(db,verifier,token)
            state=self._status(db,key)
            if not state or state["status"] not in ("CLAIMED_UNVERIFIED","VERIFIER_ATTESTED"):
                raise PermissionError("no intact claim available")
            return dict(state,claim_text=self._claim_row(db,key)[6])

    def attest_evidence(self,key,verifier,token,claim_digest,reference,*,claim_id=None):
        """Attestation requires independent inspection, not only a nonempty receipt.

        Compatibility: initial submissions allow the old signature; every
        reopened submission requires its unique ID, even if text repeats.
        Prefer get_claim() and explicitly pass the ID for all new clients.
        """
        self._require_writable()
        bounded_text(key,MAX_ID_BYTES,"job")
        bounded_text(reference,MAX_REFERENCE_BYTES,"verification reference")
        if not valid_digest(claim_digest) or (claim_id is not None and not credential(claim_id)):
            raise PermissionError("invalid verifier digest or claim ID")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            self._auth_verifier(db,verifier,token)
            now=self._now(db)
            state=self._status(db,key)
            reopened=db.execute("SELECT 1 FROM rejected_claims WHERE job=? LIMIT 1",(key,)).fetchone()
            changed=0
            if (state and state["status"]=="CLAIMED_UNVERIFIED" and not state["submitter_revoked"]
                and state["submitter"]!=verifier and hmac.compare_digest(state["digest"],claim_digest)
                and ((claim_id is None and not reopened) or claim_id==state["claim_id"])):
                changed=db.execute("UPDATE evidence_claims SET verified_by=?,verification_reference=?,verified_at=? WHERE job=? AND claim_id=? AND verified_by IS NULL",(verifier,reference,now,key,state["claim_id"])).rowcount
                if changed==1:
                    db.execute("INSERT INTO audit(event,agent,job,timestamp,claim_id) VALUES ('verify',?,?,?,?)",(verifier,key,now,state["claim_id"]))
        if changed!=1:
            raise PermissionError("unknown, stale, revoked, mismatched or already attested evidence")

    def reject_claim(self,key,verifier,token,claim_digest,claim_id,reason):
        """Invalidate an unverified submission; archive it and reopen the job.

        The job's original approval remains unchanged. An old lease and any
        stale verifier decision cannot be reused. Verified history is immutable
        via this API; correction of an already-attested result needs a new job.
        """
        self._require_writable()
        bounded_text(key,MAX_ID_BYTES,"job")
        bounded_text(reason,MAX_REFERENCE_BYTES,"rejection reason")
        if not valid_digest(claim_digest) or not credential(claim_id):
            raise PermissionError("invalid digest or claim ID")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            self._auth_verifier(db,verifier,token)
            now=self._now(db)
            state=self._status(db,key)
            changed=0
            if (state and state["status"]=="CLAIMED_UNVERIFIED" and
                state["claim_id"]==claim_id and hmac.compare_digest(state["digest"],claim_digest)):
                row=self._claim_row(db,key)
                db.execute("INSERT INTO rejected_claims VALUES (?,?,?,?,?,?,?,?,?)",
                    (claim_id,key,row[0],row[1],row[6],row[2],verifier,reason,now))
                changed=db.execute("DELETE FROM evidence_claims WHERE job=? AND claim_id=? AND verified_by IS NULL",(key,claim_id)).rowcount
                if changed!=1:
                    raise RuntimeError("claim changed within transaction")
                db.execute("UPDATE jobs SET evidence=NULL,owner=NULL,lease=NULL,expires=NULL WHERE id=?",(key,))
                db.execute("INSERT INTO audit(event,agent,job,timestamp,claim_id) VALUES ('reject',?,?,?,?)",(verifier,key,now,claim_id))
        if changed!=1:
            raise PermissionError("unknown, stale, mismatched or already attested claim")
        return True

    reject=reject_claim
