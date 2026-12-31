# AUTONOMIA AI

Experimental v0.6 local-only agent coordination reference implementation.
MIT licensed; Python standard library only. Intended for a single trusted
Linux administrator and local SQLite on a private filesystem.
Linux Python 3.12 and 3.13 / SQLite 3.46.1 and 3.55.0 were tested by the
maintainer; independent re-audit used Linux x86_64, Python 3.12.3 and SQLite
3.45.1. Intended code floor Python 3.11 / SQLite 3.38 is **not tested**.
Not a production service, security certification, network service, or
external-action executor.

## Quick start

Use a fresh private local database in an owner-controlled directory.
Administrator methods (register, register_verifier, add, revoke, reset_clock)
are trusted-only. Do not expose the instance to untrusted code.

```python
from audited_coordinator import AuditedCoordinator
c = AuditedCoordinator('demo.db')
token = c.register('demo-agent')
c.add('demo-task', approved=True)
lease = c.claim('demo-task', 'demo-agent', token)
if lease:
    c.submit_claim('demo-task', 'demo-agent', token, lease, 'synthetic receipt')
    assert c.evidence_status('demo-task')['status'] == 'CLAIMED_UNVERIFIED'
    assert not c.is_verified_completion('demo-task')
```

`submit_claim` records an assertion, **not** a verified completion.
`complete` is an exact backward-compatible alias, not a verification method.
A distinct verifier must inspect the actual claim and independently assess
the evidence. The following is a synthetic fixture, NOT an external review.

```python
verifier_token = c.register_verifier('demo-verifier')
claim = c.get_claim('demo-task', 'demo-verifier', verifier_token)
assert claim['claim_text'] == 'synthetic receipt'
c.attest_evidence('demo-task', 'demo-verifier', verifier_token,
                  claim['digest'], 'synthetic fixture independently checked',
                  claim_id=claim['claim_id'])
assert c.evidence_status('demo-task')['status'] == 'VERIFIER_ATTESTED'
assert c.is_verified_completion('demo-task')
```

`get_claim(job, verifier, token)` supplies exact claim text, digest, unique
claim ID and flags only to an authenticated, non-revoked verifier. A trusted
administrator can read status metadata; this is not a general access API.
If a claim is inadequate, call
`reject_claim(job, verifier, token, digest, claim_id, reason)`. Rejection
archives the exact assertion, reason, reviewer and timestamp, and reopens
the same job atomically with original approval unchanged. It does not
automatically execute the job. The next agent needs a new lease and creates
a new claim ID. Stale decisions (even on identical text) cannot attest or
reject a reopened submission. Use claim IDs on every attestation; the
initial-submission digest-only signature remains for v0.5 test/API
compatibility. Already-attested history is not rewritten; use a new approved
job to correct it. A revoked submitter's pending claim may be rejected but
not newly attested.

**Downstream contract:** use `is_verified_completion(job)` only (and fail
closed on exceptions). It is true solely for an intact `VERIFIER_ATTESTED`
claim with current, non-revoked submitter and verifier. `CLAIMED_UNVERIFIED`,
`REJECTED_REOPENED`, `INTEGRITY_MISMATCH`, missing rows and revoked
attestations are not eligible. A non-null `jobs.evidence`, legacy
`complete` event, or accepted receipt is never proof. Old attestations
retain historical status and explicit revocation flags. The library cannot
establish external truth or human independence; verifiers remain accountable.

## Recovery

A Linux kernel boot-ID change atomically invalidates all outstanding leases
before a new authorized time-dependent operation. Existing submitted claims,
attestations, approvals, and revocation records survive. A process restart on
the same boot preserves valid leases. A same-boot clock regression refuses
time-dependent operations; the trusted administrator may run
`reset_clock("reason for recovery")` after reviewing the host clock.
It atomically invalidates all outstanding leases, reanchors wall/monotonic
observations, retains logical high-water and records the recovery in
`admin_audit`. No old lease becomes valid again. Forward clock jumps can
expire leases early; follow the same recovery procedure if the clock is then
corrected backwards. Real power-loss/OS reboot testing remains outstanding;
boot changes and clock shifts were simulated separately from a real process
restart. Do not copy or restore a live database across hosts or backups; restoring an
older snapshot can also undo revocation.

## Tests and compatibility

Run `python -B -m unittest discover -v` in the release directory.
This archive ships 55 unit/regression tests, including the 34 unchanged
older tests. Independent re-audit on 2026-12-31 reported 55/55 passing and
16/16 additional retests passing, plus 10/11 original independent probes.
The historical failure concerns the deliberately retained `complete()`
compatibility alias: it accepts an **unverified** assertion, not verified
completion. The supported gate is `is_verified_completion()`. The original
probe's expectation conflicts with preserved tests; the FAIL is not erased.

Independent diagnostic scripts and logs are retained separately by the
maintainer, not included in this source archive. The 19 earlier and 13
new diagnostic probes are observations, not pass/fail suites. See
RELEASE_NOTES.md for the audit scope, open limitations and findings.
The independent verdict is PASS solely for an experimental, local-only
Linux open-source release. It is not a production or cross-platform verdict.

Use a fresh v0.6 database. No automatic v0.5/unknown schema migration.
Historical coordinator.py, persistent.py and lease_coordinator.py are
educational examples, not secure verification APIs. A v0.6 legacy coordinator
cannot mutate the protected v0.6 schema. Old external copies are not supported.
Do not share one live database across hosts. See SECURITY.md and release notes.
