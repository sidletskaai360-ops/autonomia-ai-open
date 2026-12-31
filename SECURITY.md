# Security model · v0.6

Experimental, local-only reference. Trusted Linux administrator, host,
filesystem, SQLite database and process model required; no network service.
Anyone holding the instance, raw SQLite access, or administrator methods
(register, add, register_verifier, revoke, reset_clock) is trusted. Tokens
protect supported API calls, not against arbitrary Python execution or direct
database access. Never expose this instance or database to untrusted agents.

- Roles: separately registered canonical lowercase ASCII principals
  (letters, digits, dot, underscore, hyphen; first alphanumeric). Random
  tokens are stored as SHA-256 digests; role overlap is transactionally
  rejected. Revocation releases active agent leases and prevents later
  authenticated actions. Historical attestations remain, with both
  revocation flags; the stricter downstream gate refuses either revoked
  principal. Lookalike human operators or distinct canonical names controlled
  by the same person cannot be detected by this library.
- Claim vs verification: submit_claim (complete compatibility alias) stores
  an assertion. An authenticated non-revoked verifier can inspect the actual
  text via get_claim. Attestation requires digest, independent inspection,
  and preferably the unique claim ID; after rejection/reopening it requires
  the exact ID. A revoked submitter cannot be newly attested. Rejecting
  unverified claims archives text, digest, reason and decision, then reopens
  without altering approval. Attestation and rejection serialize. Attested
  history cannot be rejected by this API; corrective work uses a new job.
  Use is_verified_completion as the sole downstream gate, never a legacy
  complete event, a non-null evidence field, or status alone.
- Clock recovery: kernel boot identity is trusted. Different boot IDs
  invalidate every outstanding lease; same-boot backwards clock observations
  fail closed until an audited administrator reset. Reset invalidates all
  active leases and retains logical high water, claims and revocation. Valid
  same-boot process restart preserves leases. Forward jumps may expire early;
  restore/copy, suspend, arbitrary OS clock manipulation, cross-host access,
  actual reboot and power-loss durability are not certified. Restoring an
  older database snapshot can undo revocation. No guaranteed
  distributed monotonic clock. Linux boot ID must be available.
- Schema: versioned, transactional identification, and expected SQL-object
  comparison at initialization and on protected operations; missing/changed
  triggers or other schema objects fail closed. Simple forged attestations
  missing a matching known verifier or corresponding audit event are refused.
  A trusted DB writer can still forge rows, schema, history and timestamps;
  audit is not tamper-evident. Legacy modules are unsupported as secure
  APIs; v0.6 legacy connections cannot write the protected schema, prior
  markers are refused, no automatic migration. Never open with older copies.
- Local data: new files created 0600 independent of umask, reject nonregular,
  symlinked, non-owner or group/other-accessible files. Use a private trusted
  directory; directory ownership, filesystem races and same-UID/root access
  are outside the boundary. SQLite creates side files under its own rules;
  no encryption at rest, secure deletion, backup security or OS-level sandbox
  is provided. Claims including rejected text remain stored; synthetic data only.
- Limits: canonical names/jobs 128 UTF-8 bytes, claims 8192 bytes, references,
  rejection/recovery reasons 2048 bytes; null characters and invalid Unicode
  rejected. Lease/token/claim ID 43 URL-safe characters. No full quotas.
- Audit: legacy claim/complete events retain names for compatibility; complete
  means claim submitted. Verify/reject/revoke are transactional. Separate
  admin_audit records registration, approval and clock recovery; tables do
  not share a total sequence. Wall/SQLite/logical timestamps differ; do not
  infer a global ordering from timestamps. The audit seq orders events within
  audit only. SQLite busy timeout is five seconds; lock contention may raise
  OperationalError, caller should use bounded retry and inspect state rather
  than assume success. In-memory/URI databases unsupported.
- Fencing: random lease tokens are not destination-side fences. Expiration,
  reset, or revocation cannot undo or stop external side effects. A destination
  must enforce monotonic fencing/idempotency before any production use.
  Not implemented because this prototype does not execute external actions.

Python standard library only; tested Linux Python 3.12.16/SQLite 3.55.0
and Python 3.13.5/SQLite 3.46.1. Intended Python 3.11/SQLite 3.38 floor is
unverified. No other OS or real reboot, corruption/power-loss or load tests
claimed. Do not use for money, publication, personal data or consequential
actions. No production readiness or comprehensive security certification.
Report suspected vulnerabilities privately to maintainers via private
vulnerability reporting if available; never post credentials in public issues.
