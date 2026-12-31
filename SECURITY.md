# Security model

Experimental local reference only. Trusted administrator and database required. Agent tokens are random and stored as SHA-256 digests. Expiring leases, revocation and transactional audit events are implemented. Audit records are not tamper-proof. Older modules are not security boundaries.

Expiry or revocation does not cancel external actions. Destination-side fencing and idempotency are required. Evidence strings are unverified assertions. Do not expose as a network service or use for real payments or publication. Administrator authorization, clock rollback, input limits and independent receipt verification remain unresolved. Local tests are not an independent security audit. Use synthetic data only.
