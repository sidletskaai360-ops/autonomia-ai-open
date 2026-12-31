# v0.6 — experimental local Linux release

Changes from v0.5:
- F1/F5: kernel boot identity and fail-closed lease invalidation on boot
  change, explicit audited administrator reset for backwards clock changes.
- F2: authenticated exact claim inspection via get_claim.
- F3/F4: submit_claim compatibility alias; authenticated, digest/ID-bound
  rejection and reopening with retained rejected history; strict downstream
  verified completion gate, no same-text stale replay on reopened job.
- F6: historical revocation flags; prevent new attestation of revoked
  submitters and deny downstream gate when either principal revoked.
- F7: schema-object and simple attestation/audit consistency checks, not
  protection against trusted DB forgery.
- F8/F9: owner-only regular DB files and canonical principals.
- F10: destination-side fencing out of scope; no external executor.
- F11: auditable registration/approval/recovery; explicit memory-path
  rejection; document lock timeout and mixed timestamp/sequence limitations.

## Independent re-audit — 2026-12-31

Independent Claude verdict: PASS for an experimental, local-only Linux
open-source release, no remaining release blockers in that reviewed scope.
Publication remains subject to owner approval; no production certification.

- Frozen source was verified against the audited archive
  SHA-256 `6f7a6267c89f38f9883f150792cc3b086a871966c71231acf5eed32424f91e34`
  (46/46 manifest entries). The final release changes documentation only.
- Linux x86_64, Python 3.12.3 / SQLite 3.45.1: 55/55 unit/regression
  tests PASS (34 older tests are a subset), 16/16 additional retests PASS,
  10/11 original independent probes PASS, **one historical FAIL**.
  Nineteen prior and thirteen new diagnostic probes were executed as
  observations, not a pass/fail suite. Original audit and scripts are
  retained separately; they are not shipped in this source archive.
- Historical FAIL: an old probe expects `complete()` to reject arbitrary
  unverified assertions. Compatibility tests require accepting them;
  `complete()` is an alias of `submit_claim()` only. Use
  `is_verified_completion()` as the sole downstream gate. Preserve the
  failed probe and do not label all tests PASS.
- F1/F2/F3/F4/F6/F8/F9 resolved within supported scope (F1 reboot
  simulated). F5/F7/F11 mitigated, not eliminated. F10 remains open:
  no destination-side fencing/idempotency or external execution safety;
  production use is blocked.
- R1: after attestation, revoking either principal makes the job
  permanently ineligible; use a fresh approved job. No admin reopen.
- R2: first submission's digest-only compatibility path can attest
  without retrieving claim text; always use the unique claim ID and
  independently inspect the receipt. This cannot prove inspection.
- R3: restoring a database snapshot can undo revocation. Do not restore
  or share such databases; use a fresh private local database.
- R4: forward-clock recovery can retain future logical audit timestamps;
  do not infer global chronological order from timestamp fields.
- R5: trusted parent directory is required; directory permissions and
  ownership are not enforced by the library.
- R6: release-state and test documentation corrected; code untouched.
- R7: Linux kernel boot ID required; other OSs and missing boot ID
  unsupported. No cross-platform claim.
- R8: v0.5/unknown database schema refused, possibly with a file-mode
  error first. Use a fresh v0.6 database; no migration.
- Actual OS reboot/power loss, disk-full/corruption, network filesystem,
  containers/VMs, load/fuzz and minimum Python 3.11/SQLite 3.38 not
  independently tested. Process-crash rollback is not power-loss proof.
- Trusted local administrator and private filesystem required; database
  writers can forge consistently, no tamper-evident audit, encryption at
  rest or external truth certification. MIT unchanged; no production use.
