### Fixed

- **Factor recovery.** A wrong code at `confirmFactorRecovery()` now counts toward the recovery-code authenticator limit, and confirmation is refused with `429` at 100 stored failures, as in `verify()`. A correct code clears the counter.

### Changed

- **Docs.** The recovery guide tells products to revoke the person's own API keys and OAuth grants and end their other sessions inside the recovery mutation, and warns against a `replacementPurpose` equal to the consumed purpose. `ResourceRoleDelegationContract::assertGroupChange()` documents what `$roleIds` means for `group-membership`.
