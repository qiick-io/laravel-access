### Security

- **Factor recovery.** A wrong code at `confirmFactorRecovery()` now counts toward the recovery-code authenticator limit, and confirmation is refused with `429` at 100 stored failures, as in `verify()`. A correct code clears the counter.

### Fixed

- **Instance super-admin bootstrap.** With resource grants enabled, `BootstrapInstanceSuperAdminAction` refuses an instance group that has resource grants, advances the new member's `instance-member` epoch and records the new governance operation `instance-super-admin-bootstrap`.

### Changed

- **Docs.** The recovery guide tells products that their recovery mutation must revoke the person's own API keys and OAuth grants and end their other sessions, and warns against a `replacementPurpose` equal to the consumed purpose. `ResourceRoleDelegationContract::assertGroupChange()` documents what `$roleIds` means for `group-membership`.

### Upgrade notes

- Make the product's `ResourceGrantGovernanceContract::record()` accept the `instance-super-admin-bootstrap` operation.
