### Security

- **Group assignments.** `WriteResourceGroupAction::syncMembershipAndRoles()` validates member keys strictly and writes only the keys of the users it checked. The delegation hook receives the new role set for each new member. See [UPGRADING.md](UPGRADING.md#unreleased).
- **Factor recovery.** Rejected codes in `StepUpService::confirmFactorRecovery()` count toward the step-up session failure limit.
