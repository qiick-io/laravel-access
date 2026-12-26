### Changed

- **Public API.** The constructors of `PerimeterEvaluatorService`, `WriteResourceGrantAction`, `SyncResourceRolesAction`, `ResourceGrantContainmentService`, `WriteResourceGroupAction`, `StepUpService` and `StepUpProtectionService` are now `@internal`, like the one of `CredentialCeilingService`. They take `@internal` services, so only the container can build them. `StepUpService::begin()` and `verify()`, which the package's own routes call, are `@internal` as well. A test keeps `@internal` types out of every public signature.

### Upgrade notes

- Resolve these services from the container instead of calling `new`.
