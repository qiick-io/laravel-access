### Added

- **Public API.** `StepUpResponseData`, which `StepUpService::begin()` and `verify()` return, is now `@api`: products read its `status` and `body`. Only the package builds one.

### Changed

- **Public API.** The constructors of `PerimeterEvaluatorService`, `WriteResourceGrantAction`, `SyncResourceRolesAction`, `ResourceGrantContainmentService`, `WriteResourceGroupAction`, `StepUpService` and `StepUpProtectionService` are now `@internal`, like the one of `CredentialCeilingService`. They take `@internal` services, so only the container can build them. One parameter name stays supported: `app()->makeWith(PerimeterEvaluatorService::class, ['registry' => $registry])`. A test keeps `@internal` types out of every public signature.

### Upgrade notes

- Resolve these services from the container instead of calling `new`.
