### Changed

- **Deactivated accounts.** `access:check` warns when `ActiveUsersContract` is not bound, because a deactivated account then keeps its permissions until its session ends. The exit code stays the same.
- **Test fakes.** `FakeTwoFactorPolicy`, `FakeRoleCatalogService`, `FakeTwoFactorResponderService` and `FakeAuthorizationResponderService` throw a `LogicException` when a Laravel application builds them outside a unit-test run.
- **Step-up.** The verify endpoint refuses more than 60 submissions per account each minute with `429`, before it locks the account's state. The guide now explains how a product unlocks an authenticator after 100 failures.

### Upgrade notes

- Bind these four fakes in test code only. An application that binds one outside `APP_ENV=testing` now fails when it builds it.
- With step-up enabled, check that the product calls `StepUpService::resetAuthenticator()` after a full sign-in with a factor and after its recovery.
