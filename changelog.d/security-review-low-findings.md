### Changed

- **Deactivated accounts.** `access:check` warns when `ActiveUsersContract` is not bound, because a deactivated account then keeps its permissions until its session ends. The exit code stays the same.
- **Test fakes.** `FakeTwoFactorPolicy`, `FakeRoleCatalogService`, `FakeTwoFactorResponderService` and `FakeAuthorizationResponderService` throw a `LogicException` when a Laravel application builds them outside a unit-test run.
- **Step-up.** The verify endpoint refuses more than 60 submissions per account each minute with `429`. Verify and callback requests without a live attempt no longer lock the account's state, and later ones no longer write to the cache once a limit is reached. Concurrent requests that cross a limit together can each still write. The guide now separates resetting the failure counter from binding a disabled authenticator again.

### Upgrade notes

- Bind these four fakes in test code only. An application that binds one outside `APP_ENV=testing` now fails when it builds it.
- With step-up enabled, check that the product calls `StepUpService::resetAuthenticator()` after each successful full sign-in with a factor and after a verified recovery.
