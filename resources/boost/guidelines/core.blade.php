## Qiick Laravel Access

Shared permissions, principals, resource grants, super-admin safeguards and two-factor policy for Laravel. Install with `composer require qiick/laravel-access:^1.0@rc` and publish `access-config`. Bind the required product contracts, run the required migrations, then run `php artisan access:check`.

- Set `permission.register_permission_check_method` to `false` and `permission.events_enabled` to `true`. Wire the documented product role catalog and authorization and two-factor contracts.
- Use the same permission vocabulary for route, policy and FormRequest decisions. Scope the actor to the verified organisation where the route needs one.
- Enter `Qiick\Access\Laravel\AccessContext` only after verifying a credential. Require both the credential scope and its current owner ceiling for API actors.
- Keep super-admin an instance-only role. Never extend the web-session Gate bypass to API actors or apply a blanket super-admin bypass inside policies.
- Read submitted record IDs with `Qiick\Access\RecordIdParserService` (`integer`, `uuid`, `integerList`, `uuidList`) and validate them with `Qiick\Access\Rules\RecordIdRule::integer()` or `::uuid()`; put `['required', 'list']` on the parent of an `ids.*` rule, and to refuse padded IDs exempt the scalar ID fields and the `ids.*` entries from `TrimStrings`. Never cast, `(int)`, `intval()` or Laravel's `integer` / `uuid` rules on IDs that reach an authorization check, and pass the parsed IDs, not raw input, to the check and the write.
