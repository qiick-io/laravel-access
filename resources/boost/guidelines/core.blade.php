## Qiick Laravel Access

Shared permissions, principals, resource grants, super-admin safeguards and two-factor policy for Laravel. Install with `composer require qiick/laravel-access:1.0.0-rc.7` and publish `access-config`. Bind the required product contracts, run the required migrations, then run `php artisan access:check`.

- Set `permission.register_permission_check_method` to `false` and `permission.events_enabled` to `true`. Wire the documented product role catalog and authorization and two-factor contracts.
- Use the same permission vocabulary for route, policy and FormRequest decisions. Scope the actor to the verified organisation where the route needs one.
- Enter `Qiick\Access\Laravel\AccessContext` only after verifying a credential. Require both the credential scope and its current owner ceiling for API actors.
- Keep super-admin an instance-only role. Never extend the web-session Gate bypass to API actors or apply a blanket super-admin bypass inside policies.
