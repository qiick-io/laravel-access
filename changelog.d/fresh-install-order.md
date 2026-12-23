### Added

- **Permission migration tag.** `php artisan vendor:publish --tag=access-permission-migrations` publishes Spatie's permission migration with a date before the package's group tables.

### Fixed

- **Fresh install on MySQL, MariaDB and PostgreSQL.** Spatie's migration, published with its own tag, runs after the group tables that reference its roles table, and `migrate` failed with a foreign key error. On MySQL it also left half-created tables. A new first group migration now stops before anything is created and names the fix. Installations that already have the group tables only record it.
- **Install steps.** The README now lists the steps in an order that boots: the previous `composer require` and `vendor:publish` commands both failed before the config and bindings existed.
