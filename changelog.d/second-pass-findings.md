### Changed

- **Publishing everything at once.** `php artisan vendor:publish --all` no longer writes a second copy of Spatie's permission migration. The package's copy is published only with `--tag=access-permission-migrations`, which stays the install step.

### Fixed

- **Numeric passwords.** Random digits are no longer refused because they contain the look-alikes of a short name such as "Lisa" (1, 1, 5, 4) somewhere in that order. The name written in digits, such as `1154-2026-2027`, is still refused.
- **Resource grant constraints.** A constraint with a `value` must now name its `operator` and no other key. With an empty `values` list next to the value, it skipped the type and size checks. The grant gave no access, but its stored constraints did not match what it enforced.

### Security

- **Password minimum.** Invisible characters, such as zero-width spaces, stay allowed but no longer count towards the minimum length. A password of 15 of them was accepted.

### Upgrade notes

- The password rule applies to new passwords only. Existing accounts can still sign in.
