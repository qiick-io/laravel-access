# 2026-11-29: two migration switches instead of migrations.load

Coordinator decision, under the maintainer's rule "standardize; exceptions
written and motivated", after the 2026-11-29 code-quality review proposed one
`<package>.migrations.load` switch for every package.

## Decision

laravel-access keeps `access.migrations.groups` and
`access.migrations.principals` and has no `access.migrations.load`. It does
publish its migrations under the fleet tag, `access-migrations`, like the
other packages.

## Why

- The two sets are independent. externa 1.x keeps its own group tables and
  turns `groups` off, while it still needs the package's `principals` table.
  One switch cannot say that.
- `access.migrations.principals` also turns on the guard that refuses to
  delete a user who still holds principals. A single `load = false` would
  turn that guard off as a side effect.
- `access.migrations.load` existed before beta.2 with another meaning, and
  boot still fails while a published config sets it
  (`AccessBootChecks::assertNoLegacyMigrationsSwitch()`). Bringing the key
  back would give an old published value a new meaning without a word.

## Consequences

- The fleet conventions check has no id for the migration switch, so this
  exception is written here rather than as a `conventions.divergences` entry.
- An app that publishes a set turns that set's switch off. Turning
  `principals` off is only for an app that owns the table and guards user
  deletion itself.
- Review again if a third migration set appears, or when the fleet
  conventions get an id for the switch.

## Addendum 2026-12-01: a third set

`access.migrations.locks` (default `true`) loads `access_locks`, the
super-admin mutex `SuperAdminGuard` and `ExclusiveSuperAdmin::write()` take
first (#102). It is a set of its own because both need it whether or not the
app uses the package's group or principal tables; an app that owns its tables
turns it off and creates `access_locks` on the users' connection itself.

