# 2026-11-29: migration switches by table set

Coordinator decision, under the maintainer's rule "standardize; exceptions
written and motivated", after the 2026-11-29 code-quality review proposed one
`<package>.migrations.load` switch for every package.

## Decision

Laravel Access keeps four migration switches. Each defaults to `true`.

| Switch | Set | Publish tag |
| --- | --- | --- |
| `access.migrations.groups` | Groups and their two pivots | `access-migrations` |
| `access.migrations.principals` | Principals | `access-migrations` |
| `access.migrations.locks` | Super-admin mutex | `access-migrations` |
| `access.resource_grants.migrations` | Resource grants, terms, source slots, epochs and registry | `access-resource-migrations` |

The resource tag and loader are available when the resource-grants
integration is enabled. Both tags preserve [fixed migration filenames and
timestamps](../public-api.md#migrations), regardless of Laravel's
`database.migrations.update_date_on_publish` setting.

## Why

- Products can own selected sets. Externa 1.x keeps its own group tables and
  turns `groups` off, while it still needs the package's `principals` table.
  One switch cannot say that.
- `access.migrations.principals` also turns on the guard that refuses to
  delete a user who still holds principals. A single `load = false` would
  turn that guard off as a side effect.
- The mutex is used by super-admin, group, principal and resource grant
  writers. A product can provide it on the users' connection. Resource grants
  are optional and depend on the groups, principals and the host's role
  schema.
- `access.migrations.load` existed before beta.2 with another meaning, and
  boot still fails while a published config sets it
  (`AccessBootChecks::assertNoLegacyMigrationsSwitch()`). Bringing the key
  back would give an old published value a new meaning without a word.

## Consequences

- The fleet conventions check has no id for the migration switch, so this
  exception is written here rather than as a `conventions.divergences` entry.
- Laravel identifies applied migrations by basename, so a published copy
  has the same history entry as its package-loaded source. Keep its basename
  even when the product takes over loading it.
- Turn off a set's loader when the product owns that schema. A product
  turning off `principals` must also guard user deletion itself.
- The switch names and publish tags are part of the 1.0 API. The migration
  files freeze at the first RC or stable tag.

