# Externa 1.x group migration rehearsal

Run this script when the Externa forward migrations and the compatible
rollback build are available. Use a disposable Externa checkout and new,
isolated databases seeded from [the v1.5.3 group migration][legacy] or an
anonymized v1.5.3 export. Repeat for SQLite, PostgreSQL 17, MySQL 8.4,
MariaDB 10.11 and MariaDB 11.4. Use a fresh baseline and a populated baseline
on each engine. Pin the Externa baseline, migration and compatibility commits
and the Access candidate SHA in the rehearsal record.

## 1. Capture the baseline

1. Inspect the worktree environment before migrating and confirm the resolved
   connection in the application. Use a new SQLite file or a database with
   a `groups_rehearsal_` prefix and credentials limited to that database. Set
   the application and database session to UTC. Fence queues, schedules and
   outbound integrations in the rehearsal environment.
2. With the v1.5.3 build, run `php artisan migrate` on the empty baseline.
   For the populated case, restore the anonymized snapshot into a second
   disposable database and confirm its migration history. Add fixtures for
   active and soft-deleted groups, users in more than one group, group and
   direct role assignments, active verified users, inactive and soft-deleted
   users, and an installation super-admin. Include null and non-null
   historical timestamps.
3. Capture ordered rows and counts for `user_groups` (including trashed),
   `user_group_user` and `user_group_role` in the fixture harness. Also
   capture the configured Spatie `roles`, `permissions`, `role_has_permissions`,
   `model_has_roles` and `model_has_permissions` tables. Record group and role
   IDs, model type strings, pivot keys, guard names and historical timestamps.
   Capture direct and group-derived permissions by user and role at a fixed
   UTC instant. Keep snapshots inside the disposable environment.

## 2. Expand and resume

1. In the upgrade build set `access.migrations.groups` to `false` before
   loading migrations. Run `php artisan config:clear` and
   `php artisan migrate --pretend`. Check that the product migrations own
   the three existing tables. On the populated fixture run
   `php artisan migrate` and the product's chunked backfill. Interrupt the
   backfill after its first committed batch, then resume it. Repeat the
   backfill and `php artisan migrate` after completion. The second pass
   should add zero rows and preserve every recorded ID and timestamp.
2. Expand group UUIDv7s for live and trashed rows. Deploy the compatibility
   writers before making `public_id` mandatory. Seed a stable default
   organisation and backfill ordinary group boundaries. Rewriting null
   boundaries replaces the legacy unscoped group rule with the default
   organisation. Check effective decisions for that organisation against
   the legacy fixture and verify a sibling organisation has no witness.
   Create the protected instance group with no new holders and keep the
   global super-admin role and its existing assignments. Run the Spatie
   rebuild below before enabling team-scoped readers.
3. Add group `organisation_id`, `is_instance`, `metadata`, `source`,
   `source_connection_public_id`, `external_id` and the generated keys from
   the [Access create migration][groups]. Add membership `starts_at`,
   `expires_at`, `source`, `granted_by` and the reference indexes and foreign
   keys. Preserve both pivot keys and use nullable defaults for legacy rows
   with no provenance or membership window. On MySQL and MariaDB, convert
   `TIMESTAMP` to `DATETIME` with the session in UTC and compare every captured
   instant at the original precision, including nulls. On PostgreSQL both
   Laravel column types already map to the same timestamp type.
4. Add the Access `principals` and `access_locks` tables. Give each active
   verified human one default-organisation principal and repeat the job to
   prove stable identity. Skip inactive and deleted users until an authorized
   lifecycle action runs. Verify principal and owner FKs are restrictive
   and that the product organisation FK has the same deletion rule. Enable
   the base model and policy for the product's group entry points.
5. On SQLite, rebuild for stored generated columns and FK changes using the
   product migration. Copy primary keys, pivot rows and timestamps verbatim.
   Recreate the product-owned `is_instance` insert and update triggers and
   check `PRAGMA foreign_key_check` returns zero rows and foreign keys are
   enabled. On server databases, inspect the enforced CHECK and generated
   expressions. Use NO PAD binary comparison for external IDs on both
   MySQL and MariaDB. Verify existing constraints after the rerun.

### Rebuild the Spatie team keys

Externa 1.5.3 ships with `permission.teams` disabled and `team_id` as
the configured key. Its two direct-assignment tables have no team column,
and the role name is unique by `(name, guard_name)` across the installation.
Adding nullable columns is the expansion. Enforcing the UUID team keys and
changing the primary and unique keys requires a fenced rebuild before the
switch. [Externa 1.5.3 permission configuration][legacy-teams]

1. Add nullable UUID `organisation_id` to `roles`, `model_has_roles` and
   `model_has_permissions`. Backfill every legacy direct assignment to
   the recorded default organisation, preserving its role or permission ID,
   model ID and morph type. Map role definitions explicitly. Ordinary legacy
   roles belong to the default organisation and the global `super-admin`
   definition keeps `organisation_id = NULL`. Its direct assignment still
   needs a real team UUID for Spatie, and C30 must recognize the same holders
   from the global definition. Backfill stable role UUIDv7s in `public_id`.
   Keep the bigint role primary key and all role and permission references.
2. Fence group and permission writers on web nodes, workers and scheduled
   jobs. Re-run the backfill and fail on null assignment teams, orphaned
   references, or duplicate target tuples. Use product-owned migrations to
   replace the primary keys with
   `(organisation_id, role_id, model_id, model_type)` and
   `(organisation_id, permission_id, model_id, model_type)`. Adjust names
   if the product config uses different pivot columns. Make both assignment
   team columns non-null. Keep the model lookup indexes, the role/permission
   foreign keys and independent indexes starting with their FK columns.
   Replace the role name constraint with scoped uniqueness on
   `(organisation_id, name, guard_name)`. A unique index using a generated
   organisation key that coalesces null to an empty string enforces that
   scope for global names too. Leave `permissions` and `role_has_permissions`
   keyed as before.
3. On PostgreSQL, apply the replacement inside a transaction. On MySQL and
   MariaDB, create supporting FK indexes before changing the primary keys.
   Replace each key in a single `ALTER TABLE` where supported, and persist
   phase progress so an implicit DDL commit can be resumed under the fence.
   On SQLite, rebuild affected tables with shadow tables. Use an isolated
   connection, disable foreign keys before opening the rebuild transaction,
   copy and compare the rows, swap the tables and recreate indexes and
   triggers. Run `PRAGMA foreign_key_check` before committing, then re-enable
   foreign keys and repeat the check. Preserve all incoming references to
   `roles`, including `user_group_role` and `role_has_permissions`.
4. Compare the rebuilt tables against the legacy-column projection before
   switching readers. Match all five Spatie tables by original keys and
   counts in both directions. Check the expected UUID mapping separately and
   verify the new primary keys, name uniqueness and references. Then enable
   `permission.teams`, set `permission.column_names.team_foreign_key` to
   `organisation_id`, clear the permission cache with
   `php artisan permission:cache-reset`, and repeat role and permission
   decisions with the same guard and instant. Keep older teams-disabled
   binaries fenced. The compatibility build must understand the rebuilt
   keys before it can serve as the rollback binary.

## 3. Verify the upgraded fixture

1. Run `php artisan access:check`. In the fixture suite call
   `AssertsPrincipalsSchema::assertShape()` and `assertConstraints()` with
   real user and organisation fixture factories. Run
   `AssertsSpatieTeamSchema::assertWhenTeamsEnabled()` and
   `AssertsRolesSchema::assertShape()` on the rebuilt tables, then run C7,
   C30 and C75.
   Run `AssertsGroupTablesSchema::assertShape()` with a fixture organisation
   after removing the temporary global name restriction in step 4 below.
2. Compare the original-column projection and timestamps for every captured
   row, including soft-deleted groups, both group pivots and the five Spatie
   tables. Track new instance-group rows separately. Compare effective permissions
   at the same UTC instant, accounting for the intended tightenings in the
   [design][design]. Test membership at its inclusive start, immediately
   before and at its exclusive expiry, and after group deletion and restore.
   Verify product write, list and route binding paths respect the selected
   organisation and that ordinary users never see protected instance groups.
3. Compare the physical columns, nullability, indexes and FK actions to the
   [group][groups] and [principal][principals] create migrations. Use fixture
   rows to check that duplicate external IDs fail within the same source
   connection and organisation, including the default null connection.
   Reuse both group and principal external IDs in a second connection and
   in a second organisation. Check case and trailing spaces stay significant.
   Verify restores collide with a live identical key but never resurrect a
   revoked grant. Verify a linked user cannot be hard-deleted until the
   erasure step unlinks the principal and clears its provisioning identity.
4. Keep the 1.x global unique name index while the compatibility reader is
   eligible for rollback. On a disposable copy of the forward schema, apply
   the eventual index removal and run the strict group assertion. Create and
   rename to the same active name in sibling organisations and assert both
   succeed. In each organisation and at the null boundary, duplicate active
   names must fail. A trashed group frees its name. Prove the create and
   rename UI expose only conflicts in the actor's current boundary. Keep
   multi-organisation name reuse disabled in the live compatibility window.

### Verify the Externa 1.6 API key transition

Use a populated v1.5.5 baseline for this check. Record the effective
REST and GraphQL permissions of several active ownerless keys with
different role policies, collection and field restrictions, and
translated file and read-only scopes. Include an owned key, an expired
ownerless key and a revoked ownerless key. Record denied operations,
including an ownerless key's MCP request.

Rehearse the service-principal backfill described in the [grant design][api-key-transition].
Verify that the pre-upgrade report and migration list each organisation
with active ownerless keys and no eligible human root. Verify that the
migration aborts before changing any key assignment. Include one fixture
where an administrator covers every legacy row and an earlier candidate
does not. Include another where no candidate covers all rows. Verify that
the report names the fallback root and identifies every affected key,
collection, and row that loses access. After choosing the root, interrupt
the backfill after a committed batch and resume twice. Verify that each
affected organisation has one non-interactive `service` principal with
`externa-1.6-ownerless-keys` provenance, each active ownerless key has its
own ceiling and one activity-log reassignment, and the original token
has exactly the recorded effective access minus any losses from the
reported root intersection. Verify that the other keys keep their
original binding and state. A key must never gain access
to a sibling organisation or act as a public principal. Verify that
service deactivation stops its keys and that newly issued keys require a
valid owner.

Verify that the service account cannot sign in or delegate. Check that
the admin UI and API flag migrated keys and identify the responsible
admin. Replace the service principal under an eligible admin in the same
organisation. Review and confirm the row-loss report. Verify that every
token survives and each replacement ceiling intersects the copied
constraints with its new root’s access. Verify that effective access
cannot widen, the original principal is inactive, and the activity log
records both service principal IDs and each original and replacement
ceiling ID. Change a key between review and confirmation and race two
replacements of the same principal. Verify that the stale confirmation
and the losing replacement are refused. Check the upgrade guide and changelog for the
planned 2.0 active-human-root requirement. A 1.6 rollback on the forward database must retain service
bindings and per-key ceilings and must not restore a deactivated key.

Use human-owned keys whose role filter differs from their owner's filter
to verify the pre-upgrade report. Include one case where rows will shrink
and one where both filters already match the same visible rows. After
activation, verify that each visible row satisfies both filters.

## 4. Rehearse application rollback on the forward schema

Deploy Externa 1.6 as the expansion release while the global name key
is still present. Rehearse on the forward-migrated database and prove that
1.6 writes stable UUIDs and team keys, honors both membership timestamps,
and handles a linked user's hard-delete refusal. Compare the staged grant
evaluator with the legacy reader in shadow before proceeding.

Use the deployed 1.6 build as the rollback target for a later activation
release. Activation is fenced throughout the 1.6 rollout. Before the
later cutover, exercise the synchronous narrowing mirror and revoke a
previously used grant. Switch back to 1.6 against that same database and
keep the monotonic cutover epoch. For each enabled rollback reader, verify
that the intersection of the compatible legacy view and the live evaluator
is a subset of the authoritative rows and fields. Keep other readers and
writers fenced during the rollback. Repeat the fixture comparisons after
returning to the activation build. See the [grant design][design] for the
full activation gate.

Record one row per engine and baseline with the candidate SHA, migration
and backfill durations, fixture counts, constraint results, policy parity,
forward and rollback verdicts, and any missing evidence. The group rehearsal
passes only when all ten runs preserve the legacy rows and pass the scoped
checks. Keep any row-level details inside the disposable databases. This
document records the procedure and contains no Externa execution results.

[legacy]: https://github.com/qiick-io/externa-core/blob/221296b40eb427bc7e8bc394e2a67c05b2784bef/database/migrations/2026_08_01_000002_create_user_groups_tables.php
[legacy-teams]: https://github.com/qiick-io/externa-core/blob/221296b40eb427bc7e8bc394e2a67c05b2784bef/config/permission.php
[groups]: ../database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php
[principals]: ../database/migrations/principals/2026_11_24_100000_create_principals_table.php
[design]: resource-grants.md#externa-1x-expansion-and-rollback-rehearsal
[api-key-transition]: resource-grants.md#externa-collections-fields-and-files
