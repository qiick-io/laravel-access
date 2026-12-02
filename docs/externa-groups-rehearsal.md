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
   `user_group_user` and `user_group_role` in the fixture harness. Record
   group IDs, pivot key pairs and the original timestamp values. Capture
   direct and group-derived permissions by user and role at a fixed UTC
   instant. Keep snapshots inside the disposable environment.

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
   organisation and backfill ordinary group boundaries and Spatie team
   assignments. Preserve the installation's protected instance group and
   global super-admin role. Assign stable public UUIDv7s to roles without
   changing their primary keys or pivots.
3. Add group `organisation_id`, `is_instance`, `metadata`, `source`,
   `source_connection_public_id`, `external_id` and the generated keys from
   the [Access create migration][groups]. Add membership `starts_at`,
   `expires_at`, `source`, `granted_by` and the reference indexes and foreign
   keys. Preserve both pivot keys and use nullable defaults for legacy rows
   with no provenance or membership window. Reconcile timestamps with the
   baseline before moving on.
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

## 3. Verify the upgraded fixture

1. Run `php artisan access:check`. In the fixture suite call
   `AssertsPrincipalsSchema::assertShape()` and `assertConstraints()` with
   real user and organisation fixture factories, then run C7, C30 and C75.
   Run `AssertsGroupTablesSchema::assertShape()` with a fixture organisation
   after removing the temporary global name restriction in step 4 below.
2. Compare the captured rows and original timestamps exactly, including
   soft-deleted rows and both pivot tables. Compare effective permissions
   at the same UTC instant, accounting for the intended tightenings in the
   [design][design]. Test membership at its inclusive start, immediately
   before and at its exclusive expiry, and after group deletion and restore.
   Verify product write, list and route binding paths respect the selected
   organisation and that ordinary users never see protected instance groups.
3. Compare the physical columns, nullability, indexes and FK actions to the
   [group][groups] and [principal][principals] create migrations. Use fixture
   rows to check that duplicate external IDs fail within the same source
   connection and organisation, including the default null connection.
   Reuse the ID in a second connection and in a second organisation. Check
   case and trailing spaces stay significant for group and principal IDs.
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

## 4. Rehearse application rollback on the forward schema

While the global name key is still present, switch to the pinned compatible
1.5.x build against the forward-migrated database. Repeat the group and
membership smoke tests and prove that the build writes stable UUIDs and
team keys, honors both timestamps, and handles a linked user's hard-delete
refusal. Switch back to the upgrade build and compare the fixture rows again.
Keep the forward database and the monotonic cutover epoch during both
switches. Once grant activation has occurred, rollback also requires the
live evaluator and the subset rehearsal in the [design][design].

Record one row per engine and baseline with the candidate SHA, migration
and backfill durations, fixture counts, constraint results, policy parity,
forward and rollback verdicts, and any missing evidence. The group rehearsal
passes only when all ten runs preserve the legacy rows and pass the scoped
checks. Keep any row-level details inside the disposable databases. This
document records the procedure and contains no Externa execution results.

[legacy]: https://github.com/qiick-io/externa-core/blob/221296b40eb427bc7e8bc394e2a67c05b2784bef/database/migrations/2026_08_01_000002_create_user_groups_tables.php
[groups]: ../database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php
[principals]: ../database/migrations/principals/2026_11_24_100000_create_principals_table.php
[design]: resource-grants.md#externa-1x-expansion-and-rollback-rehearsal
