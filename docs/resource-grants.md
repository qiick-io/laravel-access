# Resource grants and perimeter evaluation

Proposed before the Laravel Access release candidate. The [decision record](decisions/2026-12-01-resource-grants-and-perimeter.md) explains the package boundary and compatibility rules.

## Grant storage

The package owns `resource_grants` and its write actions. One row permits one
registered action on one resource type and scope for one subject. An assignment
with several actions writes one row per action in one transaction. Each row is
an independent predicate with its own public ID, validity and revocation.
Different predicates for the same subject, scope and action may coexist.

| Column | Contract |
| --- | --- |
| `id`, `public_id` | Internal bigint primary key and unique lowercase UUIDv7. Only the public ID crosses the package boundary in grant administration, audit references and exports. IDs are never reused. |
| `principal_id`, `user_group_id` | Nullable indexed FKs to `principals.id` and `user_groups.id`. A database constraint requires exactly one. Hard deletes are restricted so erasure and resource grant cleanup handle the rows explicitly. |
| `organisation_id` | Indexed, nullable lowercase UUID. A value identifies exactly one organisation and null identifies only the installation boundary. Use null equality explicitly. Products with an organisations table add an indexed FK and restrict deletion. |
| `resource_type`, `action`, `scope_kind` | Required case-exact strings, at most 96 ASCII bytes, with stable, registered names scoped to the product. An action permits only itself. Scope kinds describe registered containment, including exact scope or descendants where supported. |
| `scope_public_id` | Lowercase UUID of the scope target. Null is reserved for the explicit `boundary` kind, which is limited by the registered resource type and the exact organisation or installation boundary. All other kinds require an ID. |
| `schema_version`, `constraints` | Required unsigned small integer, starting at 1, and required JSON object. The version selects the envelope decoder. The object contains registered, versioned predicate fields. An empty object represents an explicitly unrestricted predicate within the row's action and scope. No database default supplies it. |
| `starts_at`, `expires_at`, `revoked_at` | Nullable UTC `dateTime` values. At each evaluation instant, the start is inclusive and the expiry is exclusive. Null start or expiry is unbounded on that end. A revoked row stops granting access immediately when its revocation commits. A finite end must be later than a finite start. |
| `created_by` | Nullable indexed FK to the configured users table with delete restricted. System provisioning records null. Erasure explicitly clears creator attribution on surviving rows. |
| `created_at`, `updated_at` | UTC `dateTime`. Follow the existing Access migrations' datetime conventions, including support past January 2038. |

Use the package default database connection for grants, principals, groups and
the product's SQL candidate relation. Index the active lookup prefixes
`(principal_id, organisation_id, resource_type, action)` and
`(user_group_id, organisation_id, resource_type, action)`, scopes by
`(organisation_id, resource_type, scope_kind, scope_public_id)`, and
expiry for maintenance. Index each FK and keep index names within 63
characters. Products without public UUIDs for scope targets provision stable
UUIDs or a persisted one-to-one mapping in their own database during adoption.
Scope targets must exist in the exact boundary, and IDs stay retired after
deletion. Moving a target to another boundary invalidates its old grants.
The package validates same-boundary subjects and scopes at write time and
checks them again at evaluation time.

Use variable-length, case-sensitive, NO PAD comparison wherever an
authorization identifier is textual. Use the same comparison on resource
columns used by a registered constraint. The engine mapping is MySQL
`utf8mb4_0900_bin`, MariaDB `utf8mb4_nopad_bin`, PostgreSQL `C` on
text, and SQLite `BINARY`. Prefix matching uses exact comparison of the
path segment or its slash-terminated prefix on every engine. The
implementation must test prefix behavior independently of equality
collation. [MySQL manual](https://dev.mysql.com/doc/refman/8.4/en/charset-binary-collations.html),
[MariaDB collation metadata](https://mariadb.com/docs/server/reference/system-tables/information-schema/information-schema-tables/information-schema-collations-table),
[PostgreSQL collation support](https://www.postgresql.org/docs/17/collation.html),
[SQLite collating sequences](https://sqlite.org/datatype3.html#collating_sequences).

Grant predicates, subject and scope are immutable. Changes to any
authorization field replace the old row and revoke it in the same
transaction. The mutation path serializes edits to a row and rejects a
stale replacement. The grant's effective state can only move to revoked,
expired or removed. Authorize grant administration through an explicit
management policy and a fresh perimeter check for the assignment being
delegated. Delegation needs a provable subset across scope, actions,
constraints and validity. When the registry cannot prove containment,
refuse delegation. Product provisioning uses a protected, explicitly
privileged administrative action with the same validation and audit.

Enable the feature explicitly on the package principal and group schemas,
including compatible product-owned copies. Validate the configured registry
and required schema at boot. Feature-off behavior follows F3. Products own
resource FKs and lifecycle. Expired and revoked grant history follows a
documented product retention period and the F9 chunked prune contract.

## Typed constraints

A grant envelope in schema version 1 could contain the following object.

```json
{
  "instituta.visibility": {"version": 1, "values": ["public", "internal"]},
  "instituta.areas": {"version": 1, "values": ["support", "policy"]},
  "instituta.path-prefixes": {"version": 1, "values": ["docs/handbook"]},
  "instituta.products": {"version": 1, "values": ["2c60e431-bbde-4e06-9ca8-b1f2de289353"]}
}
```

Each resource type registers its actions, candidate relation, canonical record
key, boundary and scope kinds. It declares the allowed constraint kinds for
each action and the row attributes or relations available to those kinds.
Each constraint kind registers a stable name and payload version, a strict
schema and decoder to an immutable typed value, and a compiler from that value
to a scoped, parameter-bound SQL predicate. A kind may expose containment
for delegation and must declare its data classification for export and
erasure. The package owns clause grouping, tenant and subject guards, and
composition. Product compilers describe row facts and relations through a
restricted condition builder with allowlisted identifiers and bound values.
The evaluator applies their predicates within an AND-constrained arm. The
extension surface accepts neither executable data nor a product authorization
callback. Compilers run within the database query; they never inspect result
rows in PHP. Scoped relation checks, such as project-group membership or a
typed collection attribute, compile to correlated `EXISTS`.
The condition builder supports typed comparisons, exact prefixes, grouped
AND/OR, null tests and correlated existence over registered relations.
An extension can compose those operations without changing the grant schema.

The envelope is an object keyed by distinct registered names. Present values
must decode strictly to the registered shape. Validate names, duplicate keys,
types, sizes, UTF-8, supported operators, and semantic limits at ingress.
The registry defines product-specific canonicalisation, including precise
missing-attribute and null behavior. Missing or null row attributes fail a
positive test unless a registered operator explicitly tests for that state.
For paths, store canonical repository-relative segments without dot segments,
leading or trailing separators, or ambiguous separators. Match the exact
path or descendants at a slash boundary. Preserve case and literal wildcard
characters. Product UUID lists match canonical product IDs. If a parent
layer contributes inherited data, the resource adapter must prove in SQL
that the row applies to the target product.

**An empty constraint list means no limit on that field.** An omitted optional
field has the same effect. A malformed null, malformed empty object, or
unsupported field or version never becomes an empty list. Invalid stored
grants contribute no allow arm and produce a sanitised configuration signal.
An invalid credential ceiling, query scope or required resource adapter
fails closed for the evaluation. A disjoint intersection yields false,
distinct from an empty list. The set of grants being empty also yields false.
The action is required, so the empty-list rule cannot authorize an action.
Boundary-wide scope, an empty constraint object and any empty list that
widens a grant must be intentional in the trusted write path.

Grant payloads contain authorization values, such as enum members, dedicated
resource IDs and registered canonical prefixes. Exclude secrets, query text,
content and arbitrary personal identifiers. An extension that needs sensitive
attributes compares stable product-owned references or typed, privacy-reviewed
values. Its export and erasure classification is part of registration.

## One evaluator

For each action and SQL candidate row, evaluate the following expression.

```text
base       = live resource in the exact requested boundary
actor      = OR(each eligible direct or group grant for the actor)
owner      = OR(each eligible direct or group grant for the live human owner)
effective  = base AND requested scope AND actor
             AND applicable owner ceiling AND applicable credential ceiling
```

One grant arm tests the subject, boundary, active window, resource type,
action, scope and **all** its fields together. OR complete arms and never
union individual fields or select a maximum across grants. A security
fixture grants `support` with unrestricted paths, and grants unrestricted
areas under `docs/handbook`. A `policy` row under `docs/internal` is
denied. A row matching multiple arms appears once. No matching arm denies
even a coarse role holder or super-admin.

Resolve the actor from the verified Access context. Check the principal's
activity, the exact tenant or installation boundary, and current group
membership of its human user. Use the same Access group rules as effective
roles, including member model, configured connection, live group and the
inclusive-start and exclusive-expiry window. A service or agent principal
without a linked user gets no group membership through its owner. Group and
principal type eligibility are explicit. Instance groups only contribute
on the installation boundary. A cross-organisation administrator needs an
explicit principal and grants for each tenant. A cross-tenant surface
combines separately authorized tenant relations in SQL before sorting or
pagination.

On delegated key or OAuth use, resolve and validate the active same-boundary
owner chain and apply the nearest human owner's current grant predicate.
An owned credential with no separate actor principal uses its verified
human principal. A separate service or agent needs its own grants as well
as the human ceiling. A missing, unusable or mismatched owner for a
delegated credential denies. Its credential ceiling is required and comes
from the verified authentication adapter, through the same typed
scope/action/constraint model. It may intersect a typed credential limit
with complete grants of an approved ceiling principal in that boundary.
The evaluator applies the same live grant checks to that profile. A ceiling
principal is provisioned for credential restriction only and cannot act as
an authenticated principal. Credential permissions and scopes only narrow.
Existing credential packages continue to own scope parsing, verification and
revocation. A product can explicitly provision a non-delegated system or
public principal and grant it access at approved entry points in its exact
boundary. Only the server can select these principals. A non-delegated
ingest token uses an explicitly classified service principal and action,
with credential limits still applied. Unknown actors deny.

The caller supplies an explicit request scope from validated input or a
deliberately selected `boundary` scope. Request scope is applied even when
the actor or key has a broader scope. Resource policy and operation
prerequisites, such as a coarse Spatie ability, can narrow a decision. A
passed coarse permission check never confers a resource grant.

### Package entry points

- `PerimeterEvaluatorService::constraintFor(PerimeterRequestData)` returns
  an immutable `PerimeterConstraintData` for one action, boundary, candidate
  relation and verified actor context. It composes a SQL candidate relation
  through a mandatory semijoin on the registered record key and boundary
  (or a correctly correlated `EXISTS`), with parameter bindings. A denied
  plan produces an empty relation. Consumer search filters compose outside
  the authorized relation, so a caller's OR cannot escape the perimeter.
- `PerimeterEvaluatorService::allows(PerimeterRequestData, ResourceIdentityData)`
  tests existence in that same authorized SQL relation for the exact
  record. Read or route-bind a record through the constrained query to
  avoid fetch-then-check gaps. For a state-changing operation, constrain the
  target read and write in the same transaction, with locking or an atomic
  conditional write. Creates check the authorized parent and proposed
  attributes before insert. Moves and edits check the existing target and
  the proposed destination or attributes under the relevant actions. For
  prospective attributes, supply a registered one-row SQL candidate relation
  with bound values and evaluate the same predicates in the write transaction.
- Products run the same relation before text or vector scoring, ranking,
  top-k, counts, facets, aggregation, offset or cursor pagination, snippets,
  graph expansion and export. Each independently visible joined relation,
  such as a citation or a field, receives its own constraint before use.
  Matching and ranking must depend only on eligible candidates. For example,
  a shared SQLite FTS5 index's default BM25 uses corpus-level statistics,
  even when the final rows are filtered. A product needs a ranking method
  with authorized-only statistics or corpus-independent scores. Approximate
  retrieval must demonstrate the same isolation, including candidate loss
  due to a global top-k budget. [SQLite FTS5 ranking](https://www.sqlite.org/fts5.html#the_bm25_function).

Bound the size and depth of one predicate at validation. Prove supported
grant cardinalities against the full database matrix, including ceiling and
owner intersections. Use set-based SQL and reuse the candidate relation
throughout a read. If a valid plan exceeds an engine limit, stop the
operation with a sanitised error. A partial set of grant arms is an
incorrect authorization result.

### Freshness and caching

Cache only validated decoders and compiled predicate fragments in an execution
scope, partitioned by verified principal, boundary, registry version and
immutable grant public ID. The owner has a separate principal partition.
Never cache authorization outcomes, rows, or membership/owner decisions
between queries.
Read eligible grant descriptors fresh for each operation. Each compiled arm
is guarded in the candidate SQL by the same live stored grant public ID, subject,
boundary, action, validity and active membership. Guard principal activity
and ownership in the same statement. A concurrent revocation between
compilation and SQL therefore contributes no matches once committed and
visible to the statement. A concurrently created grant can first appear on
the next evaluation. Replacement grants always have a new ID.

Clear affected request-local entries on grant, group or membership mutations,
including on rollback if uncommitted state was visible to compilation.
Membership and group changes invalidate the affected principal and owner
partitions, or the whole execution-local cache when the affected set is
unknown. Other workers authorize from fresh primary reads and live SQL
guards. Do not retain evaluated plans across requests, queue jobs, pages or
exports. Check all windows against one trusted UTC instant per execution.
Use primary reads and a fresh database snapshot for authorization. Long-lived
snapshots and lagging replicas cannot authorize current access. An operation
already executing against an authorized snapshot can finish that database
statement. The next statement re-evaluates access. If the credential lives
on the same connection, guard its activity and the verified ceiling
version in that statement. Revalidate credentials stored elsewhere on each
operation with their issuer's revocation guarantees.

Bind any opaque cursor, cache validator or artifact to the actor, credential,
action and request scope, and re-evaluate access on use. Queued and streamed
exports re-evaluate per batch and use private storage. Before download, check
the current authorization of the exact artifact contents or rebuild it from
the fresh authorized relation. Long-lived direct object links cannot
substitute for a perimeter check.

## Audit, export and erasure

Emit `ResourceGrantCreatedEvent` and `ResourceGrantRevokedEvent` after
commit, including both events for replacement. Events carry grant public
ID, boundary, registered resource type and action, outcome, and a bounded
reason code. Products attach request or administrative correlation using
their audit infrastructure. Record grant administration denials and a
resource decision summary at the surface boundary where audit policy
requires it. A list decision emits one summary. Keep grant predicates,
query text, content, sensitive paths,
human identifiers and credential material out of generic events and logs.
Routine expiry becomes effective in SQL without an audit event. Explicit
revocation and pruning have separate structured audit records. Consumers
that require durable security evidence persist it in their audit store
within the transaction. An after-commit event alone cannot guarantee
durable delivery.

Extend the existing `AccessExporter` and `AccessEraser` together under F37
and the fleet erasure contract. Both cover personal roles in
`resource_grants` on the package connection, with the same scope filtering
and identification via stored user and verified owned-principal links.
The read-only exporter returns JSON-encodable observed records with public
IDs and RFC 3339 UTC dates. Export direct grants on principals linked to or
owned by the subject in that boundary, subject to suppression of third-party
data under the existing exporter contract. A grant the person merely
created for another subject exports an attribution reference only. Group
grants are shared policy. The existing membership export explains the
person's relationship to groups without exporting entire group policy or
other members. Products register stores, purposes, recipients, fields,
retention and any sub-processors in their privacy and processing records.

Erasure removes direct grants on the subject and affected owned principals
in the selected boundary before unlinking the principals. Preserve unrelated
grants and clear their `created_by` when it names the person. Membership
erasure removes access through surviving group grants. Scrub or remove any
registered subject-bearing constraint data according to its declared
retention and third-party handling. A scrub deletes the original payload.
Provision an anonymised replacement only when its rights are provably the
same or narrower. Use one transaction, explicit writes and
idempotent, organisation-scoped identification. Dry runs write, invalidate
and emit nothing. Reports are counts only and erasure emits only the existing
sanitised subject-erased event after commit. Product orchestrators retain
their existing ordering, including audit erasure. Apply the same retention
and privacy rules to temporary exports.

## Fleet conformance kit

Ship a reusable Pest runner under `Qiick\Access\Testing`. A product's
`tests/Conformance` suite supplies factories and surface adapters against
an independent inventory of resource/action entry points. Generate the
inventory from production route, tool, export and command registrations
where possible. Require explicit entries for surfaces that cannot be
discovered from those registries, including derived listings. Each adapter
invokes the product's normal authenticated entry point and exposes the observable public IDs and
metadata for assertions. Use the actual SQL drivers, fake outbound
dependencies, and public response extractors the runner can verify against
the raw response or artifact. Assert independently enumerated fixture
expectations. Comparing surfaces with each other alone could pass when
every surface leaks the same data. The runner fails when an implemented
surface lacks an adapter or when a required case is skipped.

| Cases every applicable surface must cover | Assertions |
| --- | --- |
| Direct and group grants with overlapping and disjoint clauses | Both valid arms are present without duplicates. Fixture rows combining the visibility, area, path, product or action of different arms never appear. |
| No grant, wrong action, missing actor, cross-tenant IDs, mismatched installation scope, and requested sibling product | Empty authorized relation. A denied direct lookup is indistinguishable from a missing row at the surface's normal boundary. |
| Scheduled and expired grants/memberships, removed members, deleted groups, and deactivated principal or owner | Exact start and expiry boundaries. Revocation or replacement affects the next read, including a warm caller, retained plan and a second worker. No cached result crosses principals, credentials or scopes. |
| Narrow credential and live owner, and an actor with a separate principal | Each can independently deny. Removing a human owner's rights affects the next token use. Credential and request scopes still narrow a super-admin owner. |
| Empty lists, disjoint intersections, unsupported payload versions and malformed fields | Empty list leaves its own field open. Disjoint or invalid inputs never widen access. Exact comparison preserves case, trailing spaces and path separators. Include names with literal wildcard characters. |
| Adversarial ordering and varied hidden corpus | Add, remove and reorder denied rows, including would-be top hits. Authorized row order, scores, totals, facets, cursor behavior and snippets remain unchanged. Exercise UI index, search, API, MCP and actual export contents, plus any CLI list or other shipped surface. |
| Direct-record and derived results | Same evaluator and expected decisions for direct reads, relationship expansion, citation/suggestion paths and counts. Exercise exports after revocation and check temporary artifacts. |

The package also proves SQL and single-record parity, malformed stored input,
strict query composition and privacy behavior on disposable SQLite, MySQL,
MariaDB and PostgreSQL test databases. Each product runs the kit on every
database/search driver combination it supports for the relevant surface.
Prove the kit catches omitted perimeter guards, flattened grant arms,
post-pagination filters and stale access by deliberate mutations in tests.
The product owns coverage of new surfaces and must wire them before release.

## Shared groups and principal lifecycle

All four products adopt the package group schema and extend the same base
`Qiick\Access\Groups\UserGroup` and `UserGroupPolicy`. The base Eloquent
model owns UUIDv7 generation, public route identity, soft deletes, casts and
the role and membership relationships using the configured user and role
models. A product subclass registers its model and policy through its normal
Laravel bindings and adds its own relationships, such as project groups.
Group listing queries and record policies use the same live boundary rules.
The model returns group data. The package's write actions enforce group
lifecycle and authorization invariants.

The base policy uses the existing effective permission resolver and guarded
super-admin write path. Product subclasses map their coarse permission enum
and may provide additional restrictive checks. Shared policy methods own
the required boundary, `is_instance` and C30 checks. A product override
cannot bypass them on a protected operation. Administering a protected
instance group requires verified instance super-admin authority under the
existing guard. A tenant role cannot do so, and a tenant boundary cannot
expose another tenant's group. The mutation transaction rechecks the
invariant under the package's existing locks for group creation,
membership and role assignment, deletion, restoration and hard deletion.
Hard deletion explicitly revokes and removes dependent resource grants
before the group FK can be removed. Restoring a group causes fresh
evaluation, including grant and membership validity. Explicitly revoked
grants stay revoked.

`principals.user_id` remains nullable for non-human principals and erased
links. Its FK is `restrictOnDelete` in every product. Soft deletion uses
the package tombstone path to deactivate and stop access. Hard deletion
goes through the product's resumable erasure orchestrator, with
`AccessEraser` unlinking the principals before the product deletes the
user in the same transaction. The database guard prevents deleting a user
with linked principals even if that deletion bypasses Laravel.

- **Instituta** adopts the package `user_groups` and `principals` schema
  and base policy before the RC. Its pre-stable migration folds out the
  duplicate create definitions. It switches the global group-name key to
  organisation-scoped uniqueness, including active-only reservations, and
  replaces the legacy principal FK's `SET NULL` with `RESTRICT`. Tenants can
  reuse each other's group names without a conflict revealing another group.
  Keep the product organisation FK restricted and use the existing
  configured instance-type rule. Prove tenant isolation and lifecycle on a
  disposable populated rehearsal and a fresh install.
- **Excubia** already uses the package tables. Adopt the base model and
  policy and keep project-group relationships on the product subclass.
  Installation-scoped groups stay valid for the current mono-tenant form.
  They acquire no tenant access if an organisation boundary is added.
- **Signaculum** already uses the package tables for groups and principals.
  `organization_user` is the authoritative membership and role source for
  SSO and tenant grants. A per-organisation principal is the derived
  authorization identity. Membership add, remove and role changes update
  the role-backed grants and principal in the same transaction as the
  source write. Membership-derived grants also check the live source
  membership and applicable role in SQL. An active principal alone then
  cannot preserve membership rights after the source row disappears.
  Platform administration uses separately provisioned per-tenant grants.
  Reconcile mismatches by removing stale access and retaining the
  package's deactivation rules, including the tombstone invariant.
  [Membership removal action](https://github.com/qiick-io/signaculum-core/blob/e8753e71b353c600e146678989362d037393aafa/app/Actions/RemoveOrganizationMemberAction.php).
- **Externa** adopts the base model and policy after expanding its stable
  schema to the frozen package shape. Its current installation boundary
  keeps the existing 1.x global uniqueness during compatibility.

### Externa 1.x rehearsal before the RC

Start from fresh and anonymised populated `v1.5.3` databases on SQLite,
PostgreSQL, MySQL and MariaDB. Fixture cases include active and trashed
groups, direct and group roles, instance super-admin holders, membership
pivots, access rules and live legacy credentials. Use the existing group
IDs and pivot FKs, and disable the package's group create migration via
`access.migrations.groups = false` for installations with the 1.x tables.
Add forward-only product migrations to expand, backfill, and constrain
those tables. [Externa 1.5.3 group migration](https://github.com/qiick-io/externa-core/blob/v1.5.3/database/migrations/2026_08_01_000002_create_user_groups_tables.php).

1. Add `public_id`, backfill stable UUIDv7 values in repeatable batches
   for active and trashed groups, then require a unique non-null ID. Keep
   the legacy binary's group inserts working during expansion. Enable
   required public IDs after all group writers produce them and the
   backfill is verified. Once the constraint is enforced, the rollback
   build must also write public IDs.
2. Expand `user_groups` with the package organisation and instance columns,
   metadata, provider source/ID, generated keys, indexes and NO PAD external
   ID comparisons. Classify protected groups from the legacy super-admin
   role assignment and verify the C30 invariant before switching readers.
   The product-owned migration installs and proves the instance/organisation
   constraint, including SQLite trigger recreation. Keep the 1.x global
   name key during rollback compatibility. It remains safe while Externa is
   mono-tenant and retains deleted names. A release enabling tenants or
   deleted-name reuse removes that legacy restriction only after the
   compatibility window and verification of the scoped keys.
3. Keep existing group IDs, pivot references and historical timestamps.
   Expand membership with UTC `starts_at` and `expires_at`, source and
   grantor FK. Add package principals and access locks, backfill one
   installation principal per eligible human, and prove that direct user
   deletion is refused with a live link. No conversion of 1.x historical
   timestamp columns is necessary for the legacy-compatible schema.
4. Prove the result with `AssertsGroupTablesSchema`,
   `AssertsPrincipalsSchema`, C7/C30/C75 behavior and base model/policy
   checks. Test membership schedules, soft-delete and restore, last
   super-admin protection, case-exact provider IDs, public group
   identities and the rollback-compatible application against the same
   database. Re-run the backfill to verify idempotence. Compare role and
   resource access on populated fixtures before and after the cutover.
   Any requirement that cannot be met through an additive rollout blocks
   the schema freeze until it is resolved.

## Resource grant adoption

| Product and reviewed source | Mapping and cutover checks |
| --- | --- |
| Instituta. [Resolver](https://github.com/qiick-io/instituta-core/blob/4d69ffe4f28071e13f725e886c81aa168f610a95/app/Services/PerimeterResolverService.php), [grant table](https://github.com/qiick-io/instituta-core/blob/4d69ffe4f28071e13f725e886c81aa168f610a95/database/migrations/2026_11_12_220000_create_instituta_tenancy_and_index_tables.php), [group table](https://github.com/qiick-io/instituta-core/blob/4d69ffe4f28071e13f725e886c81aa168f610a95/database/migrations/2026_11_16_211327_create_user_groups_tables.php) | Convert `grants` and the authoritative `user_group_brain_access` rows, retaining each row's scope, role-derived action set, visibility, areas, path prefixes and validity. Represent organisation-wide owner coverage with an explicit organisation-tree scope. Company/product exact scope and inherited layers are explicit registered mappings. Resolve group grants live, omitting the copies the reconciliation action generated. Preserve [Instituta's selected-product search fix](https://github.com/qiick-io/instituta-core/commit/b80b02e2ca969b892ddb867cde0c9dc21cef3633) across search, context, vector candidates and shared layers. Rehearse actor, key and owner parity, expecting narrower results where old axis merging leaked. |
| Excubia. [Project groups](https://github.com/qiick-io/excubia-app/blob/ce8fe6dfa80107c89c52cafa7b0db4709dfbaeb6/database/migrations/2026_11_09_120000_create_project_groups_tables.php), [group assignment](https://github.com/qiick-io/excubia-app/blob/ce8fe6dfa80107c89c52cafa7b0db4709dfbaeb6/database/migrations/2026_11_25_100000_create_user_group_project_group_table.php), [visibility query](https://github.com/qiick-io/excubia-app/blob/ce8fe6dfa80107c89c52cafa7b0db4709dfbaeb6/app/Models/Project.php) | Map each `user_group_project_group` row to group grants on an installation project-group scope. Resolve `project_group_project` live in SQL. Existing allowed project operations keep their coarse abilities and operation guards, including system-project protections. Provision explicit grants for the `everyone` visibility baseline and the admin baseline through managed groups, and use an explicit read-only public principal wherever guests actually see public projects. Honor both membership timestamps. Alert recipients and project-related data follow the same project constraint. Keep push credentials restricted to the registered ingest action. |
| Signaculum. [Membership table](https://github.com/qiick-io/signaculum-core/blob/5553c18fc7ed39f0a1e0668d6b1191fae86cecb4/database/migrations/2026_11_13_110440_create_organization_user_table.php), [organisation policy](https://github.com/qiick-io/signaculum-core/blob/5553c18fc7ed39f0a1e0668d6b1191fae86cecb4/app/Policies/OrganizationPolicy.php) | Project the `organization_user.roles` values to action-specific grants for per-organisation principals or managed groups. Membership grants read. Owner/admin grant the reviewed management actions and owner grants deletion. Explicitly map billing and cross-organisation administrative access for the actions those roles already permit. Project changes in the same transaction as the authoritative membership edit, leaving SSO role claims and last-owner invariants in Signaculum. |
| Externa. [Collection permissions](https://github.com/qiick-io/externa-core/blob/bb3d979066ad37fd60cc3ea38091b006fb4d06e1/database/migrations/2026_08_01_000006_create_collection_permissions_table.php), [rules](https://github.com/qiick-io/externa-core/blob/bb3d979066ad37fd60cc3ea38091b006fb4d06e1/app/Services/Api/CollectionPermissionRulesService.php) | Project each allowed role rule onto the principals with a direct role assignment and the source groups with that role. Keep each assignment independently revocable. Live membership of the source groups preserves disjoint or overlapping windows without merging them. Map `allowed=true` to explicit collection and item action grants with typed item predicates on registered collection fields. `allowed=false` contributes no arm under today's positive OR behavior. Model field access as a registered field-per-item relation with its own action, preserving the item predicate in each field grant. Filter fields before hydration or search and validate writes on the target fields. The verified role-bound key selects a ceiling principal provisioned from the same role rules. Its live grants and key scopes intersect the human owner's current grants. Explicitly model the Spatie-only, super-admin and public baselines. Legacy ownerless keys and field or filter combinations without a safe mapping require a compatibility decision before activating the new path. |

Where products project role or membership state, product writes and grant or
membership changes commit together. Products own the mapping from each
authoritative source row to all provisioned grant IDs, including credential
ceilings, so they can revoke one assignment without affecting another.
Effective windows from source memberships must survive in the live membership
relations. Pending source changes or asynchronous reconciliation cannot keep
permissions alive. Verify populated legacy data with per-action and per-surface parity and report
intentional differences before switching the reads. The new perimeter is
authoritative after cutover, with legacy data retained only during the
approved rollback window and never combined as a second allow path.

The reference to path B in the 2026-12-01 access-grants analysis and
decisions 1 and 2 in the 2026-12-01 Instituta AI-first synthesis informed
this proposal. The product mappings above are based on the cited source
revisions. Laravel's query builder supplies bound predicates and grouped
conditions in both supported majors. [Laravel 12 Query Builder](https://laravel.com/docs/12.x/queries),
[Laravel 13 Query Builder](https://laravel.com/docs/13.x/queries).
