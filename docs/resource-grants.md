# Resource grants and perimeter evaluation

Proposed before the Laravel Access release candidate. The [decision record](decisions/2026-12-01-resource-grants-and-perimeter.md) explains the compatibility boundaries and maps the review findings.

## Storage and provenance

Laravel Access owns the grant tables, typed write path and evaluator. One
`resource_grants` row is one complete allow predicate for one resource
type, scope, subject and action reference. A reference can name an action
or a bundle, so adding a product action does not require copying grants.
Multiple complete grants for the same subject and scope can coexist.

| Column | Contract |
| --- | --- |
| `id`, `public_id` | Internal bigint primary key and unique lowercase UUIDv7. Use public IDs in grant administration and audit references. Never recycle them. |
| `subject_kind`, `principal_id`, `user_group_id`, `role_id`, `audience` | The kind is `principal`, `group`, `role` or `audience`. A database CHECK requires only the corresponding reference to be present. The first three references are indexed FKs to the package principals, groups and configured Spatie roles tables, with hard deletes restricted. Audience is a registered name with no FK. |
| `organisation_id` | Indexed lowercase UUID FK on the product connection where organisations are present. Null means installation only. Validate exact boundary and restrict deletion. Group/principal references must belong to that boundary. A role is valid only in the registered guard/team context. |
| `resource_type`, `scope_kind`, `scope_public_id` | Stable registered type and scope kind. An immutable public UUID identifies the scope target. Null is reserved for the explicit `boundary` scope kind. `access.owner-equivalent` is a reserved credential-only type. Reject scopes and relations outside the boundary. Products own scope lifecycles and add stable UUIDs or a one-to-one mapping for legacy identifiers. |
| `action_kind`, `action_key`, `action_version` | `single` or `bundle`, registered key and contract version. A single resolves to one action. A bundle resolves to a reviewed set of actions in the activated registry. |
| `effect` | Required case-exact string of up to 96 characters with no implicit default. `GrantEffectEnum` defines `allow` and `deny`. The 1.0 write API accepts only `allow`. A 1.0 reader that encounters an eligible effect other than `allow` fails closed for the evaluation. |
| `schema_version`, `constraints` | Required envelope version, initially 1, and required strict JSON object. The decoded object is canonical. Empty object means no optional restrictions on an otherwise valid grant. There is no database default for its content. |
| `starts_at`, `expires_at`, `revoked_at` | UTC `dateTime`. Starts are inclusive, expiries exclusive, with null meaning unbounded at that end. End must be after start when both exist. A committed revocation immediately removes the arm from a fresh statement. |
| `source`, `source_public_id`, `source_slot`, `source_revision` | Registered provenance name, stable source UUID, deterministic clause slot within that source, and immutable source revision. Trace-only manual grants use `manual` with the last three fields null. A source-derived revision requires all three. Index `(source, source_public_id)` and uniquely index the source, UUID, slot and revision. |
| `created_by`, `revoked_by`, `revocation_reason` | Nullable indexed FKs to configured users with delete restricted, plus a bounded registered reason code. System operations use null actors. Erasure clears both references on surviving rows. |
| `metadata`, `created_at`, `updated_at` | Optional JSON metadata for approved operational labels. It has no authorization meaning and obeys the same privacy policy. UTC `dateTime` values record creation and revision of administrative state. |

[Stored formats](stored-formats.md) defines the canonical constraint bytes,
predicate digest and epoch key encodings.

Authorizing fields and normalized terms are immutable. Changes create a new
grant and revoke the old grant atomically. Hold the source lock for
source-driven writes. Register each source as live or trace-only.
Live sources supply a typed, indexed liveness relation keyed by source UUID,
slot, revision and boundary. The evaluator adds an AND condition to the
complete grant, including actor/owner correlation when the source carries
membership identity. A missing, inactive or changed source immediately
removes eligibility. Trace-only sources document historical imports and
remain valid after the legacy table is archived. Registry errors fail
closed. The package's `resource_grant_source_slots` records the highest
applied revision under a unique `(source, source_public_id, source_slot)`
key for both kinds of source. Revisions advance monotonically under that
slot lock and a replay never recreates a revoked or pruned assignment.
Retain the high-water mark until the source identity is permanently
retired and cannot be replayed. It stores no subject or predicate data.
Delete/revoke by the provenance index, never by scanning payload JSON.
Products must give otherwise unidentifiable legacy source rows stable
public IDs before importing.

Apply case-exact, variable-length, NO PAD comparison to all authorization
identifiers in SQL. Names use registered ASCII keys of at most 96 bytes.
Use MySQL `utf8mb4_0900_bin`, MariaDB `utf8mb4_nopad_bin`, PostgreSQL `C`
on text, and SQLite `BINARY`. Text values preserve case and trailing spaces.
Scope and resource path lookups additionally use segment boundaries, with
literal wildcard characters and no collation-dependent pattern matching.
Use indexes of at most 63 characters and index every FK.
[MySQL](https://dev.mysql.com/doc/refman/8.4/en/charset-binary-collations.html),
[MariaDB](https://mariadb.com/docs/server/reference/system-tables/information-schema/information-schema-tables/information-schema-collations-table),
[PostgreSQL](https://www.postgresql.org/docs/17/collation.html),
[SQLite](https://sqlite.org/datatype3.html#collating_sequences).

### Indexed predicate terms

Keep both the canonical JSON and an indexed SQL representation.
`resource_grant_terms` is written or deleted in the same transaction as
its grant. It has an indexed grant FK, branch and requirement numbers,
constraint name and version, operator, value position and typed operand
columns (`value_text`, `value_uuid`, `value_integer`, `value_decimal`,
`value_boolean` and `value_datetime`). Tag the operand type to distinguish
a missing operand, JSON null and typed values. Store grouping, mode and
constant outcomes explicitly, including an unsatisfiable empty allowlist.
The branch, requirement and position keys preserve the grouping when
normalizing a bounded predicate. Size limits apply to the normalized
shape as well as the original input.
Use a composite key on `(grant_id, branch, requirement, position)` and
lookup indexes starting with `(constraint_name, constraint_version,
operator, value_text/value_uuid)` for selective string and UUID joins.
The package validates shape and cardinality, writes both forms together,
and has a conformance check for parity. A missing or mismatched term set
fails closed. Store counts and an authorization payload/term digest on
the grant to validate the write, verification and repair paths. Direct writes
to grant and term tables are reserved to the package. Repairs verify the
canonical envelope and publish only a consistent pair.

Resource adapters register a candidate relation, stable record identity,
scope and field sub-resources, and SQL attribute or relation descriptors.
Every correlated relation declares its boundary column or a mandatory FK
path that proves boundary ownership. The package injects those equalities
and validates the descriptor at boot. An uncovered relation cannot be used
as a match or source guard. Use indexed closure/applicability tables or
materialized paths for containment and prefix joins. A recursive walk per
candidate is outside the SQL contract.

### Typed constraints and registry changes

A v1 Instituta predicate can use the following envelope.

```json
{
  "instituta.visibility": {"version": 1, "operator": "at_most", "level": "internal"},
  "instituta.areas": {"version": 1, "mode": "allowlist", "values": ["support", "policy"]},
  "instituta.path-prefixes": {"version": 1, "mode": "allowlist", "values": ["docs/handbook"]}
}
```

Each kind registers a stable name and payload version, a strict decoder to
an immutable typed value, allowed types and actions, a compiler from term
relations to parameter-bound comparisons, containment rules when delegation
needs them, and export/erasure classification. Reject duplicate keys,
unknown kinds or versions, invalid encodings, mismatched operand types and
oversized structures at write time. Unknown or invalid stored clauses
contribute no allow arm and emit a sanitized signal. Invalid actor,
credential, boundary or required adapter denies the entire evaluation.

An omitted optional field is the canonical unrestricted form. The write
API requires explicit `mode: any` or equivalent trusted provisioning
intent to clear a restriction and normalizes it to omission. A typed
`mode: allowlist` with an empty `values` list matches nothing. Bare arrays,
implicit nulls and an empty untagged object are invalid. The empty grant
set and disjoint intersections match nothing. Preserve the legacy
Instituta meaning of a valid empty area/path list when importing it as
explicitly unrestricted. No raw `[]` is valid in a stored v1 envelope.

Compilers support typed comparisons, exact prefixes, set membership and
its negation, grouped AND/OR/NOT, null and missing tests, and correlated
existence. Define operators as two-valued predicates before applying NOT.
For Externa `not_equals`, invert the existing two-valued equality. A
missing or null value equals null and the empty string under that legacy
version and differs from nonempty strings. Preserve its documented
Boolean and scalar coercions, including type distinctions where they
affect the legacy result. Compare typed `"10"` and `10` in the
fixtures. Externa's legacy equality treats them alike, while the
generic typed equality does not. `empty` and `not_empty` use the
registered attribute's missing, null and empty-value rules. Verify those
rules against the existing comparator and product field data types on all
four engines. A guarded relation's absence is not evidence for a
cross-boundary negative match. Version 1.0 evaluates positive grants
only. The reserved `deny` effect has no enabled write path in 1.0.
The [decision record](decisions/2026-12-01-resource-grants-and-perimeter.md#reserved-deny-effect)
defines its future precedence and rollout.

Bundles resolve by `(action_key, action_version)` against a single active,
versioned registry manifest. Ordinal constraints store a named bound,
not all levels it currently contains. `at_most` and `at_least` resolve
against a registered order and deny unknown levels. Inserting a level
between existing levels has the ordinary ordering effect on existing
bounds. A new action inside an existing bundle has the bundle's intended
effect on existing grants. Preserve the stored reference's meaning and
review either availability change as a policy change. Deploy compatible
readers, then atomically activate a recorded registry revision after
checking its affected actors, owners and credential scopes. Privileged
approval and enrollment audit are required for an expansion. A node
without the activated registry denies the affected evaluation. Old
payload versions stay readable. Reinterpreting an existing operator
requires a new version.


## Perimeter contract

For one requested action and exact boundary, a resource row is authorized
when the live candidate and requested scope match, at least one complete
actor grant matches, and every applicable ceiling independently matches.
The human owner and the credential each contribute their own authorized
relation. An owner match cannot provide an actor grant. A scope, action,
subject, source, validity and every predicate in an arm travel together.
Intersect the lane relations by record key and boundary. Never union fields
or take the widest value across grants. Empty authorization denies. A
`support`-only grant with any path plus a grant for any area under
`docs/handbook` never allows a `policy` row under `docs/internal`.

### Live subjects, tenant boundary and credentials

- Resolve the verified principal and the current user/activity status from
  the primary. Resolve groups through active inclusive-start/exclusive-end
  memberships and live groups on the configured member model and connection.
  Owned non-human subjects cannot borrow the owner's group memberships.
- Resolve role subjects through live direct Spatie assignments and roles of
  active groups, with the same guard, teams, model, timing and C30 rules as
  `EffectivePermissionResolver`. The package checks those rules in SQL.
  A role assignment establishes membership in a grant audience. An
  effective Spatie role or coarse permission alone creates no allow arm.
  At explicitly registered public entry points the authentication adapter
  can resolve the server-managed public role for the verified anonymous
  principal in that boundary. Other principals gain no ambient role.
- An audience is a registered, versioned eligibility relation over verified
  actor facts and current membership. Examples are authenticated in the
  same organisation, a server-classified anonymous actor, and a live
  platform administrator. An audience is never selectable by the client.
  Name changes, enrollment rules and policy expansions follow the same
  registry-activation procedure as bundles. The grant row supplies all
  authority, including for platform and super-admin audiences.
- Tenant-capable types require an explicit verified organisation UUID in
  the actor and request context. A missing tenant is a denial. Explicitly
  installation-scoped types require the installation context and have no
  tenant resource rows. A null organisation never matches a tenant resource.
  Cross-tenant listings resolve a verified principal per tenant and combine
  the evaluated tenant relations in SQL before scoring, counting or paging.
  New installations of all four products use real organisation UUIDs,
  including a default organisation for Excubia and Externa, with Spatie
  teams enabled at adoption. Null remains reserved for reviewed
  installation-wide operations. Bootstrap tenant principals and platform
  policy grants atomically when provisioning the tenant.
- Principal types declare ownership independently of a nullable FK.
  `agent` and delegated service types require an active, valid same-boundary
  owner chain terminating at a live human. Non-delegated system and public
  types are explicitly registered, and ceiling principals cannot act as
  subjects of authentication. Deny a missing, inactive, mismatched or
  invalid owner for all owner-required principals, including outside token
  use. Change `principals.owner_principal_id` to `restrictOnDelete` before
  freeze, and keep it nullable only for valid roots. A hard deletion must
  explicitly revoke dependents and preserve owner tombstones or remove
  dependents first. Erasure never converts a delegated principal into a
  standalone principal.
- Beyond coarse OAuth/API scopes, every persistent resource ceiling is
  stored as ordinary grants on a dedicated `ceiling` principal. The
  credential row or durable OAuth grant record stores a required
  `ceiling_principal_id` FK with delete restricted where both are local.
  OAuth access and refresh tokens bind to that durable grant and cannot
  override the pointer. External token verification resolves a trusted local
  profile binding. The package registry reserves the `ceiling` type from
  authentication, delegation and owner-chain use. A grant on that type is
  evaluated only in the credential lane. An empty or missing profile
  denies.
- An explicitly issued owner-equivalent profile has one reserved
  `access.owner-equivalent` arm and no other live or scheduled arm.
  Its action is the reserved `access.follow-owner` reference, its
  scope is `boundary`, and its envelope is empty. The ceiling
  principal's owner link must match the credential's verified human
  owner. Rebinding it requires new approval. While the arm is live
  in the exact requested boundary, the credential follows the live
  owner lane. The actor grants, verified coarse
  credential scopes, requested scope and all other guards still apply.
  It covers registered types enabled later under reviewed registry
  activation when the owner and credential scopes allow them. No
  backfill is required. Enumerated profiles remain limited to their
  grants. Only explicit owner-approved issuance or the protected
  provisioning action can issue this mode. No registry wildcard or
  default owner-equivalence applies to ordinary grants, role-bound
  credentials, or non-delegated services.
- A credential profile may use the registered `access.role-binding` term
  referencing an allowlist of stable Spatie role public IDs. It intersects that
  profile's grant with complete live grants assigned to the selected roles,
  so role-policy edits take effect on the next statement without role ACL
  duplication. Only a ceiling grant can use the term. It cannot recurse,
  confer a role on the actor, or replace the live human owner ceiling.
  Externa's role-bound credential registration requires the binding on
  every profile arm. A missing, cross-tenant or retired role denies.
  An owner who lacks access still denies even when the approved role
  profile allows. Authentication packages keep only coarse scope parsing,
  issuance and revocation. Products store no parallel resource filters on
  token or key rows. A public principal or classified ingest service can
  act only at its explicitly approved routes and actions.

### Credential package release order

Before their first stable 1.x tags, `qiick/laravel-api-keys` ships the
ceiling FK contract for the configured durable key store, and
`qiick/laravel-mcp-oauth` ships it for the durable OAuth grant and
its Passport adapter. A package that uses a product-owned table provides
the migration contract and a conformance probe. The integrating product
installs the restrictive FK on that record, or in a package-owned
one-to-one extension table keyed by its stable credential/grant ID.
OAuth access and refresh issuance and rotation preserve the same
binding. Conformance verifies FK enforcement, refusal of missing or
wrong-boundary bindings, and refresh after profile or owner revocation.
Access provides the principal schema first wherever a package has a
release dependency on it (F13). Product cutover waits for all required
bindings. Existing tagged migrations remain frozen. In particular,
laravel-api-keys already has stable 0.x releases, so installations
extend them through forward-only migrations.

### Evaluation and performance

Use an indexed relation of applicable grants rather than an OR of literal
SQL arms. Independently resolve direct, group, role and audience subject
matches through indexed joins and combine them with UNION ALL or the
driver's equivalent. Join the action-reference lookup and live scope
closure, source and validity relations. For the remaining guards, group
grants by registered compiler shape (resource type, scope kind and
constraint/operand kinds). A shape evaluates term values from SQL rows.
Within each grant, find a Boolean branch for which every requirement
matches via joins or anti-joins over keyed terms. Across grants,
semijoin the resulting candidate keys. Each grant, branch and requirement
stays correlated to its own ID and boundary. A grant with no optional
terms can match. A partially materialized term set never matches.
Compiler dispatch can vary with registered shapes, never with the number
of grants, users or term values. The SQL has no per-grant literals, binds,
or reparsing of stored JSON and does not recurse through candidate
hierarchies. Terms are queried in the same statement as live eligibility.
The owner-equivalent credential lane checks its reserved arm by
profile and boundary in that statement and uses the authorized owner
relation directly. It never expands that arm into rows per type.

Index the four per-subject lookup lanes by boundary, resource type,
subject reference and action reference, then by live/revocation state
and applicable validity. Use live-row partial indexes on PostgreSQL and
SQLite and a leading equality prefix plus indexed generated live flag
where appropriate on MySQL and MariaDB. Index scope, term, source and
membership join keys and expiry for pruning. Validity still compares both
window endpoints using one trusted UTC instant per statement. Validate
the actual plans against realistic selectivity with and without expired
rows. Avoid a candidate-table sweep for selective checks.

Before RC, gate on 1,000 effective grants per actor/action, 1 million
resource rows, at least 100 groups, overlapping roles, a live owner and
credential intersection, and the same workload with denied rows and
expired grants. Prove this fixture on SQLite, MySQL, MariaDB and PostgreSQL.
Capture EXPLAIN plans and require indexed lookups for selective
authorization, SQL size and bind counts bounded by registered shapes, and
no full resource scan outside the declared candidate relation. Set the
reference test budget to p95 at most one second for a selective
single-record lookup and first page of 50 over 30 warmed runs on the
recorded reference CI runner. A broad scan that returns an entire
authorized corpus is measured against the corresponding unfiltered
candidate scan and reported separately. Operational limits or plan
failures surface a sanitized error with no truncated allow set and no
fallback to authorization-result caches.
[PostgreSQL partial indexes](https://www.postgresql.org/docs/17/indexes-partial.html),
[SQLite expression limits](https://www.sqlite.org/limits.html).

### Query and field APIs

- `constraintFor(PerimeterRequestData)` yields a `PerimeterConstraintData`
  SQL relation for the registered action, actor, boundary and scope.
  Intersect with product search or filter expressions through a mandatory
  semijoin on key and boundary. Consumer ORs cannot escape it. A denied
  plan yields no matches.
- When one resource type covers a `UNION ALL` of several tables, register a
  named relation for a single branch with `candidateTables: ['proposals' =>
  'brain_proposal_candidates']`. The branch view projects the same typed
  keys, boundaries, fields and direct policy attributes as that branch of
  the union. `constraintFor($request, 'proposals')` applies the registered
  policy to the branch view and rejects an unknown candidate name. Join the
  authorized relation to product rows using the same projected key and
  boundary. Keep product filters within the authorized query. Product-owned
  scope and attribute relations must continue to resolve those keys and
  boundaries. Include matching and near-miss fixtures for each registered
  branch to prove projection parity. `access:check` verifies that the view
  or table exposes its policy columns on the writer.
- `allows(request, identity)` and `allowsMany(request, identities)` use
  the same relation for one or a set of record IDs. Bind through it
  instead of loading a row before checking it. Use bulk checks for
  listings. Conditional writes or a rechecked locked transaction protect
  the same relation. Evaluate proposed attributes and destinations through
  the registered prospective SQL candidate before creates or moves.
- `fieldsFor(request, identity)` and its bulk relation yield authorized
  `(record, field)` cells for registered read, create or update field
  actions. Each cell retains its own item filter and field test inside
  the same complete grant. Compute the actor, owner and credential
  intersections per cell. Require the parent action too, hydrate only
  those cells, and require every requested write cell before committing.
  Search/index field content and facets only after field authorization.
  Never combine independent item and field entitlements into a cross
  product. Per-action differences use separate grant arms.
- Apply those relations before relevance ranking, top-k, facets,
  aggregation, pagination, graph expansion, citations and derived data.
  Authorize joined resources separately. Exclude hidden rows and fields
  from scores and candidate budgets, including shared BM25 statistics and
  ANN retrieval. Test hidden-corpus changes against visible order,
  scores and tokens. [SQLite FTS5 ranking](https://www.sqlite.org/fts5.html#the_bm25_function).

### Required enforcement and bypass

Resource registration installs the package guard and Eloquent global scope
by default. A registered query without an attached verified perimeter
throws `PerimeterMissingException`. A product can explicitly use the
authorized relation API for registered SQL read models and projections.
A resource cannot opt out for specific surfaces. Scope tokens carry
action, resource, actor and boundary and cannot be reused for a different
relation. Independently authorized models, eager or lazy loads,
`withCount`, `withExists`, relationship aggregates and raw projections
must each carry their own relation. A parent query's scope cannot
implicitly authorize a child. Guard execution in the protected builder even
when ordinary model scopes are removed. A static conformance scanner fails unregistered
access to protected tables from Eloquent scope removal, raw SQL,
`DB::table`, report and bulk builders, and blocks product ACL-result
caches and admin short-circuits. The scanner restricts dynamic SQL the
gate cannot prove safe to registered adapters and explicit bypass
call sites. Direct application code with arbitrary database credentials
is outside the perimeter's trust boundary. Database row-level security
is not part of this design.

`withoutPerimeter(BypassReasonEnum)` is the narrow exception for approved
migrations, erasure and internal maintenance. The package issues a
single-operation capability after verifying the privileged actor,
boundary, permitted tables and audited reason. Record the purpose and
correlation before execution. Refuse an unauditable bypass. Ordinary
routes, list/search features, jobs acting for users, exports, broadcast
delivery and rollback cannot use it. No configuration flag or
super-admin short-circuit replaces the evaluator for registered types.
[Laravel Eloquent global scopes](https://laravel.com/docs/13.x/eloquent#global-scopes).

#### Laravel model lifecycle

Jobs, queued notifications and mail carry public resource IDs and the
verifiable actor context. Resolve the context and query authorized rows
at execution or delivery. The scanner rejects classes that serialize a
registered model through `SerializesModels`, including nested payloads.
The protected model rejects unscoped `newQueryForRestoration()` so
framework restoration cannot read a row before the handler authorizes it.

Guard the model's `fresh()`, `refresh()` and locked reloads. Rebuild the
attached constraint against the current verified actor, action and boundary
and re-evaluate live grants. When access is revoked, `fresh()` returns null
and `refresh()` clears stale resource data before reporting the row
unavailable. Missing or incompatible context fails closed. Re-authorize
polymorphic relation targets, use the protected query for existence
validation, and run search indexing through an approved internal adapter.
The package maintenance capability covers only approved internal writes
and row-specific verification, such as a package observer verifying the
same row it just wrote in the locked transaction. It grants no generic
framework-restoration or validation exemption and returns no user-facing
resource data.
[Laravel queue serialization](https://laravel.com/docs/13.x/queues#queued-relationships),
[Laravel model reloads](https://laravel.com/docs/12.x/eloquent#refreshing-models).

The closed conformance inventory includes routes (UI, Inertia shared props
and API), search, HTTP and stdio MCP/AI tools, CLI, queue readers, export and
rebuild jobs, Reverb channel and delivery paths, notifications, mail and
activity views. A real production registration without a matching
inventory entry or adapter fails the gate. Explicitly register service
callers that a router cannot discover. Notification and broadcast
payloads derive from a fresh perimeter per receiving principal, including
delivery after channel subscription. Background jobs reauthorize verified
actors and target scopes on execution. Jobs do not inherit unverified
identity or a previous worker's state. Restrict resource IDs and content
in event payloads, and re-authorize on dereference.

### Freshness and caching

Force `useWritePdo()` on the final composed builder, including outer
queries, eager loads and counts. Use a fresh primary snapshot with an
isolation mode that sees prior committed revocations. Hold authorization
locks for any mutation that relies on earlier reads in the transaction.
Lagging replicas, sticky-read heuristics, old repeatable-read snapshots
and outside search indexes cannot authorize access. Budget primary
capacity for ranking and search. Check same-connection credentials and
their verified ceiling version in the same statement. Revalidate external
credential bindings per operation using the issuer's revocation contract.
[Laravel read/write connections](https://laravel.com/docs/12.x/database#read-and-write-connections),
[Laravel query builder API](https://api.laravel.com/docs/13.x/Illuminate/Database/Query/Builder.html#method_useWritePdo).

The scoped evaluator can reuse a lazy constraint factory for the same
request object and candidate and the SQL for its live grant representatives.
Each query rebuilds the actor and owner witnesses and uses a fresh
authorization instant. The representative SQL uses the current connection,
statement and bindings as its memo key. Grant rows and membership, role,
source and owner witnesses remain live in SQL. For `constraintFor()` reads,
a stored allow with exactly one live `access.true` term can prove term
completeness directly. Keyset paging uses the indexed page query shape. The
requested scope, applicable grant scope, deny and independent owner or
credential checks still apply. Bind cursors and validators to the actor,
credential, scope and action and recheck them at use.

Queued exports authorize each batch. Store artifacts privately with the
security context. Before delivery prove the exact stored rows and fields
still match, or rebuild. An opaque token or durable direct download link
cannot authorize access. Export execution and retrieval must agree even
after a role, owner or membership changes.


## Delegation and lifecycle

A grant or effect that increases a recipient's authority is a delegation.
The writer proves under the same authorization transaction that the change
is contained by its fresh delegable authority across scope, actions, actor,
owner and credential restrictions, typed attributes and the entire
requested validity interval. This includes scheduled grants that are
not yet active. When a compiler cannot prove containment, refuse the
write unless it uses the protected, explicitly privileged and audited
provisioning path. The path still enforces the boundary, identity,
C30 and lifecycle invariants. Narrowing or removal requires the normal
management ability and no subset proof.

Prove containment of references that can expand, including any group
or role enrollment that activates them. Delegating a bundle requires
delegable authority over the same bundle key and version or a registered
superset whose relationship must hold under every future registry
activation. Possessing the current single-action expansion cannot
delegate the bundle. An ordinal bound requires the same registered order
and a dominating bound, or a registered structural implication preserved
across future order revisions. An enumerated list of current levels
cannot delegate an ordinal bound. Registry activation rechecks registered
superset relationships and ordinal implications before applying any
expansion.

Apply this rule to grant creation or replacement, group membership add,
extension or restore, group restore, group-role attach or reassignment,
direct role assignment and OIDC/IdP sync, principal reactivation or owner
change, credential-profile binding changes, source role changes and
policy-affecting audience enrollment. Check every reachable allow that
the change can activate, including grants through a group's roles,
all owners/credentials affected by a reparenting, and eligible future
intervals. Registry expansion is a privileged lifecycle operation over
the affected population. Public and standard signup audiences use one
approved enrollment policy with explicit grants. New membership or user
creation cannot create a new policy. Use the same access locks for
grant, role, group, principal and audience writes. Lock all affected
boundaries and subjects in a stable order, re-read the delegator and
recipients, and check the before/after delta before commit. No product
may grant via a raw Spatie pivot or unaudited membership writer.

Products revoke target-scoped grants as part of target deletion or a
boundary move. A moved target gets no old-scope access. Tenant
offboarding first disables the boundary and then revokes/removes grants
in resumable chunks before FK removal. Lifecycle commands support
`--dry-run`. Public target IDs remain retired. For create/rename under
unseen unique keys, normalize validation and DB constraint failures to
a non-enumerating product response, with the same status, field and
message as the corresponding hidden/missing case. Check collisions
through both validation and constraint-race paths.

### Spatie write enforcement and role IDs

Route `assignRole()`, `syncRoles()` and `removeRole()` through the
package's guarded role actions, including OIDC/IdP mapping, seeders and
install commands. The role action locks and verifies the persisted model,
the guard/team and the complete before/after assignment set before any
attach or detach. Registered Access models reject direct role mutator
entry without that transaction and lock. A new model must be saved
before assigning roles. Deferred role assignments in model hooks are
forbidden. The scanner rejects these mutators, direct relation pivot
writes and writes to `model_has_roles`, `user_group_user` and
`user_group_role` outside the guarded actions and explicitly registered
installer/bootstrap entry points. Installers and seeders still use the
guarded transaction.

Retain the boot requirement `permission.events_enabled = true`. The
Spatie v8 `RoleAttachedEvent` and `RoleDetachedEvent` listeners assert
the access lock on registered role writes. Log unexpected events in
production and throw to abort the enclosing transaction. The pre-write
check is mandatory because events follow pivot changes. Assert event
coverage and rollback behavior against supported package versions.
[Spatie v8 role mutators](https://github.com/spatie/laravel-permission/blob/1e905c16f0ef7f1c73f416f77165526a476d139c/src/Traits/HasRoles.php).

Laravel Access owns the opt-in role identity migration on the configured
Spatie roles table. It adds a unique non-null lowercase UUIDv7
`public_id` for `access.role-binding` and external references, keeping
the existing bigint primary key and pivots. On a populated table,
expand, backfill stable IDs and update every role creation path before
enforcing the constraints. Externa performs this backfill in its
forward-only expansion before role-grant import and verifies ID
stability on rerun.

### Shared group and principal contract

All four products adopt the package group tables and extend the base
`Qiick\Access\Groups\UserGroup` and `UserGroupPolicy`. The base model
owns UUIDv7 generation, public route identity, soft deletes, casts and
the role and membership relationships. Products add their own
relationships and map their coarse permission enum. Shared policy
methods enforce tenant boundary, `is_instance`, and C30. Product
overrides can add restrictions only. Instance-group writes retain the
existing super-admin guard and locked recheck. Hard delete explicitly
revokes and removes dependent grants before the restrictive FK.
Restore rechecks delegation and validity. An explicitly revoked grant
never comes back on restore. Check group read/list roles under the
same protected query path.

With resource grants enabled, `WriteResourceGroupAction` owns lifecycle
changes and writes through `members()` and `roles()`. Direct lifecycle
and boundary updates and pivot mutators require the action's locked group
transaction. User-side `groups()` relations use `UserGroup::groupsFor()`
and leave pivot writes to the group action. Include each reverse relation in
the perimeter conformance suite.

Bind the product model to its policy with `Gate::policy()` and implement
`permissionFor()` using the product vocabulary. Apply extra record rules
through `allowsProductRules()`. Use `UserGroup::forOrganisation()` with the
resolved team for lists, lookups and uniqueness validation. Filter instance
groups in the installation listing with the same C30 check as the policy,
and apply any product row restrictions before pagination. Create and rename
validation checks active names in this boundary, ignoring the current group
on rename. The scoped unique key also enforces this rule when writes race.
Return a field-level name conflict only for the scoped key.

Group provisioning keys use organisation, source, connection and the
case-exact external identifier. Two connections of the same provider may
reuse an external ID. A null connection stays in the source's default slot.
Use a registered source name with an external ID. Keep provisioning fields
under the trusted sync writer's control.

Keep `principals.user_id` nullable for non-human principals and erased
links, with `restrictOnDelete` in every product. Soft deletion uses
the existing inactive/tombstone path. The resumable erasure orchestrator
terminates or preserves inactive ownership chains, unlinks personal
principal data, then hard-deletes the user in the same access step.
The database protects linked principals from raw deletes. Re-enable
access on restore only through the delegated, authorized lifecycle path.
Boot-check the required principal/group schema and registry.
Principal provisioning identity uses the same case-exact identifier and is
unique per organisation, source and connection. A null connection uses the
default slot. Erasure clears provenance on subject and owned principal
tombstones.

## Audit, personal export and erasure

Audit administration and bypasses in the transaction. Every product
using laravel-audit persists a restricted, immutable authorization snapshot
on create, replace, revoke and privileged enrollment. Other adapters must
implement an equivalent durable sink. An audit failure rolls back the
security write. Include grant public ID, pseudonymous subject reference,
scope, action reference and active registry revision, authorization
envelope, validity, source and reason, with time, actor and request
correlation. Record old and new states for membership, role, principal
ownership, registry and policy-relevant resource applicability changes that
are needed to reconstruct a historical decision. Preserve the relevant
temporal facts and policy version for the audit window. A grant snapshot
alone proves the grant's history. Reconstructing who could see a resource
at a past instant also needs the membership, credential and resource
facts from that instant. Never infer those facts from live state.
Protect snapshots with access controls and encryption where required.
Exclude credentials, cleartext personal identifiers and arbitrary content
from snapshots and generic logs. Export registration classifies every
predicate operand and verifies allowlisted shapes at write time and in
conformance. Treat paths and other resource references as potentially
sensitive. Keep the minimal structured evidence.

Emit `ResourceGrantCreatedEvent` and `ResourceGrantRevokedEvent` only
after commit as notifications. Generic events contain the grant reference,
boundary, registered type/action and reason, with no predicate or identity
payload. A list decision emits one sanitized summary when required.
Scheduled expiry is implicit in the persisted validity interval.
Default security history retention is 365 days from revocation or expiry
for all four products, with documented product/legal overrides. Keep
the protected snapshot for at least that interval and complete its
required retention before pruning the corresponding grant history.
F9 daily chunked pruning uses `onOneServer()` and `--dry-run`, with
legal hold and erasure handled under fleet policy. Preserve minimal source
high-water records without retaining subject operands.

Extend `AccessExporter` and `AccessEraser` together (F37). Use the same
verified, scoped subject discovery and package transaction as the existing
contract. Export observed, JSON-encodable personal grant rows and owned
credential profiles with public IDs and RFC 3339 UTC dates. A grant the
person only created or revoked for another subject exports an attribution
reference. Do not export shared group/role/audience policy or unrelated
members. Use membership records to explain inherited access.
Remove direct and owned-profile grants and their terms before unlinking
principals. Clear `created_by` and `revoked_by` on unrelated rows.
Erasing a membership removes access through surviving group, role and
audience policy. Pseudonymize or unlink subject and actor references in
retained audit evidence under the audit erasure step. Scrub or remove
registered subject-bearing operands as required. A scrub that cannot
prove the remaining rights are the same or narrower revokes the grant.
Dry runs mutate and emit nothing. Reports are counts only. Only the
sanitized subject-erased event is emitted after erasure, preserving the
orchestrator and audit ordering. Temporary exports follow the same privacy
and retention rules and cannot bypass current delivery authorization.

## Cross-surface conformance

Ship a Pest runner and protected-query scanner under `Qiick\Access\Testing`.
Product fixtures exercise real authenticated entry points with independent
expected identities and fields, including working positive controls. Do not
derive expected data from another tested endpoint. Generate the production
inventory from route, tool, export, queue and command registration where
available. Require explicit entries for derived and service-level surfaces.
A missing entry, missing adapter or skipped required case fails the release
gate. Exercise each supported database and search driver.

| Required case | Assertion |
| --- | --- |
| Complete arms, indexed subject lanes and terms | Direct/group/role/audience union without duplicates. Mixed constraints or actions from different arms cannot match. A partially materialized term set, unknown versions and a mismatched source revision deny. Run the EXPLAIN and large-cardinality fixtures. |
| Scope, membership and delegation | Test absent tenant, mixed tenants/installation, scheduled and expired memberships, revoked roles, group deletion/restore, narrow admin self-enrollment and principal reparenting. A narrow administrator cannot reactivate a broad group or grant past the actor's current/future envelope. |
| Owner, credential and cached state | Deactivate or remove a human owner, change a role rule without copying grants, revoke between compilation and execution and re-query with a deliberately lagging read replica. Confirm each lane can deny independently, including for super-admin owners. |
| Constraint, projection and search parity | Cover typed allowlist empty vs omission, negation and null/missing cases, ordinal insertions, field-level action differences, owner/key intersected predicates, inherited layers and sibling isolation. Vary hidden rows and fields and keep observed totals, facets, scores, order, snippets and cursors unchanged. |
| Bypass mutation tests | Deliberately omit the scope, retain an admin shortcut, return an old verdict after revoke, filter after paging, read a raw table, or add unscoped eager load/count. The suite must fail. Exercise channels and payload recipients, Inertia shared props, queues, HTTP and stdio MCP, API, CLI and actual exports. |
| Mutation, delivery and privacy | Test create/rename collisions against hidden rows, target deletion, move across groups or file access overrides, rollback after narrowing, scheduled access, cancellation, reactivation and late artifact download. Prove approved bypass is scoped and audited, and assert grant, metadata and audit operand shape and erasure. |
| Credential, delegation and framework lifecycle | Activate a new type with the same coarse scope and an authorized owner. An existing owner-equivalent profile reaches it and an enumerated one cannot. Prove the actor lane and scope can still deny. Reject delegation of a bundle or ordinal via its current enumeration, then expand the registry and verify no unapproved authority appears. Check guarded role writes, reloading after revocation, queued public-ID resolution, and rejection of unscoped model restoration on Laravel 12 and 13. |


## Product cutovers

Every shipped role ACL table must be registered under the perimeter or
listed in the product adoption manifest with a standing reason that it
does not authorize resource data. Inventory all `_permissions` and
equivalent ACL tables, their edit workflows and read consumers. An
inactive legacy table can remain during rollback compatibility. It
provides no independent allow path.

### Instituta

Adopt the package group/principal migrations and shared model and policy
before RC. Replace legacy global group-name uniqueness with the scoped
active key and the principal user's `SET NULL` FK with `RESTRICT`.
Import direct grants and the authoritative group rules. Discard the
per-member copies written by group reconciliation. Import role as an
action-bundle reference, `max_visibility` as an ordinal bound and
scope as one canonical dimension. For legacy area/path columns, a SQL
NULL or valid JSON empty array means no limit by the legacy contract
and is explicitly imported as an omitted constraint. Validate non-empty
arrays on import. Invalid JSON, unrecognized elements or wrong shapes
stop the affected import. A missing group visibility ceiling uses the
source role's existing default. Keys or OAuth grants move typed scope,
actions and constraints to their dedicated ceiling profiles.

| Registered scope | Frozen meaning |
| --- | --- |
| `organisation-exact` | Organisation-layer access only. |
| `company-exact` | This company's layer only. No implicit grant inheritance to products or sibling companies. |
| `product-exact` | The named product's own layer, plus ancestor-layer content explicitly applicable to that product. |
| `organisation-subtree` | Organisation-owner grants from the legacy model only. The registered issuance rule requires the owner bundle and preserves its full constraint envelope unchanged over descendants. All other organisation roles use the exact scope. |

The registry rejects a second constraint for the same hierarchy
dimension. Content applicability is a separate indexed relation keyed by
boundary, layer and target. Product P accepts a parent record only if
its inheritance flag permits that layer and the record applies to P
or explicitly targets the entire owning layer. A record targeting a
sibling never qualifies. A request for P constrains all context and
search candidates even with an organisation-wide owner, key or subtree
grant. Use fixtures for selected-product search, inherited ancestor
content, no implicit company inheritance and complete-grant OR.
[Resolver and legacy scope rules](https://github.com/qiick-io/instituta-core/blob/b80b02e2ca969b892ddb867cde0c9dc21cef3633/app/Services/PerimeterResolverService.php),
[selected-product fix](https://github.com/qiick-io/instituta-core/commit/b80b02e2ca969b892ddb867cde0c9dc21cef3633).

### Excubia

Before grants ship, create an explicit default organisation and enable
Spatie teams. Gate grant import on the teams rehearsal. Retain the
package groups and principals and adopt the base group model and policy.
Convert `user_group_project_group` assignments to group grants with
project-group scope and source provenance. Resolve
`project_group_project` live through boundary-checked
SQL. Keep project membership and hierarchy product-owned.
Replace `visibleTo`, `scopedProjectIds` and sibling branches with the
single perimeter relation, including admin, binding, alerts, counts
and AI reads. Authenticated everyone, group and admin grants reference
the reviewed project visibility action bundle for read and operations
that previously required a visible project. Each write still requires
its coarse permission and system-project guards. Guest grants permit
read only at approved surfaces. A scheduled membership with a future
`starts_at` is denied until its start, an intentional tightening of
legacy lookup. Verify `expires_at` and remove the parallel lookup.
Push credentials use classified non-delegated ingest principals and
one action, with an explicit project ceiling.
[Teams rehearsal](#spatie-teams-rehearsal),
[Project visibility and source hierarchy](https://github.com/qiick-io/excubia-app/blob/e277f72a5aaa22e5771d2c02a3d416376d08977d/app/Models/Project.php),
[group assignment](https://github.com/qiick-io/excubia-app/blob/e277f72a5aaa22e5771d2c02a3d416376d08977d/database/migrations/2026_11_25_100000_create_user_group_project_group_table.php).

### Signaculum

Keep `organization_user` authoritative for organisation membership and
SSO claims. Principal identity and role-bundle grants derive in the same
transaction. Provenance uses `signaculum.membership-role` with membership
public UUID, bundle slot and revision. The source liveness relation
checks the current membership, role, actor link and tenant for every
derived arm. Membership grants read. Admin and owner grant management,
and owner grants deletion. Billing has membership read and no management
override. Designated platform admins use explicit per-tenant audience
grants provisioned atomically with the tenant. Remove permission
short-circuits from organisation policies and listings.

The write inventory includes organisation creation/first owner, invitation
acceptance, admin and API member add, role update and removal, organisation
deletion, user deactivation/reactivation, erasure, provisioning/sync and
any seed or CLI path that edits membership. Route them through the shared
actions with source locks and last-owner checks. Collection of SSO claims
continues from the authoritative membership. Verify that a stale derived
principal or grant cannot preserve rights after membership removal.
Reconciliation can revoke stale arms. Grant additions require a protected
provisioning action. Adopt the base group model and policy.
[Organisation policy](https://github.com/qiick-io/signaculum-core/blob/e8753e71b353c600e146678989362d037393aafa/app/Policies/OrganizationPolicy.php),
[membership removal](https://github.com/qiick-io/signaculum-core/blob/e8753e71b353c600e146678989362d037393aafa/app/Actions/RemoveOrganizationMemberAction.php).

### Externa collections, fields and files

Default organisation UUID and Spatie teams are Externa cutover
prerequisites. Import each enabled `collection_permissions` role rule once,
as role-subject grants for the actions and applicable row/field resource
types. Disabled role rules contribute no arm. Each role rule retains
its provenance. After cutover the role editor mutates the canonical
grants in the package transaction, and all policy and API reads use the
same live role lane. No principal/group fan-out and no second verdict
path through a role matrix cache. At the cutover epoch declare
`collection_permissions` and `file_permissions` inert for authorization.
The release scanner rejects any post-epoch allow/deny path that reads
either table. The only post-epoch users are the locked mirror writer
and the fenced rollback binary's legacy relation, which can only
narrow the live perimeter. Remove or convert
`CollectionPermissionGuardService`, `CollectionPermissionEnforcerService`,
`FilePermissionGuardService` and their sibling enforcers to thin
delegates to `PerimeterEvaluatorService` in the same activation release.
Remove role-matrix caches. The release gate must catch a mutation that
leaves a Guard-style legacy authorization read in place.

Item filters compile on the typed EAV relation with boundary proof and
legacy comparator versions. Non-empty `rules.fields` is an allowlist per
operation. Unlisted fields deny inside that arm, and no permitted fields
is the explicit empty allowlist. A legacy empty field map intentionally
imports as unrestricted for that field axis. Register each cell under the
parent action, keeping the legacy item predicate and field list coupled.
Intersect every key rule and owner rule per item and field even when both
supply an `item_filter`. In 1.5.5, the owner's filter took precedence when
both were present. In 1.6, the pre-upgrade report identifies existing keys
that will lose rows and shows the key and owner filters. Preserve
numeric/string/Boolean coercions of the
legacy comparator only for the corresponding versioned Externa kind.
Reject bad legacy rules before switching. Remove any hydrate-then-strip
path and role ACL outcome cache.

Import `file_permissions` as role-subject policy for metadata, content,
transform, create, update and delete. Use `files.effective_access`, the
nearest override derived from `files.access`, as a constrained SQL
resource attribute. Null/unresolved visibility denies. Private read,
update and delete require both the relevant action and the private
capability of the same role witness, or an explicit privileged baseline
arm. This intentionally tightens legacy combinations of unrelated role
witnesses. Move, override, create and delete operations recompute the
affected subtree's access and boundaries atomically, before publishing the
write. Validate against both previous and proposed targets. Test private
files, transforms and raw delivery routes, inheritance and moves.
Before activation, verify a complete non-null visibility backfill on
protected file rows.

The credential role reference selects the live role lane through its
ceiling profile. A legacy `files_scope` of `none` yields no file arm,
`read` yields read-only actions, and `all` yields the allowed read/write
bundle subject to the old read-only limit, if present. For 1.5.3 keys
whose migration already translated this to scopes, read that durable
scope/role record. Leave coarse scopes in credentials and keep all
resource limits, such as collection allowlists and private file
restrictions, on the profile.

For Externa 1.6, create one non-interactive service principal per
organisation that has active ownerless API keys. Use the `service` kind
and record `externa-1.6-ownerless-keys` as its provenance. Attach those
keys to the principal in a restartable backfill and audit each
reassignment without recording the token. Preserve each key's existing
token, expiry, and revocation state. Use a
separate enumerated ceiling for each key, derived from its durable
scopes, collection and field restrictions, and role policy. Honor the
already translated file and read-only scopes. The ceiling must not
grant a new route or operation, including MCP access that required a
human owner in 1.5.5. Deactivating the service principal stops its
keys. Restrict deletion of a key owner while keys still reference it.

At migration, consider the active organisation owner first, then active
administrators in seniority order. Select the first eligible human whose
effective resource grants cover every row visible to each active ownerless
key in the organisation on 1.5.5. The default evaluator still intersects
the key's ceiling with that person's live grants. If nobody covers all
legacy rows, select the active owner, or the oldest active administrator
when the owner is unavailable. The pre-upgrade report shows the selected
root and each affected key, collection, and row the migration would
remove from view. Administrators can review the findings and adjust that
person's grants before upgrading. If no eligible human is available,
the report and migration list the affected organisations and the
migration stops before reassigning keys. The admin UI and API identify
migrated keys and their responsible admin. To change the responsible
admin, an authorised admin can replace the service principal under an
eligible human root in the same organisation or reissue the key to a
human owner. Preview each key’s row losses before confirmation. In one
locked transaction, verify that the confirmed report still matches and
prove that replacement cannot widen access. Create the replacement
principal and a replacement ceiling for each key. The effective ceiling
is the intersection of the copied constraints with the new human root’s
access. Move the keys without rotating tokens and deactivate the original
principal. Record both service principal IDs and each original and
replacement ceiling ID in the activity log. Refuse the entire transaction
if any key changed since confirmation. Every new key in
1.6 requires a human or service principal owner. No ownerless key is
authenticated as a public actor. In Externa 2.0, service accounts must
always keep an active human root.

Before activation, prove that applying the selected root yields exactly
the reported access and never widens the recorded legacy permissions. The service
account cannot delegate or sign in. The rollback build must recognise the
same bindings and apply the same live ceiling and revocation checks.
[Collection rules](https://github.com/qiick-io/externa-core/blob/afeaee8a7c4198cc952225a6a400c60b7a64bc56/app/Services/Api/CollectionPermissionRulesService.php),
[legacy field comparator](https://github.com/qiick-io/externa-core/blob/afeaee8a7c4198cc952225a6a400c60b7a64bc56/app/Services/Collections/FieldConditionEvaluatorService.php),
[file permissions](https://github.com/qiick-io/externa-core/blob/afeaee8a7c4198cc952225a6a400c60b7a64bc56/database/migrations/2026_08_01_000008_create_file_permissions_table.php),
[file access](https://github.com/qiick-io/externa-core/blob/afeaee8a7c4198cc952225a6a400c60b7a64bc56/app/Services/Files/FileEffectiveAccessService.php),
[scope translation](https://github.com/qiick-io/externa-core/blob/afeaee8a7c4198cc952225a6a400c60b7a64bc56/database/migrations/2026_11_17_170100_translate_api_key_permissions_to_scopes.php).

### Explicit access baselines

| Baseline | Encoding and parity expectation |
| --- | --- |
| Fleet instance super-admin | ``Preserved where already allowed.`` Live protected C30 audience matching eligible direct and group role assignments, with explicit boundary grants for reviewed resource/action bundles. Platform grants on tenant types are per tenant. No implicit resource authorization from super-admin, including for its credentials. |
| Instituta direct and group access | ``Preserved`` for valid complete arms. ``Intentional tightening`` for manufactured combinations from flattened grants, ungranted actions and escapes beyond the requested product. |
| Excubia everyone and admin | ``Preserved`` for `everyone` through one same-boundary authenticated audience and a separate read-only anonymous audience on routes already public, both explicitly restricted to `visibility=everyone`. The existing admin role predicate identifies an audience backed by explicit boundary grants and coarse write checks. No extra roster. ``Intentional tightening`` for scheduled membership before its start. |
| Signaculum membership and platform admin | ``Preserved`` by live membership-derived bundles and explicit per-tenant platform admin audience grants. ``Intentional tightening`` if only a stale projection would have allowed access. |
| Externa collection and file role ACL | ``Preserved`` for recorded positive role rules, including defaults and live role binding for public access. ``Intentional tightening`` for independently merged item/field rules, omitted key item filters, private-file rights without a complete role witness, and unresolved file visibility. |
| Externa Spatie-only collections and files | ``Intentional tightening.`` Remove unrestricted collection and file fallbacks. An administrator with only coarse Spatie permissions must receive explicit role-based grants. Existing super-admin baselines use the protected audience row above. |
| Externa public role | ``Preserved`` only at declared public entry points. Bind the server-classified anonymous actor to the current registered public role or equivalent explicit audience grant and retain the role's scope and item/field/file guards. Reject unverified, disabled or revoked keys. |
| Externa 1.5.5 ownerless API keys | ``Preserved where the human root covers legacy access.`` Migrate active keys to an organisation service principal with per-key ceilings and report any narrowing before upgrade. In 2.0, service accounts must always keep an active human root. |

### Externa 1.x expansion and rollback rehearsal

Rehearse from fresh and anonymized populated `v1.5.3` databases on
SQLite, PostgreSQL, MySQL and MariaDB. Disable the package group create
migration for existing 1.x tables. Preserve group and pivot IDs and
historical timestamps. Expand in product-owned forward-only migrations.
[`v1.5.3` group schema](https://github.com/qiick-io/externa-core/blob/221296b40eb427bc7e8bc394e2a67c05b2784bef/database/migrations/2026_08_01_000002_create_user_groups_tables.php).

1. Add and restartably backfill stable group UUIDv7s for live and
   trashed groups. Patch every writer before enforcing non-null.
   Add organisation, instance, metadata, source, connection and external ID
   columns, compound/generated keys, binary NO PAD provider-ID
   comparison and the product-owned instance/organisation constraint.
   Restore the constraint after any SQLite rebuild. Add membership
   start/expiry, source, grantor FK and indexes. Keep the 1.x global
   name key as a temporary compatibility restriction. Enable additional
   organisations and scope-level name reuse only after the rollback
   reader window and verification of scoped keys.
2. Seed one stable default organisation. Backfill group and role team
   keys, then rebuild the Spatie pivot primary keys and role uniqueness
   under a writer fence. Pass the teams rehearsal before importing role
   grants. Tenantize resource references before the first cutover.
   Keep instance super-admin identity protected and separate
   from ordinary tenant roles. Add principals and locks. Give active,
   non-deleted verified humans one default-organisation principal.
   Do not create an active principal for an inactive or trashed user.
   A later restore goes through the authorized reactivate or provision
   path and cannot revive erased identities. Prove a safe hard-delete
   refusal once restrictive FKs are in place.
3. Ship Externa 1.6 as the compatibility expansion and use it as the
   rollback build for a later activation release. It writes public IDs and
   teams, honors both membership timestamps and legacy revocation markers,
   and handles restrictive principal/user FK deletion via erasure or a
   clean deny. Compare the staged evaluator with the compatible legacy
   view in shadow while deploying 1.6. After 1.6 is deployed, the later
   activation release may publish the monotonic cutover epoch in the primary
   DB once every activation gate is satisfied. From that epoch onward, 1.6
   intersects its compatible legacy view with the live evaluator and keeps
   other routes and writers fenced. Fence all nodes, workers, scheduled jobs
   and delivery paths without a guarded reader before activation. Roll back
   application code on the forward-migrated database and retain the monotonic
   epoch. Use the same live registry on both builds.
4. While rollback remains supported, register the Externa mirror as a
   mandatory, synchronous package grant-lifecycle hook. It runs in the
   locked transaction for every affected narrowing, on bridged sources
   and on other grants, ceilings, roles or ownership state the rollback
   reader can use. This includes package grant revoke/replace,
   `AccessEraser`, credential or ceiling revocation, source-liveness
   changes and cleanup, privileged writes and pruning. Use the affected
   grant's provenance, scope and credential context to track the mirror.
   Mirror representable narrowings and write a legacy deny marker for
   anything unrepresentable. Expiry is enforced by both readers at their
   evaluation instant. Pruning never removes a denial the reader still
   needs. A stale, missing or unmappable mirror denies. If the hook is
   unavailable, refuse affected writes and fail closed for activation and
   rollback. Access widened by the new build need not appear in the
   legacy view. Rollback never uses grant or credential snapshots as
   authority.
5. On each engine run `AssertsGroupTablesSchema`,
   `AssertsPrincipalsSchema`, C7/C30/C75 and the full perimeter kit.
   Verify role-matrix edits have no per-user grant writes. Revoke
   already used grants through `AccessEraser`, the package grant API
   and the role editor. Include future, expired and removed
   memberships, private file moves, legacy keys, actor demotion, a
   direct/user deletion attempt and a retained export. Switch to
   the rollback binary against the same DB after those changes and
   assert its authorized row and field set is a subset of the
   authoritative set at that same instant. Rehearse interrupted
   backfill, re-run and rollback in both directions. Keep a role and
   grant parity report distinguishing the labelled tightenings.

An application rollback still intersects the live evaluator and cannot
recover from excess denials in it. Rehearse that lockout. Keep protected
reads closed and fix forward with the reviewed evaluator or registry
revision. Correct an invalid grant only through the ordinary audited
write path. Verify intended access and cross-tenant negatives before
reopening the affected surface. Grant snapshots and bypass capabilities
are unavailable for user-facing recovery.

The Externa group rehearsal gates the Access schema freeze. The grant
cutover gates the new Externa path. Both use disposable databases and
require a separately approved implementation.

Use the [group rehearsal script](externa-groups-rehearsal.md) for the
pre-freeze evidence and the application rollback check.

### Spatie teams rehearsal

Before granting on the new team-scoped paths in Excubia or Externa,
capture effective-role and direct-permission parity on populated
fixtures. Backfill the default organisation in tenant assignments in
`model_has_roles` and `model_has_permissions`. Test non-null team FKs
for those assignments, explicitly equivalent guard/team and permission
decisions before and after the switch, and scheduled group membership
and direct/group role witnesses. A global role definition can only
contribute through a correctly scoped assignment. Instance-only
administration keeps its separate protected path. Test that an
assignment in organisation B, with a different guard or a missing team
can never witness an organisation A role grant. Direct permissions still
cannot replace a role witness. The same check applies after rollback.
Role-subject grant import is gated on passing these fixtures.
