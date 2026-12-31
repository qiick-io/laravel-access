# Public API

Everything listed here is the public API frozen at `v1.0.0-rc.1`. It changes only as
the [deprecation policy](#deprecation-policy) allows. Everything else in `src/`
is tagged `@internal` and may change in any release; products never call or
extend it. `tests/Arch/PublicApiTest.php` fails when a class is neither `@api`
nor `@internal`, or when an `@api` class is missing from this page. The duty
of each contract is in [reference-contracts.md](reference-contracts.md), the
table shapes in [reference-schema.md](reference-schema.md).

## Classes, interfaces, enums and traits

Public means the class name, its public methods, constructor, public
properties and constants (`ActorPayloadStamper::PAYLOAD_KEY`,
`AccessEraser::DELETE` / `ANONYMISE`, `ProbeAbility::NAME`, the readonly
properties of the events), and for enums the case names and backing values
(backing values are stored and compared). The `@internal` tag excludes
individual members, constructor options and input values from the freeze.
A constructor or method whose signature names an `@internal` type carries the
tag too: resolve those services from the container. One constructor
parameter name is supported: `app()->makeWith(PerimeterEvaluatorService::class,
['registry' => $registry])` evaluates against another `ResourceRegistryService`.

### `Qiick\Access`

- `AccessAuthorityLockService` (class)
- `EffectivePermissionResolver` (class)
- `ExclusiveSuperAdmin` (class)
- `ExclusiveSuperAdminException` (class)
- `GateBefore` (class)
- `RecordIdParserService` (class)
- `SuperAdminGuard` (class)

### `Qiick\Access\Contracts`

- `ActiveUsersContract` (interface)
- `ActorResolverContract` (interface)
- `ApiActorScopeCheckContract` (interface)
- `AuthorizationResponderContract` (interface)
- `GroupRoleSourceContract` (interface)
- `GroupRoleWriteSourceContract` (interface)
- `ListsAllGroupRolesContract` (interface)
- `PerimeterActorResolverContract` (interface)
- `PermissionVocabularyContract` (interface)
- `PrincipalDirectoryContract` (interface)
- `PrincipalNarrowingContract` (interface)
- `ResourceConstraintCompilerContract` (interface)
- `ResourceGrantGovernanceContract` (interface)
- `ResourceRoleDelegationContract` (interface)
- `RoleCatalogContract` (interface)
- `StepUpFactorRecoveryContract` (interface)
- `StepUpProductContract` (interface)
- `TeamContextContract` (interface)
- `TwoFactorPolicyContract` (interface)
- `TwoFactorResponderContract` (interface)

### `Qiick\Access\Data`

- `ActorContextData` (class)
- `PerimeterActorData` (class)
- `PerimeterConstraintData` (class)
- `PerimeterRequestData` (class)
- `PrincipalData` (class)
- `ResourceAttributeData` (class)
- `ResourceCredentialWitnessData` (class)
- `ResourceGrantData` (class)
- `ResourceGrantInventoryData` (class)
- `ResourceRelationData` (class)
- `ResourceScopeData` (class)
- `ResourceSourceData` (class)
- `ResourceTypeData` (class)
- `StepUpActionData` (class)
- `StepUpConfirmationData` (class)
- `StepUpFactorRecoveryData` (class)
- `StepUpFactorsData` (class)
- `StepUpIdentityData` (class)
- `StepUpResponseData` (class)
- `StepUpSignInRecoveryReceiptData` (class)

### `Qiick\Access\Enums`

- `ActorKindEnum` (enum)
- `BypassReasonEnum` (enum)
- `DeactivationReasonEnum` (enum)
- `GrantEffectEnum` (enum)
- `GrantSubjectEnum` (enum)
- `PasswordPolicyEnum` (enum)
- `StepUpMethodEnum` (enum)
- `StepUpRequirementEnum` (enum)

### `Qiick\Access\Erasure`

- `AccessEraser` (class)
- `ErasureReport` (class)

### `Qiick\Access\Export`

- `AccessExporter` (class)

### `Qiick\Access\Events`

- `InstanceSuperAdminBootstrappedEvent` (class)
- `PrincipalCreatedEvent` (class)
- `PrincipalDeactivatedEvent` (class)
- `ResourceGrantCreatedEvent` (class)
- `ResourceGrantRevokedEvent` (class)
- `SubjectErasedEvent` (class)
- `SuperAdminBypassWithheldEvent` (class)

### `Qiick\Access\Groups`

- `BootstrapInstanceSuperAdminAction` (class)
- `UserGroup` (class)
- `UserGroupPolicy` (class)
- `WriteResourceGroupAction` (class)

### `Qiick\Access\Http\Concerns`

- `AuthorizesWithPermissionTrait` (trait)

### `Qiick\Access\Http\Middleware`

- `EnsureTwoFactorIsEnabledMiddleware` (class)
- `EnsureUserHasPermissionMiddleware` (class)
- `RequireStepUpMiddleware` (class)

### `Qiick\Access\Laravel`

- `AccessContext` (class)
- `AccessSchema` (class)
- `AccessServiceProvider` (class)
- `ActorPayloadStamper` (class)
- `CarriesActorContext` (class)
- `ContainerActorResolver` (class)
- `EloquentGroupRoleSource` (class)
- `NoTeamContext` (class)
- `SpatiePermissionVocabulary` (class)
- `SpatieTeamContext` (class)
- `SpatieTeamQueueBoundary` (class)

### `Qiick\Access\Passwords`

- `PasswordPolicyService` (class)
- `PasswordSignInTimeboxService` (class)

### `Qiick\Access\Principals`

- `EloquentPrincipalDirectory` (class)
- `Principal` (class)
- `PrincipalCeiling` (class)
- `UserDeletionProtectionService` (class)
- `UserHasPrincipalsException` (class)

### `Qiick\Access\Resources`

- `ActivateResourcePolicyAction` (class)
- `CredentialCeilingService` (class)
- `GuardsResourcePerimeterTrait` (trait)
- `GuardsResourceRoleWritesTrait` (trait)
- `PerimeterBuilder` (class)
- `PerimeterEvaluatorService` (class)
- `PerimeterMissingException` (class)
- `ResourceGrantContainmentService` (class)
- `ResourceGrantIntegrityService` (class)
- `ResourceGrantInventoryService` (class)
- `ResourceMaintenanceService` (class)
- `ResourceRegistryService` (class)
- `SyncResourceRolesAction` (class)
- `WriteResourceGrantAction` (class)

### `Qiick\Access\Rules`

- `CommonPasswordRule` (class)
- `ContextSpecificPasswordRule` (class)
- `ExclusiveSuperAdminRoleRule` (class)
- `RecordIdRule` (class)

### `Qiick\Access\StepUp`

- `StepUpProtectionService` (class)
- `StepUpService` (class)

### `Qiick\Access\Testing`

- `AssertsGroupTablesSchema` (class)
- `AssertsPrincipalsSchema` (class)
- `AssertsRolesSchema` (class)
- `AssertsSpatieTeamSchema` (class)
- `DirectPermissionCheckScanner` (class)
- `FakeAuthorizationResponderService` (class)
- `FakeRoleCatalogService` (class)
- `FakeTwoFactorPolicy` (class)
- `FakeTwoFactorResponderService` (class)
- `PerimeterConformanceService` (class)
- `ProbeAbility` (class)
- `ResourcePerimeterScanner` (class)
- `StepUpFixtureService` (class)
- `TrustApiGuardInConsole` (class)

The four fakes implement the app-provided authorization, role catalogue and
two-factor contracts for Testbench and product tests. Test code binds them
explicitly. Constructing one in a Laravel application outside a unit-test run
(`APP_ENV=testing`) throws a `LogicException`.

#### Step-up test fixtures

Resolve `StepUpFixtureService` from the container in a Laravel test with the
step-up state migration applied. Construction and use outside a Laravel
unit-test run throw `LogicException`. Use the real begin, verify and reset
flows when the test covers authentication itself.

- `seedAuthenticatorFailures(string $userId, StepUpMethodEnum $method, int $failures, ?string $credentialId = null): void`
  seeds one durable authenticator failure counter under the account lock.
  Pass the login identifier and an individual authenticator method. For a
  passkey, pass its credential ID. To exercise lockout, seed 100 failures.
- `authenticatorFailures(string $userId, StepUpMethodEnum $method, ?string $credentialId = null): ?int`
  reads that counter. It returns `null` when the counter is absent or has been cleared.
  Both counter methods throw `LogicException` for `PasswordAndTotp`. Use
  `Password` and `Totp` to seed or read the individual counters.
- `seedConfirmation(string $userId, string $sessionId, StepUpActionData $action, StepUpFactorsData $factors): ?string`
  prepares reusable confirmation or returns a single-use proof for the supplied
  action. Pass the product-resolved action and current factors. The fixture
  requires an eligible local method and refuses a terminated session.
- `hasRecentConfirmation(string $userId, string $sessionId): bool` and
  `isSessionTerminated(string $userId, string $sessionId): bool` inspect the
  stored reusable confirmation and session invalidation marker during their
  lifetimes. To check authorization against live route and factor policy, use
  `StepUpProtectionService`.

## Behaviour frozen at 1.0

These rules are part of the contract, not implementation details; each has a
test named in [security-checklist.md](security-checklist.md).

### First instance super-admin

`Groups\BootstrapInstanceSuperAdminAction::execute($user)` grants the first
instance super-admin through the installation's instance group. Call it inside a
verified one-time setup claim or an operator-controlled initial installer, before
signing in the new administrator. Pass a persisted active user from the
installation account directory. Seed the reserved global role for the user's
guard first. The product owns setup proof and closes setup on success.

The action takes the shared authority lock, requires unattended authority and
enforces role exclusivity. It reuses the one live instance group if it is local,
has no member rows, has no resource grant rows (when resource grants are
enabled) and carries only the reserved global role or has no role.
Multiple live instance groups or an ineligible group cause a `LogicException`.
With no live instance group, the action creates `Instance Super Admins`.

An existing direct or live group assignment, including an inactive, mixed or
scheduled holder, prevents bootstrap. Soft-deleted groups are ignored. A
successful call records a bootstrap marker that prevents another call from
granting access even if the resulting assignment later disappears. A setup
completed through another path has no marker from this action. Use the normal
authorization and step-up flow for subsequent role and group management.

With resource grants enabled, the action advances the new member's
`instance-member` epoch and calls `ResourceGrantGovernanceContract::record()`
with `instance-super-admin-bootstrap` in the same transaction. It does not call
`authorize()`, because the product's setup claim is the authorization.

A missing reserved role raises `ModelNotFoundException` and multiple matching
roles raise `MultipleRecordsFoundException`. Creating the default group raises
`UniqueConstraintViolationException` if that name is already in use at the
instance boundary.

### Resource grants

Enable `access.resource_grants.enabled` and bind `ResourceRegistryService`,
`PerimeterActorResolverContract`, `ActiveUsersContract`,
`ResourceGrantGovernanceContract` and `ResourceRoleDelegationContract`.
The registry describes managed types, resource relations, actions,
constraints and sources. The actor adapter verifies the effective principal
and coarse credential scopes before returning a context. It supplies
`ResourceCredentialWitnessData` for a credential on the grants connection.
For delegated subjects, it supplies the verified human owner's audience
names separately in `PerimeterActorData::ownerAudiences`.
Ordinary grant and enrollment actions prove containment against fresh
package grants of the verified human actor under the write lock. Product
governance and role-delegation adapters can restrict those writes further.
`ResourceRoleDelegationContract::assertPrincipalActivation()` receives the
offboarded principal's public UUID on reactivation and `null` on first
creation. The check runs under the write lock before either change.
When the package cannot prove a delegation, use a separately authorized
provisioning action. Server code fixes `isProvisioning: true`, the policy
authorizes the `provision-` operation, and the audit records the mode.
Group and role audit snapshots include the affected subject and previous
and resulting memberships or roles. The sink maps internal user keys
to pseudonymous audit references.

#### Constraint terms and provenance

The `@api` constraint operators are `equals` for typed equality,
`prefix` for whole path segments and `at_most` for an inclusive bound
in the attribute's registered order. The public envelope includes
`mode: allowlist` for equality and `access.any-of` for alternative
branches. Instituta uses all three operators. Excubia uses equality.

For relation attributes, `equals` and `prefix` match when any related row
in the candidate boundary satisfies the term. `at_most` requires at least
one related row and every related value must satisfy the bound.

Register a `ResourceConstraintCompilerContract` as `ResourceAttributeData::compiler`
for an attribute supporting `equals`. `constrain()` runs while the evaluator
builds the SQL, once for each registered comparison it builds. It receives the
Laravel query builder for one grouped WHERE clause, the operator `equals`,
and the qualified candidate and typed operand columns. Treat both column
strings as opaque identifiers and use the builder's `where`, `whereColumn`,
`whereIn`, or `whereExists` methods and `getConnection()` for subqueries.
Bind all runtime values. An empty predicate fails closed. The evaluator
still applies the complete grant, resource, organisation and registered
relation conditions. A compiler may use trusted request context, and should
produce SQL without executing a query or changing state. Access proves
delegation over the envelope and treats each compiled equality operand as an
independent predicate. A compiler must preserve that property.

`not_equals`, `not_prefix`, `at_least`, `empty`, `not_empty`, `less_than`,
`at_or_below`, `greater_than`, `at_or_above`, `contains` and custom operators
remain `@internal`, including their use with a compiler. Generated term
operators such as `constant_true` and `constant_false` are internal.

`ResourceGrantData::source`, `sourcePublicId`, `sourceSlot` and
`sourceRevision` are `@api` for the trace-only sources exercised by
Excubia. Use `new ResourceSourceData()` to register a trace-only source.
Pass its registered name, the source UUID, a nonnegative slot up to
65535 and a positive revision. The source name, UUID and slot identify the
assignment across revisions. Manual grants use `manual` with the UUID,
slot and revision omitted. `ResourceSourceData`'s live witness options
(`table`, `publicIdColumn`, `slotColumn`, `revisionColumn`,
`organisationColumn` and `principalColumn`) are `@internal`.

#### Grant inventory and credential ceilings

`ResourceGrantInventoryService::find()` looks up a grant by public UUID,
`forSubjects()` lists grants for named subjects and `forSource()` lists
grants from one source, optionally restricted to its source UUIDs. Every
grant-row read requires one exact `organisationId`. Pass
`ResourceGrantInventoryService::INSTANCE_BOUNDARY` explicitly to read
instance grants. `null` is rejected. Collections are ordered by grant
issuance, oldest first. These trusted server-side reads use the default
write connection and apply no user policy.
`ResourceGrantData::subject` and `forSubjects()` use public UUIDs for
principals, groups and roles. An audience uses its registered name.
Use `WriteResourceGrantAction::withinTransaction()` when reconciliation
combines multiple reads or writes. It supplies the default connection with
the Access writer lock held and verifies the registry revision before the
callback. Grant methods still run their regular governance checks.
These readers can also be used with evaluation disabled if the grant schema
is installed.

Each `ResourceGrantInventoryData` contains the public grant UUID, a
`ResourceGrantData` with decoded canonical constraints and original
provenance, and the UTC revocation instant and reason, when present. JSON
object keys are unordered on every engine. An unrevoked row may still be
scheduled or expired. `sourceSlots()` is instance-scoped maintenance data
and operates across organisations because the source tuple has no
organisation component. It returns only the source UUID, slot and highest
applied revision, even after pruning. The result carries no grant rows,
subject data, constraints or retirement reasons. Revocation reasons on
retained grant rows are exact caller-supplied strings.
Use a distinct reason for supersession and preserve explicit revocation when
reconciling. `replace()` alone does not classify the reason or make it safe
to recreate a deleted grant. Retired and expired rows may disappear after
`access.resource_grants.prune_days`, or earlier on erasure or group deletion.
If the distinction must outlive grant retention, persist it in the product's
governance sink. Treat a slot with missing history as already applied and
never infer permission from its high-water mark.

Use `ResourceGrantData::roleBinding($rolePublicId)` to add the public
`access.role-binding` version 1 allowlist envelope to an enumerated ceiling
arm's top-level constraints. Supply a role public UUID. The binding requires
the selected role's live matching authority. The writer also checks the
subject type and normal grant rules.

`CredentialCeilingService::inspect()` validates and returns the unrevoked
arms of an available ceiling, including their original time windows. It
reads from the primary connection without acquiring the writer lock and
fails when the stored predicate or its materialized terms disagree.
`rebind()` verifies the original profile again under the writer lock and
moves every enumerated arm to a distinct ceiling in the same boundary
with no unrevoked arms. Revoked history can remain on the destination.
It preserves predicates, action, scope, windows, metadata and
source slots, advances sourced revisions, and retires the original rows
through the audited writer. Owner-equivalent profiles require separate
provisioning. The product authorizes the credential move and keeps the
credential update and previous principal's retirement in the same outer
transaction on the default grants connection. Read-only previews can use
`inspect()` directly. Repeat the inspection and all product reads that the
confirmation depends on under `withinTransaction()` before moving the key.

Resolve `ResourceGrantInventoryService` from the container for live reads.
`ResourceGrantInventoryService::forEffectiveActor($actor, $resourceType, $at)`
lists live actor-side allow grants in the actor's exact boundary, in issuance
order. It checks active principal and owner links, the grant and membership
windows, the selected guard and source provenance. Subject IDs in the returned
`ResourceGrantInventoryData` records are public UUIDs or audience names.
Use these rows for display. Authorization still uses the perimeter evaluator
to apply the record, action, owner and credential constraints.

Products with their own ceiling reconciliation can call
`ResourceGrantIntegrityService::matchesStoredTerms($resource, $constraints, $storedDigest, $storedTermCount, $storedTerms)`
to verify the decoded constraint against the digest, count and ordered term
rows from the same grant. Read the rows in branch, requirement and position
order. Query-builder row objects and their associative array equivalents are
accepted. Use the same transaction and authority lock as the credential write.

#### Governance callbacks

`authorize()` runs inside the management transaction before its write. Its
operation names are `create`, `provision-create`, `revoke`, `activate-registry`,
`bypass-migration`, `bypass-erasure`, `bypass-maintenance`, `role-sync`,
`group-membership`, `group-member-removal`, `group-role-sync`, `group-restore`,
`group-delete`, `group-force-delete` and `principal-activation`. The provisioning variants
`provision-role-sync`, `provision-group-membership`, `provision-group-role-sync`,
`provision-group-restore`, `provision-group-member-removal`, `provision-group-delete`,
`provision-group-force-delete` and `provision-principal-activation` identify
explicit server-side provisioning. For organisation groups, a system job or
an API actor with a verified credential UUID can use the removal variants
when product governance authorizes the operation. These actors have no
super-admin management authority. Instance-group writes require a current
human super-admin.
`assertDelegable()` runs for ordinary grant creation after the package
containment check. Authorization may run even for a replay or no-op.

`record()` is synchronous under the write lock. Use its supplied connection
for transactional evidence or mirrors. An exception aborts the encompassing
operation. The grant operations have these shapes and timing.

| Operation | Before | After | Timing |
| --- | --- | --- | --- |
| `create` | `null` | Grant fields and `is_provisioning` | After inserting the row and terms and advancing the revision and epoch. A replay has no record. |
| `revoke` | Original grant fields | Grant fields with `revoked_at`, `revoked_by_public_id`, `revocation_reason` and `updated_at` changed | After updating the row and epoch, while the retired row is still readable. An already-retired or missing row has no record. |
| `prune`, `group-grant-removal` | Original grant fields | `null` | Before deleting the grant and its terms. |
| `erase` | `public_id`, `organisation_id`, `source`, `source_public_id`, `source_slot` | `null` | Before deleting the grant and its terms. The reduced snapshot keeps predicates and subject identities out of erasure audit. |

The grant fields include `public_id`, `organisation_id`, `subject_kind` and
`subject` (the corresponding public UUID or audience name),
`resource_type`, `scope_kind`, `scope_public_id`, `action_kind`, `action_key`,
`action_version`, `effect`, the JSON `constraints`, `starts_at`, `expires_at`,
and `source`, `source_public_id`, `source_slot`, `source_revision`. Grant
snapshots include `created_by_public_id`, `revoked_by_public_id`, `created_at`
and `updated_at`. User attribution is null when no public UUID is available.
Use nullable fields as such and allow for integer representations from the SQL driver. A
replacement records `revoke` followed by `create` in one transaction.
`ResourceGrantCreatedEvent` and `ResourceGrantRevokedEvent` are delivered
after the outermost commit, independently of synchronous audit.

Role and group `record()` calls use the corresponding unprefixed operation
after writing. A role snapshot has `organisation_id`, `subject_public_id`,
`is_provisioning` and `role_public_ids`. A group snapshot has `public_id`,
`organisation_id`, `is_deleted`, `role_public_ids`, `member_public_id`, `membership`
(`starts_at` and `expires_at` or `null`) and `is_provisioning`. A forced
deletion has a null after snapshot. `activate-registry` records before and
after `revision` values after switching. `bypass` records a null before and
`organisation_id`, `resource_type` and `reason` after, before maintenance runs.
`instance-super-admin-bootstrap` records a null before and the group snapshot
of the new member after, once the instance group, its reserved role and the
membership are written and the member's epoch advances.
`principal-activation` records after the member principal is created or reactivated
and its epoch advances. The before snapshot is null on creation or contains
`public_id`, `organisation_id` and the prior `deactivated_at` on reactivation.
The after snapshot uses the same keys with `deactivated_at` null and adds
`is_provisioning`. Provisioning uses the same record operation.

#### Evaluation and storage

`PerimeterEvaluatorService` returns the authorized SQL relation for
list, search and export, plus record and field queries. The builder returned
by `PerimeterConstraintData::query()` exposes `access_authorized.record_key`
for registered types. It includes `access_authorized.boundary_key` for a type
with an organisation column and `access_authorized.field_key` for a type
with a field column. Pass a name registered in `ResourceTypeData::candidateTables`
as the optional second argument to `constraintFor()` to authorize a
subset of that resource from a dedicated table or view. The subset must
expose equivalent resource keys, boundaries, field keys, direct scopes and
attribute values. Use the same registered name and action for its grants.
`access:check` checks the projected columns on the writer. See the
[candidate relation contract](resource-grants.md#query-and-field-apis).

Use `orderedKeys()` for a keyset page. For sparse equality policies, register
`ResourceTypeData::pageIndexAttribute` and `pageIndexName` for a composite
index on the tenant, attribute and record columns. `ResourceAttributeData::pageIndexName`
names that index directly on each built-in equality or ordinal attribute.
Ordinal bounds expand over the registered finite `order` to look up covered
values. Use typed columns whose equality collation matches their operands.

For sparse paths, register `pagePrefixAttribute`, `pagePrefixRelation` and
`pagePrefixIndexName`. The relation contains each record's complete path
and every ancestor obtained by removing whole path segments. Its
`scopeColumn` contains the exact prefix. Index the boundary, prefix and
record columns together and maintain the relation in the same transaction
as the resource path. Register the ancestor relation for resources that
need consistently sparse pages across several independently granted prefixes.
It looks up each prefix separately. A direct prefix attribute can use a
binary-collated index on the resource table's boundary, path and record
columns. Its range spans the active prefix operands, so widely separated
prefixes can still cover many paths.

Within a grant branch, a registered equality requirement drives candidate
selection ahead of prefix and ordinal terms. Alternative branches keep
their own lookups. Branches with no usable anchor use the ordered resource
index, so a custom predicate or an unindexed column has a data-dependent
cost. The final perimeter checks every required term on the actual resource
and deduplicates authorized keys before applying the page limit.

Authorization SQL uses the current transaction connection. A reusable,
nonlocking primary connection compares committed epochs for the reader's
boundary and dependency subjects with the transaction snapshot. The probe
reconnects if its connection drops. Budget one additional database session per
worker and connection used for these freshness checks. Instance-group membership and role changes
are checked for affected readers across tenant boundaries. A
relevant change raises SQLSTATE `40001`. Retry the whole transaction to
see the new policy. An unrelated subject or tenant leaves that snapshot
valid. Protected writes serialize on the instance-wide Access write mutex.
For product credential, role and authority transactions,
`AccessAuthorityLockService::assertCommittedIsolation($connection)`
checks isolation before the transaction begins. Call
`AccessAuthorityLockService::acquire($connection)` first inside the
transaction, before domain locks or snapshot reads. For a check which only
needs to serialize with writes, pass `shouldAdvance: false`. Retry the whole
transaction on SQLSTATE `40001`. Acquiring the lock requires an open transaction.

Use
`GuardsResourcePerimeterTrait` on protected Eloquent models and attach a
`PerimeterRequestData` with `forPerimeter()`. An unscoped read or queue
restoration fails closed. Product queue payloads carry public record IDs.
Use separately authorized SQL relations to compose joins, unions and
subquery projections. A protected model builder refuses raw `getQuery()`.
Its `toBase()` query supports reads and refuses mutations.
Registered write adapters check the existing relation and pass a single
typed SQL candidate to `allowsProspective()` in the same write transaction.
Use role-write guards on subject models and `SyncResourceRolesAction::execute()` for
Spatie pivots. Product tests register production entry points and independent
expected observations through `PerimeterConformanceService`. Scan product
queries including legacy ACL tables retained for rollback.

The package loads `resource_grants`, `resource_grant_terms`,
`resource_grant_source_slots`, `resource_grant_epochs` and
`resource_grant_registry` with `access.resource_grants.migrations`
enabled. Products retaining their own migrations use
`access-resource-migrations` and disable the package migration loader.
`GrantEffectEnum` defines `allow` and `deny`, stored as case-exact strings.
The current writer accepts only `allow`. A matching effect other than `allow` fails closed on read.
Activate a reviewed registry with `ActivateResourcePolicyAction`.
Readers and writers using a different revision fail closed.
`access:prune-resource-grants --dry-run` counts eligible rows.
The daily schedule is controlled by `access.resource_grants.schedule`.
Retention defaults to 365 days and can be extended with
`access.resource_grants.prune_days`.
Expired memberships, soft-deleted groups, principal tombstones, epoch counters
and source slot high-water marks remain in storage until the product explicitly
retires them. Source slot marks continue to block stale replays after grant
pruning.

- **`Gate::before` order**:
  no user → abstain; an inactive account → deny; a bound actor that is not the Gate user → abstain; an
  API actor → abstain; a Policy-backed ability → abstain;
  super-admin → grant; a vocabulary permission with **no arguments** that
  the resolver grants → grant; otherwise abstain.
  Products supply their active-account query through `ActiveUsersContract`.
  The scoped resolver loads activity before granting roles or permissions and
  includes it in batch preload. Activity is cached for the request or job and
  invalidated on model saves and deletes. Call `forget($user)` after a raw
  activity update in the same scope. Use fresh owner-ceiling checks for API
  credentials. Other authenticatable types use their own activity rules.
  `GateBefore` is the one registered callback; the externa compatibility
  switches were removed before 1.0, and a published config that still sets
  them to a non-default value stops the boot.
- **Super-admin stands alone** (decision
  [2026-11-26](decisions/2026-11-26-super-admin-key-ceiling.md), Excubia
  #474). `isSuperAdmin()` is false for a holder of super-admin and any other
  role, in any team, direct or through a live group. Such a holder keeps only
  the other roles, and `SuperAdminBypassWithheldEvent` is dispatched. With
  teams on, a group source without `ListsAllGroupRolesContract` withholds every
  bypass. `SuperAdminGuard::isProtectedFrom()` protects both effective and
  scheduled instance super-admin assignments. `ExclusiveSuperAdmin::write()`
  locks every affected user and rolls back an unauthorised promotion or a
  role conflict. A conflict includes effective and scheduled grants through
  the package group source. An actor needs super-admin management authority
  when a scheduled instance grant exists before or after the write. Without
  an actor, the write has that authority only while nobody acts: no actor is
  bound or reported by the actor resolver, and the default guard has no user.
  Products must pass the actor explicitly in three cases where a person acts
  but `null` stays trusted by design: an async job dispatched from a web
  session (only API actors are stamped on jobs), a user signed in on a
  non-default guard without `Auth::shouldUse()`, and a default-guard session
  not yet resolved on a route without auth middleware.
- **Owner ceiling of an API actor** (`isWithinOwnerCeiling()`): for an
  ordinary owner, the permissions assigned to them (direct and group). For a
  super-admin owner, the whole vocabulary: never the Gate bypass, and never
  a permission outside the vocabulary. That last exclusion belongs to the
  super-admin ceiling only (decision
  [2026-11-26](decisions/2026-11-26-super-admin-key-ceiling.md)). The
  ceiling is cached for the scope unless called with `shouldBypassCache: true`. The
  package's use sites (`EnsureUserHasPermissionMiddleware`,
  `AuthorizesWithPermissionTrait`, `PrincipalCeiling::allows()`) always read it
  fresh. The two middleware sites also intersect it with the credential's
  scopes.
- **`PrincipalCeiling::allows($principal, $permission)`** checks the ceiling
  only. It takes no scopes, so the product's key authorizer checks the key's
  scopes itself. The ceiling is the one of the user behind the nearest
  `user` principal of an active owner chain in one organisation, read in
  that organisation. An unowned service, a chain that leaves the
  organisation or reaches an instance type first, and a missing user give
  an empty ceiling.
- **Group memberships** count only for exactly the member model class on the
  default connection and for groups that are live (C7). On a fresh read,
  `starts_at` must be null or at or before the current time, and `expires_at`
  must be null or later than the current time. Group super-admin
  grants require `is_instance` (C30).
- **Principals:** `principals.user_id` is `ON DELETE RESTRICT`, so a user
  with principals is deleted only through erasure. `deactivate()` changes
  an active principal only and never rewrites an inactive one's reason or
  cutoff. `markErased()` (type `user` only) sets the reason to `Erased` on
  an active or inactive principal and keeps the cutoff of one that was
  already inactive. It leaves an `Erased` tombstone unchanged, and it keeps
  the user link (a soft-delete tombstone). No call reactivates an `Erased`
  principal, so restoring the user does not bring its principals back.
  Erasure itself anonymises the row and clears that link. `isActive()` follows at
  most eight principals, the subject included.
- **Principal narrowing:** Bind the `@api` `PrincipalNarrowingContract` to
  retire access mirrors synchronously. Access provides a no-op default for
  products without a mirror. A product binding runs after `deactivate()`,
  `markErased()` or the write phase of `AccessEraser` narrows the principal
  subtree, with the lifecycle mutex and principal row locks held. The
  `access_locks` table must be on the principal connection. Each invocation
  receives the organisation (null for instance scope) and before/after maps
  keyed by affected principal public IDs, including owned service, agent and
  ceiling principals. The maps contain type, owner principal ID, UTC
  deactivation cutoff and reason. Implementations must support retries and
  use the supplied connection for every write. Throwing rolls back the
  mirror, principal and epoch changes together. Dry runs skip the hook.
  From 1.0, adding a method, changing the signature of `narrow()` or making
  an incompatible change to the `PrincipalState` map shape requires a major
  release. New optional capabilities can use a separate opt-in interface.
  `PrincipalDeactivatedEvent` is published after the outermost transaction
  on the principal connection commits.
- **Export (F37):** `Export\AccessExporter::export($userId, $userPublicId,
  $publicIds = [], $organisationId = null)` reads the stores `AccessEraser`
  writes, in the same organisation scope. `$publicIds` are checked like the
  eraser's but never make a record the person's: principals belong to the
  person through their stored user link only. It returns
  `store => {basis, rows}` with `basis` `observed` for every store, rows of
  JSON scalars, dates in RFC 3339 UTC, and no other person's user id. Records
  that belong to the person are exported in full; records they only acted on
  for someone else (a principal they created, a membership they granted) are
  references: public id, what they did, when. The export excludes encrypted
  step-up state. It contains short-lived verification material and internal
  security counters. Full account erasure still removes it. Export writes
  and logs nothing.
- **User deletion** goes only through the product's erasure orchestrator,
  which calls `Erasure\AccessEraser`; `1.0.0` ships nothing deprecated.
- **Boot fails closed** on a missing required binding, Spatie's
  permission check method on or its events off, an unclassified
  guard, a connection that reports another name, an Eloquent group member
  model on another connection while the package `GroupRoleSourceContract` is bound
  (#59), and an invalid `access.*` value (#60). Group roles of a member on
  another connection are refused at lookup time as well.

## Config keys

`config/access.php`, published with the `access-config` tag. The keys and
their meaning are public; renaming or removing one is a breaking change.
Boolean keys keep the Laravel config style, and 27 public classes
keep their names without a role suffix: see
[ADR 0011](adr/0011-keep-established-public-names-at-1-0.md).

| Key | Default | Meaning |
| --- | --- | --- |
| `access.api_guards` | `[]` | Guards whose users are API actors |
| `access.web_guards` | `['web']` | Interactive session guards; every guard is in one of the two lists |
| `access.trust_api_guard_in_console` | `false` | Tests only: honour the API-guard signal in console |
| `access.permission_enum` | `null` | The product's PermissionEnum for `SpatiePermissionVocabulary` |
| `access.migrations.groups` | `true` | Load the package group migration |
| `access.migrations.principals` | `true` | Load the package principals migration |
| `access.migrations.locks` | `true` | Load the `access_locks` migration (the super-admin mutex SuperAdminGuard and ExclusiveSuperAdmin need) |
| `access.principals.model` | `Principal::class` | Principal model (a subclass is allowed) |
| `access.principals.types` | `user`, `service`, `agent`, `ceiling` | Principal types the product uses |
| `access.principals.organisation_required` | `false` | Organisation CHECK on principals; read when the migration runs |
| `access.principals.instance_types` | empty | Singleton instance-level types; read when the migration runs |
| `access.users_table` | null (the users model's table) | Users table for the foreign keys of `user_group_user.user_id`, `user_group_user.granted_by`, `principals.user_id` and `principals.created_by`, and for the erasure check |
| `access.group_member_model` | null (`auth.providers.users.model`) | The only model that gets group roles |
| `access.resource_grants.enabled` | `false` | Enable the resource grant and perimeter integration |
| `access.resource_grants.migrations` | `true` | Run the resource grant migrations when the integration is enabled |
| `access.resource_grants.prune_days` | `365` | Days to retain expired or revoked grants, with a minimum of 365. More than 36500 (one hundred years) counts as 36500 |
| `access.resource_grants.schedule` | `true` | Schedule grant pruning when the integration is enabled |
| `access.step_up.enabled` | `false` | Register browser identity confirmation routes and state |
| `access.step_up.guard` | `web` | First-party Laravel session guard for confirmation |
| `access.step_up.oidc_mfa_acr` | empty | Exact issuer URLs mapped to non-empty lists of provider MFA assurance values |
| `access.step_up.oidc_clock_skew` | `30` | Maximum provider exchange clock skew in seconds |
| `access.passwords.policy` | `strong` | `PasswordPolicyEnum` value of the rule the package registers as `Password::defaults()`: `strong` (15), `medium` (12), `weak` (8, only with MFA enforced) |
| `access.passwords.breach_check` | `false` | Add the Have I Been Pwned k-anonymity range check to that rule |
| `access.passwords.mfa_required` | `false` | The product requires a second factor at every password sign-in; `medium` and `weak` need it |
| `access.passwords.context_words` | `['qiick']` | The product's own words a password may not be a disguised form of, next to `app.name` and the account's email (whole and its local part), name and username (NIST SP 800-63B-4 context-specific words); words under four letters are skipped |
| `access.two_factor.exempt_route_names` | `logout`, `security.*`, `two-factor.*`, `passkey.*`, `password.confirm*` | Boot refuses a bare `*`. Routes `EnsureTwoFactorIsEnabledMiddleware` skips |

Set guard classifications and the permission enum in the product's
`config/access.php`.

## Commands

| Command | What it does |
| --- | --- |
| `access:check` | Deploy check (F2, #62): the boot checks, the permission resolver, and the default connection (write PDO) with the Spatie tables, the group tables and `principals` when its migration is on; one line per problem, exit 1 on any. A warning, such as an unbound `ActiveUsersContract`, does not change the exit code. Read-only. A boot check that fails stops every Artisan command first, this one included, with the same message |
| `access:prune-resource-grants {--dry-run}` | When resource grants are enabled, prune grants past the `access.resource_grants.prune_days` retention window. `--dry-run` counts eligible grants without deleting them. |
| `access:prune-step-up {--dry-run}` | When step-up is enabled, prune expired confirmation state. `--dry-run` counts affected account rows. |

## Other names products depend on

| Name | What |
| --- | --- |
| Queue payload key `qiick_access` | `{kind, credential_uuid}` of the API actor, stamped by `ActorPayloadStamper` and read back in the worker |
| `qiick-standards.json` `access.direct_checks` | Listed direct `hasPermission()` sites for `Testing\DirectPermissionCheckScanner`: `site`, `reason`, `decision`, `review_by` |
| Probe ability `qiick-access-probe` | `ProbeAbility::NAME`, for tests |
| Translation keys `access::passwords.common`, `access::passwords.context_specific`, `access::passwords.hashed`, `access::passwords.guidance` | The blocklist and context-word messages and the length guidance (`:min`, `:max`), shipped in en, de and it |
| Translation keys `access::roles.names_required`, `access::roles.super_admin_exclusive` | Role-list validation messages in en, de and it |
| Translation keys `access::record_ids.integer`, `access::record_ids.uuid`, `access::record_ids.list` | Record ID validation messages (`:attribute`) in en, de and it |
| `hashing.driver` = `argon2id` | The provider hashes NFKC-normalised passwords and verifies eligible legacy bcrypt and raw Argon2id hashes. A successful sign-in upgrades a legacy match when `hashing.rehash_on_login` is enabled. |
| `Passwords\PasswordSignInTimeboxService` | `authenticate()` runs a custom password sign-in callback returning a user or `null`. Pads failures and exceptions to the `auth.timebox_duration` budget when the callback completes within it. The budget defaults to 500 ms and is bounded to 500 ms–5 s. See [Password sign-in](adoption.md#password-sign-in). |

## Middleware and validation rules

The package registers no middleware alias; products register these classes
themselves (see [adoption.md](adoption.md)).

| Class | Use |
| --- | --- |
| `Http\Middleware\EnsureUserHasPermissionMiddleware` | `->middleware(EnsureUserHasPermissionMiddleware::class.':<permission>')` on routes |
| `Http\Middleware\EnsureTwoFactorIsEnabledMiddleware` | On the web stack; skips `access.two_factor.exempt_route_names` |
| `Http\Concerns\AuthorizesWithPermissionTrait` | FormRequest `authorize()` with the same decision |
| `Rules\ExclusiveSuperAdminRoleRule` | Role list validation: super-admin never combined with another role |
| `Rules\RecordIdRule` | `RecordIdRule::integer()` / `uuid()`: one submitted record ID, accepted exactly as `RecordIdParserService` reads it (see [Record IDs](../README.md#record-ids)) |
| `Rules\CommonPasswordRule` | Rejects a password in the shipped blocklist; part of `PasswordPolicyService::rule()` |
| `Rules\ContextSpecificPasswordRule` | Rejects a password that as a whole is a context-specific word (`app.name`, `access.passwords.context_words`, the words a product passes to `rule()`, and the account's email, whole and its local part, name and username) plus separators, digits, symbols and common substitutions; the account is the signed-in user and the validated data, or the owner given to `forAccount()`; part of `PasswordPolicyService::rule()` |

## Events and exceptions

| Type | When |
| --- | --- |
| `Events\InstanceSuperAdminBootstrappedEvent` | After the outer transaction commits a first-admin bootstrap. `groupPublicId` identifies the instance group and `userPublicId` gives the user's stored UUID when available. |
| `Events\PrincipalCreatedEvent` | After commit when `forMember`, `createService` or `instance` creates a new principal. `principal` is a `PrincipalData` snapshot. |
| `Events\PrincipalDeactivatedEvent` | After commit, once per `deactivate()` or `markErased()` call. `principal` is a `PrincipalData` snapshot. `reason` reports the stored deactivation reason. `markErased()` records `Erased` while retaining the user link and original cutoff. `ownedIds` lists the public IDs of directly and transitively owned principals so listeners can revoke their keys. |
| `Events\SuperAdminBypassWithheldEvent` | When a mixed super-admin holder's bypass is first withheld in the current scope. `userPublicId` is the UUID from the user's stored `public_id`, or null when the user has no such UUID. |
| `Principals\UserHasPrincipalsException` | An Eloquent hard delete of a user who still has principals (erase them first through `AccessEraser`); other deletes fail on the restrict foreign key |

Both principal events capture `PrincipalData` when the directory performs
the operation. It contains `publicId` (the principal UUID), `kind`,
`organisationId`, `ownerPrincipalId`, provenance (`source`,
`sourceConnectionPublicId`, `externalId`) and nullable
`DateTimeImmutable` values (`createdAt`, `expiresAt`, `deactivatedAt`).
Listeners receive the snapshot only after the surrounding transaction
commits. A rollback discards the event.

Other refusals use PHP's own exceptions: `InvalidArgumentException` for a
wrong argument (an unknown principal type, an owner in another organisation),
`LogicException` for a state the design forbids (an erased principal, a user
row left after erasure), and `RuntimeException` for boot checks. Products
match on the class, never on the message.

`Events\SubjectErasedEvent` is dispatched by `Erasure\AccessEraser` after a
real (not dry-run) erasure commits.

## Tables

### Migrations

| Set | Files | Switch |
| --- | --- | --- |
| Groups | `database/migrations/groups/2026_11_22_115900_require_roles_table_for_user_groups.php`, `database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php` | `access.migrations.groups` |
| Principals | `database/migrations/principals/2026_11_24_100000_create_principals_table.php` | `access.migrations.principals` |
| Locks | `database/migrations/locks/2026_12_01_000000_create_access_locks_table.php` | `access.migrations.locks` |
| Resource grants | `database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php` | `access.resource_grants.migrations` |
| Step-up | `database/migrations/step-up/2026_12_13_000000_create_access_step_up_states_table.php` | `access.step_up.enabled` |

The migration files freeze at the first RC or stable tag, whichever comes first.
`access-migrations` publishes groups, principals and locks.
`access-resource-migrations` publishes the optional resource grant set.
Step-up loads its migration when enabled and has no publish tag.
Both tags preserve migration basenames and timestamps. Apply the host's user
and Spatie role schemas before the package migrations. Resource grants require
the group and principal tables.
`access-permission-migrations` publishes Spatie's own permission migration as
`2026_11_22_000000_create_permission_tables.php`, so it runs before the group
tables. It never adds a second copy: an existing
`*_create_permission_tables.php` is kept, and `vendor:publish --all` leaves the
file to Spatie's tag. On MySQL, MariaDB and PostgreSQL the
first group migration stops with this instruction when the roles table is
missing.

The package owns `user_groups`, `user_group_user`, `user_group_role`,
`principals` and `access_locks` (the super-admin mutex row); their names are
fixed. The optional set owns `resource_grants`, `resource_grant_terms`,
`resource_grant_source_slots`, `resource_grant_epochs` and
`resource_grant_registry`. Products own the published Spatie tables. The
resource grant migration adds or backfills `roles.public_id`. `Testing\AssertsRolesSchema`
checks that public identifier and the product's role columns.
The step-up module owns `access_step_up_states`. Its columns are
`account_key` (the primary key), `payload` (encrypted state), and
`expires_at` (the next expiration, if any).

- **Dates.** Every date column in the package tables uses `dateTime`. Values are UTC.
- **Soft-deleted groups free their keys:** `user_groups.deletion_key` is a
  stored generated column, `''` while a group is active and its `public_id`
  once `deleted_at` is set. Both unique keys end with it
  (`organisation_key, name, deletion_key` and
  `organisation_key, source, source_connection_key, external_id, deletion_key`), so a deleted
  group's name and identity-provider `external_id` can be used again.
  `Testing\AssertsGroupTablesSchema` accepts the keys with or without it. A
  product that owns these tables may keep deleted names reserved within each
  organisation. The group-name key must allow reuse in sibling organisations.
- **Source connection.** `user_groups.source_connection_public_id` identifies
  the product's source connection. The generated `source_connection_key`
  maps a null connection to `''` so the source's default slot stays unique.
- **Principal provenance.** Nullable `source`, `source_connection_public_id`
  and `external_id` reserve a provisioning identity, unique within each
  organisation and source connection. A null connection uses the source's
  default slot. The principal directory exports and clears these fields for
  subject and owned records during export and erasure respectively.
- **Case-exact identifiers.** `user_groups.external_id`, `principals.external_id`
  and provisioning `source` columns use a NO PAD binary
  collation on MySQL (`utf8mb4_0900_bin`) and MariaDB (`utf8mb4_nopad_bin`),
  so `'abc'` and `'abc '` differ on every engine, as on PostgreSQL and
  SQLite. Provisioning source names allow up to 96 characters.
- **Row formats.** `resource_grants.schema_version` versions the grant
  envelope, which includes canonical `constraints` and `predicate_digest`.
  Groups, memberships, role links, principals and locks keep relational
  fields and product-owned metadata. See
  [the decision for those tables](decisions/2026-12-01-no-schema-version.md).

Extend `Groups\UserGroup` for product relationships and register a subclass
of `Groups\UserGroupPolicy` for the product model. See the
[shared group and principal contract](resource-grants.md#shared-group-and-principal-contract)
for policy mapping, the organisation scope, and name validation.
Product migrations can use `AccessSchema::usersTable()` for foreign keys to
the configured users table. Products owning the principals migration call
`UserDeletionProtectionService::register()` in their provider's boot method.
Registration is idempotent and keeps Eloquent's principal-aware deletion guard.

Use `UserGroup::members()` for the team-aware group membership relation and
its pivot metadata. A product still using a legacy group relation can retain
its legacy branch while using `members()` for the package-backed branch.

When resource grants are enabled, use `WriteResourceGroupAction::addMember()`,
`removeMember()`, `syncRoles()`, `restore()`, `delete()` and `forceDelete()`
for their corresponding group operations. Use
`WriteResourceGroupAction::syncMembershipAndRoles($group, $memberKeys, $roleKeys)`
to replace both sets atomically with the normal group authorization, audit and
invalidation. Pass lists of persisted model keys, each equal to the stored
key when both are compared as strings: `2` and `'2'` match user 2, `'02'` does
not. A key that does not match exactly one user throws a `LogicException`. Existing memberships retain their windows. The delegation
hook receives the new role set for each new member. The group
builder guards lifecycle and boundary columns in updates, upserts and
counter operations. Membership and role relationships
guard their pivot mutators and direct pivot model saves and deletes.
In the user model's `groups()` method return `UserGroup::groupsFor($this)`
or call `groupsFor()` on the product's group subclass. Pass each actual reverse
relation to `PerimeterConformanceService::assertGuardedUserGroupRelation()`
in its conformance suite. The user-side relation supports reads and directs
assignment writes to the group action.

### Unsupported write paths

Raw SQL and query-builder writes such as `DB::table()`, `toBase()` and
`newPivotQuery()` run outside the Eloquent group guard. Use
`WriteResourceGroupAction` for lifecycle and assignment changes. Include
`user_groups`, `user_group_user` and `user_group_role` in the protected-table
list passed to `ResourcePerimeterScanner` in product CI. The scanner flags
table literals, raw query escapes and dynamic table calls for review.

## Error codes

The package defines no HTTP error codes: denials go through the product's
`AuthorizationResponderContract` and `TwoFactorResponderContract`.

## Step-up confirmation

For the opt-in module, the [step-up integration guide](step-up.md) lists
the public route names, response codes, storage and config keys. Its PHP
surface is `StepUpProductContract`, `StepUpService`,
`StepUpProtectionService`, `RequireStepUpMiddleware`,
`StepUpActionData`, `StepUpFactorsData`, `StepUpIdentityData`,
`StepUpConfirmationData`, `StepUpResponseData`, `StepUpMethodEnum` and
`StepUpRequirementEnum`. `StepUpService::begin()` and `verify()` return a
`StepUpResponseData`: read its `status` and `body`.

When revoking database-backed browser sessions, call
`StepUpService::lockAccountState($userId)` in the same default-connection
transaction, before locking or deleting session rows. The call throws
`LogicException` outside that transaction. Use
`StepUpService::invalidateSession()` to terminate each confirmation state.
Use the public browser flows and `resetAuthenticator()` or `invalidateSession()`
to exercise step-up behavior in product tests.

For factor replacement, the configured step-up adapter can implement
`StepUpFactorRecoveryContract`. Its `factorRecovery()` returns null for actions
that cannot use recovery, or `StepUpFactorRecoveryData` with the current
factor policy, optional replacement purpose, preflight flag, and an optional
`StepUpSignInRecoveryReceiptData`. Accept a saved recovery code only to
replace a lost factor. After a successful recovery-code sign-in, mint one
random receipt ID and keep that ID in trusted session state for the whole
replacement flow. The product owns the action and all eligibility rules.

`StepUpService::confirmFactorRecovery($request, $context, $code)` returns a
`StepUpResponseData` with status 200 and `proof`, `method` and `expires_at`,
or 403 for denied requests, 422 for rejected codes and 429 when throttled.
A rejected code counts toward the same session and recovery-code
authenticator failure limits as `verify()`. At the session limit the response
is 401 with `step_up_session_terminated` and the browser session ends; at the
authenticator limit it is 429 with `step_up_verify_authenticator_locked`. A
correct code clears the authenticator counter.
Send the proof in `X-Step-Up-Proof`.
`StepUpService::consumeFactorRecovery($request, $action, $mutation)` returns
the mutation response, a 204 for an authorized preflight, or null when recovery
does not apply. Both methods resolve the live browser account. Proof use and
the mutation share the account lock and transaction. A thrown mutation
failure rolls back proof consumption. The package revokes no credentials:
the product's mutation must revoke the person's own API keys and OAuth grants
and end their other sessions. Organisation, service and agent credentials stay
valid. Recovery assurance expires at the
shorter of the action's freshness limit and the package's five-minute limit.
The product still applies its route
authorization and any regular step-up fallback.

## Deprecation policy

From `1.0.0-rc.1` the public API is everything this page lists. Code tagged
`@internal` carries no promise.

- A public name or behaviour is removed only in a major release.
- It is first deprecated in a minor: `@deprecated` with the major that
  removes it and the replacement, a `Deprecated` entry in the CHANGELOG and
  a note in `UPGRADING.md`. It keeps working for at least one minor release before the
  major that removes it.
- A security fix may tighten behaviour in a patch or minor (a boot check
  that now fails, a check that now denies). It is listed under `Security` in
  the CHANGELOG with the steps to adopt it in `UPGRADING.md`.
- **Interfaces evolve by addition only.** Every interface in
  `Qiick\Access\Contracts` is *implemented by the app* (bound in the
  product's container, some with a package default it may replace): adding
  a method to one breaks every implementation, so it is a major change. A new
  capability comes as a new optional interface the implementation may also
  implement, as `ListsAllGroupRolesContract` does for
  `GroupRoleSourceContract`. The package supplies the default implementation of
  `PrincipalDirectoryContract`, which products can replace.
- The RC freezes published migrations. Later schema changes require a new
  additive migration and a tested, lossless upgrade path.
- Before `1.0.0` (`0.x`), a minor may break; each break is recorded in
  `UPGRADING.md`.
