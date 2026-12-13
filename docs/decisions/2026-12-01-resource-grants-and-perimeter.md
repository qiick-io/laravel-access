# 2026-12-01: Resource grants and one perimeter evaluator

Proposed for design re-review before the Laravel Access release candidate.

## Decision and scope

The 2026-11-22 design (§1, R6 and §15) assigns resource ACLs to products.
The 2026-12-01 access-grants brief recommends path A, leaving grants in
Instituta. This proposal supersedes that recommendation and the earlier
ownership decision for resource grants once approved. It takes path B
under the fleet requirement to avoid later rewrites of permissions,
grants and credentials. R6 still prohibits a product hook that can
grant through `Gate::before` and a second credential scope parser.

Adopt the [shared contract](../resource-grants.md). Laravel Access owns
one positive SQL evaluator, canonical grants with indexed terms, live
principal/group/role/audience subjects, required enforcement, credential
ceiling principals and the conformance kit. Policies call protected
queries or the same evaluator. Products register typed facts and scopes.
Spatie roles remain live audience membership and coarse permissions
remain prerequisites. A resource grant remains the positive authority.

The design represents Instituta's owner-only organisation subtree and
ordinal visibility, Excubia's live project groups and everyone audience,
Signaculum's versioned membership source with live role liveness, and
Externa's role-based collection, field and file policies without copying
rules per member. Externa canonicalizes each legacy logical role rule
once at cutover. Its authority then lives in the grant store. Raw
legacy role matrices stay only as the conservative rollback mirror.

Adopt the shared `UserGroup` model and `UserGroupPolicy`. Keep the
restrictive user FK and make `principals.owner_principal_id` restrictive
before freeze, with ownership driven by principal type. Externa's
rollback reader and additive group rehearsal are required before the
corresponding schema freeze and product activation. Instituta adopts
package groups/principals before the RC. Resource cutover order remains
Instituta, Excubia projects, Signaculum, then Externa. All four use
organisation UUIDs and Spatie teams before their first grants, with a
default organisation for Excubia and Externa.

## Compatibility decisions

| Change that would break deployed policy or require rewriting sensitive data | Contract to freeze |
| --- | --- |
| New product resource, action, scope, constraint or audience needs columns | Compile registered types and scope/subject relations over the shared schema. Store typed versioned operands and verify boundary ownership. New product vocabulary needs no core storage change. |
| New bundle action, intermediate visibility level or a role reassignment requires copying grants or tokens | Resolve action and order references in the activated registry. Delegation requires containment of the evolving reference. Record approved expansions and grant audits. Resolve roles and audiences live. Registry additions do not mutate grant rows or credentials. |
| Existing constraint kind, typed mode or null semantics change | Retain immutable decoder/operator versions. New incompatible semantics use a new version. Omission is canonical unrestricted. A tagged empty allowlist denies. Legacy Instituta NULL and empty lists are explicitly converted during the one-time import. |
| Per-product credential resource fields become a fleet contract, or a new type requires backfilling broad profiles | Every resource ceiling is a grant on a dedicated ceiling principal. An explicitly issued owner-equivalent profile follows the verified owner's live access, including newly registered types, within its credential and request scopes. Require the shared FK contract from both credential packages before stable 1.x. |
| Reinterpreting null tenant, exact identifiers or scope direction | Explicit verified tenant context and case-exact NO PAD comparison. Installation scope cannot act on tenant rows. Grant containment and content applicability stay separate. |
| Enabling explicit deny or adding implicit global grants | Freeze the `effect` column now. Version 1.0 writes only `allow`. A future reviewed release can enable deny precedence in the SQL evaluator without a data or schema migration. No implicit global grant. |
| First deployment supports old readers that misread new fields or stale ACLs | Deploy readers before writers or registry activation. Unknown data denies. Externa after cutover can roll back only to a fenced compatible build that intersects the live perimeter and the conservative mirror. |
| UTC historical events overflow on MySQL or require different types after freeze | Record a scoped proposed F8 divergence for `created_at`, `updated_at` and `revoked_at` on the grant tables. Use UTC `dateTime` to match existing Access tables and avoid MySQL's 2038 timestamp ceiling. Register it with the maintainer's decision and a pre-stable review date in the implementation PR. |
| Later removing a version, changing comparison, weakening revocation, or adding principal/role semantics beyond the frozen model | Retain readers for live versions and public identities forever. These changes require separate approval and a compatible rollout. Demonstrate widening cannot occur under mixed readers. |

Approved authorization changes receive an auditable registry revision or
explicit grant replacement. Version rollout must preserve older readers
as specified in the contract. Overriding baseline decisions later is a
policy change, not a prerequisite to bringing a product onto this model.

### Reserved deny effect

The database stores effect values as strings. `GrantEffectEnum` defines
the two recognised values `allow` and `deny`.
Version 1.0 requires explicit `allow` on every new grant and rejects
`deny` at the write boundary. An eligible unsupported effect causes
a fail-closed read. Only a separately reviewed behavior change can
enable deny writes. Deploy support to all readers and writers before
activating it.

An enabled deny uses the same complete predicate, subject, action,
validity and exact boundary as an allow. For each requested record or
field, a matching deny overrides matching allows within the same
boundary in the lane where the deny is applicable. The same SQL
constraint computes this subtraction before ranking, pagination and
projection. Actor, owner, credential and requested scope still
intersect, so a deny in any applicable lane cannot be bypassed by
another allow, an owner-equivalent credential or a narrower request.
Denies only remove otherwise eligible access. They do not grant rights
or apply across boundaries.

## Review resolutions

Finding labels refer to the first Claude and Cursor reviews of PR #110 at
`bb5507cb6b1e2514b79b7a1616912d0306a97854` and their re-checks at
`d2825908a7560c5c75e627cfbb45717134fa5f41`. Deliberate differences
between suggested remedies are documented below.

| Finding | Design change |
| --- | --- |
| Claude H1 | [Live subjects](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) adds role and audience subjects to the checked schema. Externa's live role membership and Excubia's everyone audience no longer require copied grants. |
| Claude H2 | [Registry changes](../resource-grants.md#typed-constraints-and-registry-changes) freezes versioned action references and ordinal bounds, with governed activation of bundle and ordering changes. |
| Claude H3 | [Credentials](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) stores resource limits exclusively as ceiling-principal grants, with a credential FK and live role binding. |
| Claude H4 | [Storage and provenance](../resource-grants.md#storage-and-provenance) adds source/UUID/slot/revision, liveness, idempotency, revoker/reason and metadata. |
| Claude H5 | [Delegation](../resource-grants.md#delegation-and-lifecycle) requires a serialized subset proof on grant, group/role membership, restore, ownership, credential and enrollment changes, including future windows. |
| Claude H6 | [Required enforcement](../resource-grants.md#required-enforcement-and-bypass) requires a guarded global scope and SQL reader, audited central bypass, scanner and closed inventory. |
| Claude H7 | [Externa rollback](../resource-grants.md#externa-1x-expansion-and-rollback-rehearsal) requires the stamped compatible reader, live intersection, narrowing mirror writes and subset rehearsal. |
| Claude H8 | [Predicate terms](../resource-grants.md#indexed-predicate-terms) and [performance](../resource-grants.md#evaluation-and-performance) freeze typed term storage, indexed set-based joins, declared shape dispatch and the four-engine plan/cardinality gate. |
| Claude M1 | [Typed constraints](../resource-grants.md#typed-constraints-and-registry-changes) accepts omission as the sole stored unrestricted form, rejects bare arrays and treats a tagged empty allowlist as false. |
| Claude M2 | [Live subjects](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) requires owner-chain integrity by principal type and restrictive ownership FKs. Externa revokes ownerless legacy keys and restricts owner deletion. |
| Claude M3 | [Tenant boundary](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) mandates a real default organisation and Spatie teams for Excubia and Externa before grants ship. |
| Claude M4 | [Typed constraints](../resource-grants.md#typed-constraints-and-registry-changes) adds two-valued negation and four-engine legacy-coercion parity. |
| Claude M5 | [Instituta scope](../resource-grants.md#instituta) freezes one hierarchy dimension, exact kinds and separate ancestor content applicability. |
| Claude M6 | [Field APIs](../resource-grants.md#query-and-field-apis) registers per-cell projections and intersects independent role/owner/key relations before hydration or write. |
| Claude M7 | [Externa files](../resource-grants.md#externa-collections-fields-and-files) maps file ACLs, atomic nearest-override state and legacy key scope. |
| Claude M8 | [Freshness](../resource-grants.md#freshness-and-caching) forces write PDO on the composed outer and derived builders and exercises lagging replicas. |
| Claude M9 | [Registered relations](../resource-grants.md#indexed-predicate-terms) requires explicit boundary or FK proof and injects the equality into each relation. |
| Claude M10 | [Audit](../resource-grants.md#audit-personal-export-and-erasure) requires in-transaction protected snapshots, temporal facts, controlled access and coordinated retention. |
| Claude L1 | [Reserved deny effect](#reserved-deny-effect) reserves the column, keeps 1.0 allow-only, and specifies how a later release can enable deny precedence. |
| Claude L2 | [Delegation and lifecycle](../resource-grants.md#delegation-and-lifecycle) requires non-enumerating uniqueness failures and a regression fixture. |
| Claude L3 | [Delegation and lifecycle](../resource-grants.md#delegation-and-lifecycle) revokes scope-target grants on deletion/move and defines chunked tenant offboarding. |
| Claude L4 | [Query APIs](../resource-grants.md#query-and-field-apis) offers bulk `allowsMany` through the same relation. |
| Claude L5 | [Compatibility](#compatibility-decisions) names the proposed historical `dateTime` divergence and the 2038 rationale. |
| Claude L6 | [Tenant boundary](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) provisions platform access atomically with tenant creation. |
| Claude L7 | [Externa rehearsal](../resource-grants.md#externa-1x-expansion-and-rollback-rehearsal) defines active eligible humans and authorized restore/provision behavior. |
| Cursor F1 | [Externa role rules](../resource-grants.md#externa-collections-fields-and-files) are imported once per logical rule and matched against live role membership. The package-owned role subject follows Claude H1 and eliminates the parallel authoritative legacy ACL. |
| Cursor F2 | [Product cutovers](../resource-grants.md#product-cutovers) inventories sibling ACL tables and maps `file_permissions` through the same live role path. |
| Cursor F3 | [Explicit baselines](../resource-grants.md#explicit-access-baselines) freezes public, admin, super-admin, Spatie-only and ownerless handling and labels intentional tightenings. |
| Cursor F4 | [Typed constraints](../resource-grants.md#typed-constraints-and-registry-changes) and [Instituta import](../resource-grants.md#instituta) freeze the allowlist mode, local exclusion semantics and the legacy NULL/empty codec. |
| Cursor F5 | [Instituta scope](../resource-grants.md#instituta) freezes owner-only subtree, unchanged constraints and sibling fixtures. |
| Cursor F6 | [Enforcement](../resource-grants.md#required-enforcement-and-bypass) and [conformance](../resource-grants.md#cross-surface-conformance) require closed inventory coverage, runtime guarding and bypass mutation cases. |
| Cursor F7 | [Tenant boundary](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) rejects missing tenant identifiers. [Signaculum](../resource-grants.md#signaculum) inventories source writers, liveness and revocation-only reconciliation. |
| Cursor F8 | [Excubia](../resource-grants.md#excubia) replaces both legacy project scopes with the shared perimeter and requires before-start denial fixtures. |
| Cursor F9 | [Performance](../resource-grants.md#evaluation-and-performance) freezes indexes and measurable cardinality/plan gates. [Enforcement](../resource-grants.md#required-enforcement-and-bypass) bans authorization outcome caches. |
| Cursor F10 | [Audit](../resource-grants.md#audit-personal-export-and-erasure) mandates typed classification and a durable write-time snapshot, with a 365-day default retention window and conformance. |
| Cursor F11 | [Decision](#decision-and-scope) supersedes path A and records all four portable product shapes. |
| Claude N1 | [Credential ceilings](../resource-grants.md#live-subjects-tenant-boundary-and-credentials) reserves explicit owner-equivalence for verified human-backed credentials. [Conformance](../resource-grants.md#cross-surface-conformance) exercises a newly registered resource type without changing profiles. |
| Claude N2 | [Delegation](../resource-grants.md#delegation-and-lifecycle) requires containment of stable bundle and ordinal references across registry changes. Holding only the current enumeration cannot delegate the evolving reference. |
| Claude N3 | [Spatie write enforcement and role IDs](../resource-grants.md#spatie-write-enforcement-and-role-ids) requires a verified pre-write lock, guarded mutators, event assertions, scanning and the Access-owned `roles.public_id` migration. |
| Claude N4 | [Laravel model lifecycle](../resource-grants.md#laravel-model-lifecycle) guards model reloads and restoration, requires queued public IDs and specifies the limits of maintenance capabilities. |
| Claude N5 | [Credential package release order](../resource-grants.md#credential-package-release-order) requires both FK contracts before stable 1.x and defines F13 and adapter conformance. |
| Claude N6 | [Externa rollback](../resource-grants.md#externa-1x-expansion-and-rollback-rehearsal) treats over-denial as a fix-forward incident and requires a lockout rehearsal. |
| Cursor N1 | [Externa ACL cutover](../resource-grants.md#externa-collections-fields-and-files) registers legacy ACL tables as inert after the epoch and gates residual Guard reads, enforcers and caches. |
| Cursor N2 | [Externa rollback](../resource-grants.md#externa-1x-expansion-and-rollback-rehearsal) binds the mirror hook to every relevant grant lifecycle transaction and rehearses erasure and package-API revocation through rollback. |
| Cursor N3 | [Spatie teams rehearsal](../resource-grants.md#spatie-teams-rehearsal) gates import on assignment team FKs, pre/post role and permission parity, and negative team and guard matching fixtures. |

## Approval and implementation

Both reviewers re-check this design before maintainer approval. Prove the
new tables and evaluator on all package engines, wire the closed
conformance inventory and rehearse the populated Externa 1.x expansion.
Register the public API when implementation lands. The current change is
documentation. No schema, runtime behavior or product data changes are
included.
