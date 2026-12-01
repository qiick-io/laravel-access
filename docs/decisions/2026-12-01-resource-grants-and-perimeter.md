# 2026-12-01 resource grants and one perimeter evaluator

Proposed for design review before the Laravel Access release candidate.

## Context

The 2026-11-22 Laravel Access design (§1, R6 and §15) leaves resource ACLs
in product policies and forbids a hook that can grant through
`Gate::before`. Instituta now needs the same policy for index, search,
context, API, MCP and export. Its resolver collapses visibility, area and
path across grants, creating combinations no individual grant allows.
Instituta separately fixed search escaping the requested product. Keep
that guarantee in the shared contract. Decisions 1 and 2 of the
2026-12-01 Instituta synthesis call for one evaluator and complete grant
predicates.

The 2026-12-01 access-grants analysis calls package-owned grants path B.
That path costs more up front because the products currently model
different things. Instituta grants to principals and groups on nested
scopes, Excubia links groups to project groups, Signaculum stores roles on
organisation memberships, and Externa combines role, collection, action
and rules. All four need the same composition and enforcement guarantees
even when the resource facts and provisioning lifecycle differ.

The 2026-12-01 identity audit also found four product-owned group models
and policies, a globally unique group name and a nullable-on-delete
principal link in Instituta, and two representations of organisation
membership in Signaculum. Externa's 1.x tables already ship in stable
releases. The package shape must be attainable without rewriting those
migrations or losing existing authorization state.

## Proposed decision

Adopt the [resource grant contract](../resource-grants.md) as the fleet
standard. Laravel Access owns grant storage, validated writes, subject
resolution, predicate composition, SQL enforcement and the cross-surface
conformance kit. Products register typed resource and constraint schemas
and describe their relational data. Every grant is a full predicate.
The evaluator unions complete grants and intersects with the verified
owner, credential and requested scope where applicable. Authorization is
an explicit allow and defaults to deny. A policy or application service
calls the evaluator directly.

Standardize the base `UserGroup` model, base `UserGroupPolicy` and group
schema in the package. Products extend the model and policy for
relationships and additional restrictions. Package guards own boundary
and C30 decisions. Standardize `RESTRICT` on `principals.user_id` so
erasure explicitly unlinks principals before hard deletion. Signaculum
keeps its membership row as the source for membership and role semantics,
with the principal derived in the same transaction.

This supersedes §1 and §15 of the existing design for ownership of grant
storage and perimeter evaluation once approved. R6 still forbids a grant
override through `Gate::before` and a duplicate credential scope parser.
Spatie retains coarse role and permission resolution. Existing policy and
credential entry points keep their contracts. The existing
[schema version decision](2026-12-01-no-schema-version.md) still applies
to its five relational tables. Grants store a versioned authorization
payload and therefore carry `schema_version` under F8.

The package-owned contract makes a group start-time omission, predicate
flattening or ranking-before-authorization failure testable once across
products. A product-local evaluator shares the primitives but repeats
these security decisions at each adoption. Spatie-style permissions
alone model actions and roles. They cannot represent containment,
path boundaries or correlated record predicates in SQL. A free-form
JSON or raw SQL hook can store novel shapes but leaves validation and
composition to every caller. Stable typed registration makes the
common SQL contract testable while allowing different product vocabularies.

## Compatibility after release

| What would break installed products or require rewriting grants | Design choice that avoids it for planned extensions |
| --- | --- |
| Making scope IDs tenant aliases, using mutable slugs, or interpreting a null organisation as all tenants | Exact organisation or installation boundary and immutable public scope UUIDs from the start. Products add scope kinds and describe live containment through the registry. |
| Adding physical columns for each product dimension, or adding an action column each time a product grows | Versioned typed payload fields in one envelope, separate stable action keys, and an extension interface that compiles into the existing grouped SQL evaluator. New registered resource types, actions, scope kinds and constraint kinds require no grant-table change. |
| Reusing a constraint name/version with a different value type or meaning, or reinterpreting a stored empty list | A stored field version has immutable semantics. Add a new version, keep the old decoder and have new writes opt into the new shape. Introduce a new envelope version only when the envelope itself needs a new representation. |
| Activating new writes while an evaluator, background job or rollback build cannot decode the version | Deploy compatible readers first across workers, jobs and web nodes. Enable writers after the reader deployment is verified. An incompatible reader denies the affected grant. Keep compatible readers available through rollback. Existing grants can stay in their original format. |
| Changing case or padding rules, moving from per-row OR to per-field OR, adding an implicit super-admin allow, or treating a disjoint scope as unrestricted | Freeze exact comparison, positive complete-predicate OR, intersection ceilings and deny-by-default as contract semantics. Treat changes to these rules as a separately reviewed breaking contract. |
| Introducing native deny precedence or a new kind of subject, such as a role that can grant independently of a principal or group | The stable evaluator has one positive grant model. Different audiences are provisioned as principals or groups. Explicit vetoes remain narrowing prerequisites. A third subject or deny precedence would change the authorization model and requires a separate breaking decision. |
| Dropping an in-use reader or registry kind, reusing a public ID, or weakening revocation consistency | Retain readers for every live stored version. A product retires a kind only after proving that it has no live grants and after following the documented compatibility window. IDs remain retired. Fresh grant and membership checks are part of the evaluator contract. |
| Retrofitting tenant-safe group names or swapping the user link's delete action after adoption | Keep the package's scoped group keys and restrictive principal FK. Rehearse Externa 1.x against the frozen shape and prove a forward-only expand-and-contract path before the RC. Use the existing compatibility allowance for global name uniqueness only on the mono-tenant legacy schema. |

This design aims to avoid a core change or an authorization data rewrite
when a product adds a resource, scope, action or constraint. The first
adoption still needs a migration from each product's legacy representation.
Future mandatory changes to the protocol itself require explicit review,
forward-compatible rollout and a migration plan under F21. Deliberate
changes to a policy's meaning require explicit, auditable replacement of
the affected grants.

## Review and rollout

Review the typed SQL boundary, exact tenant isolation, behaviour after
revocation and membership changes, search ranking isolation, and the product
mappings against real fixtures. Externa's role projection, field filters and
ownerless credential transition are cutover decisions. Signaculum's platform
administrative access and Excubia's visibility and ingest baselines require
explicit product mappings. Product parity tests must distinguish intended
tightening from compatibility errors.

Implementation follows design review and maintainer approval. Prove the
storage contract, SQL and record parity, erasure and export, and the
conformance kit on the package database matrix before freezing the RC
contract. Register the implemented public APIs, including the base model
and policy, in `docs/public-api.md`. Validate the package groups and principals in Instituta and
complete the additive Externa group rehearsal before the RC. Adopt resource
grants in Instituta first, then Excubia projects, Signaculum and Externa.
Each product rehearses its cutover on disposable data before switching the
authoritative read path.
