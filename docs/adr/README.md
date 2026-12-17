# Architecture Decision Records

Package-specific architecture decisions for `qiick/laravel-access`. Fleet-wide decisions (shared packages, migrations freeze, conventions, security defaults) live once in [`qiick-io/app-ui` `docs/adr/`](https://github.com/qiick-io/app-ui/tree/develop/docs/adr) and are linked from here when useful, not copied.

Format: [MADR-light](https://github.com/adr/madr/blob/main/docs/madr-light/template.md).

## Index

| # | Title | Date | Status |
|---|-------|------|--------|
| 0001 | Authorization package on Spatie Permission | 2026-11-22 | Accepted |
| 0002 | Gate before never elevates API actors | 2026-11-22 | Accepted |
| 0003 | Package owns groups and principals tables | 2026-11-22 | Accepted |
| 0004 | Standard names; Spatie tables untouched | 2026-11-22 | Accepted |
| 0005 | Exclusive super-admin and key ceiling | 2026-11-26 | Accepted |
| 0006 | NIST passwords with NFKC normalisation | 2026-12-13 | Accepted |
| 0007 | Shared resource grants and perimeter evaluator | 2026-12-01 | Accepted |
| 0008 | No schema_version on package tables | 2026-12-01 | Accepted |
| 0009 | Standard personal-data eraser shape | 2026-11-24 | Accepted |
| 0010 | Ship Laravel Boost guidance in the package | 2026-12-16 | Accepted |
| 0011 | Keep established public names at 1.0 | 2026-12-17 | Accepted |

## Fleet decisions this package implements

- [Shared packages for cross-cutting concerns](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
- [Fleet core schema](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0005-fleet-core-schema.md)
- [Auth contract](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0003-auth-contract-oidc-local-authorization.md)
- [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)

## How to add a new ADR

1. Add `NNNN-kebab-title.md` with the next number.
2. Use Status, Date, Context, Decision, Alternatives considered, Consequences, Links.
3. Keep the record to one screen; link fleet ADRs in app-ui instead of restating them.
4. Update this index.
