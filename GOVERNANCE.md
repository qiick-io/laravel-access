# Governance

`qiick/laravel-access` is part of the qiick fleet of Laravel packages and is
stewarded by the qiick maintainers.

## Stewardship

The package lives in the `qiick-io` organisation on GitHub. The maintainer
triages issues and reviews pull requests. Release preparation is squash-merged
into `develop`. The maintainer cuts releases from `develop` to `main` with a
merge commit and signs the RC and stable tags on their release commits.

## Decision-making

Design changes are recorded as dated decisions under `docs/decisions/`. Public
API additions and removals go through `docs/public-api.md` and are governed by
the deprecation policy linked there. The first release candidate freezes the
1.0 public API and the published package migrations.

## Security

Security vulnerabilities are reported through a private GitHub security
advisory and handled per [SECURITY.md](SECURITY.md). Do not disclose
suspected vulnerabilities in public issues.

## Releases

Each release's upgrade path is in [UPGRADING.md](UPGRADING.md).

## Fleet exceptions at the first RC

- **F15 repository controls.** Both protected branches require
  `standards / standards`, the existing name for the shared standards job.
  The fleet uses `app-ui-drift / standards`. Keep the existing required
  name until the maintainer can coordinate the workflow and protection
  updates. The fleet settings audit also flags admin enforcement and
  repository-wide SHA pin enforcement. Every current workflow reference
  passes the conventions SHA check. The maintainer owns the settings changes.
- **F38 support period.** The stable support end date is due at the first
  stable release. [SECURITY.md](SECURITY.md) records the current
  pre-release policy and how fixes reach users.
- **F43 OpenSSF Best Practices.** The README carries the OpenSSF Scorecard.
  A passing Best Practices badge requires maintainer registration and
  assessment. Review before the first stable release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report issues and submit
pull requests. All contributors abide by the [Code of
Conduct](CODE_OF_CONDUCT.md).
