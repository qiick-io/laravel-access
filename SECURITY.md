# Security Policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest tagged pre-release and `develop` | Best effort during pre-release development. |
| Older pre-release tags | Upgrade to the latest pre-release for fixes. |

The maintainer sets the stable line's support end date at its first stable
release under the fleet's F38 policy.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting
("Report a vulnerability" on the Security tab of
`qiick-io/laravel-access`). We aim to acknowledge reports within 72 hours.

This package is the authorization boundary shared by every qiick product.
Reports about super-admin elevation through API keys or OAuth grants, forged
actor context, soft-deleted group grants, organisation/team bleed, Policy
bypass, stale permission caches after demotion, or 2FA middleware skips are
treated as critical.

Coordinate disclosure with `qiick/laravel-api-keys` and `qiick/laravel-oidc`
when a finding spans packages.

## Security updates

Fixes for supported stable lines ship free of charge as separate patch
releases with a `Security` entry in the changelog. Every published security
advisory carries a CVE ID requested through GitHub. Watch releases and
security advisories to hear about fixes. Dependabot and `composer audit`
surface published advisories for affected package versions.

## Trusted release path

The maintainer signs release tags, and the release workflow verifies the
signature through GitHub before attaching a CycloneDX SBOM and the source
archive with build provenance. Packagist publishing requires the
maintainer's explicit approval.
