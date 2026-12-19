# Security Policy

## Supported versions

| Version | Security fixes | Supported until |
| --- | --- | --- |
| `1.x` (from 1.0.0) | Yes, as a patch release | Set at the 1.0.0 release |
| Latest pre-release | Fixed in the next pre-release (not a supported line) | none |
| Older pre-releases, `develop` | No: upgrade to the latest pre-release, then to 1.0.0 | ended |

There is no stable release yet. The maintainer sets the end date of the
`1.x` line when 1.0.0 ships and never shortens it (Cyber Resilience Act
Art. 13(8)).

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

A fix ships free of charge as a separate security release: a patch on every
supported line, never bundled with new features, with a `Security` entry in
the changelog. Every fix is published in a GitHub security advisory with a
CVE ID, requested from GitHub before the advisory is published, so the
GitHub Advisory Database, Dependabot and `composer audit` tell operators.
Watch this repository's releases and security advisories to hear of a fix
the day it ships.

## Trusted release path

The maintainer signs release tags, and the release workflow verifies the
signature through GitHub before attaching a CycloneDX SBOM and the source
archive with build provenance, verifiable with `gh attestation verify`.
Packagist publishing requires the maintainer's explicit approval.
