# 0006 NIST passwords with NFKC normalisation

## Status

Accepted

## Date

2026-12-13

## Context

Products each carried password rules and hash settings. The fleet needed one NIST-aligned policy and one normalisation choice before hashing.

## Decision

The package owns password defaults: minimum length 15 by default, maximum 128, no composition rules, local blocklist on by default, optional remote breach check left to product configuration, and Argon2id hashing. New passwords are normalised with NFKC before blocklist checks and hashing; length limits count Unicode code points of the submitted password. Verification accepts normalised matches and, for beta hashes, a one-time raw match that rehashes on login.

## Alternatives considered

- NFC only, as the newest NIST example emphasises: rejected for this fleet because compatibility equivalents must match the context-specific word checks.
- Keep per-product password rules: rejected; rules and hashes were drifting.

## Consequences

Products stop shipping their own `Password::defaults()` copies. Legacy bcrypt verifies original bytes once, then rehashes to Argon2id on success.

## Links

- Fleet: [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)
