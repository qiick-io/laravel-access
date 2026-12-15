# 0004 Standard names; Spatie tables untouched

## Status

Accepted

## Date

2026-11-22

## Context

Base packages were tempted to prefix tables to avoid collisions with one product's existing names. That would force every other product to learn non-standard names.

## Decision

This package uses the standard names products already share for groups and principals. It never alters Spatie Permission tables. Where Spatie teams are enabled, the team foreign key aligns to `organisation_id` when that is possible without data loss for the adopting product.

## Alternatives considered

- Package-specific prefixes on every table: rejected; products adapt to standard names, not the reverse.
- Rename Spatie tables: rejected; upgrades and upstream docs assume Spatie's names.

## Consequences

Released products that cannot rename yet keep compatibility paths documented in adoption guides. Unreleased products align in their create migrations.

## Links

- Fleet: [Fleet core schema](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0005-fleet-core-schema.md)
