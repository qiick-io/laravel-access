# 0007 Shared resource grants and perimeter evaluator

## Status

Accepted

## Date

2026-12-01

## Context

Resource ACLs were destined to stay per product, but grants, audiences and credential ceilings were about to be rewritten differently in each app. A later unification would force permission and token migrations.

## Decision

Laravel Access owns one positive SQL perimeter evaluator, canonical grant storage, live principal/group/role/audience subjects, credential ceiling principals and the conformance kit. Products register typed facts and scopes; Policies call the shared evaluator. Version 1.0 writes only `allow` effects; `deny` is reserved and rejected at the write boundary until a later reviewed change. Spatie roles remain coarse prerequisites and live audience membership.

## Alternatives considered

- Leave all resource ACLs in each product forever: rejected; credential ceilings and grant semantics would fork.
- Enable deny rules in 1.0: deferred; readers and writers must roll out together before deny precedence activates.

## Consequences

Resource cutover is per product through the shared contract. Unknown grant data fails closed. Registry additions must not mutate existing grant rows or credentials.

## Links

- [Resource grants contract](https://github.com/qiick-io/laravel-access/blob/develop/docs/resource-grants.md)
