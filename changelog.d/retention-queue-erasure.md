### Security

- **Queued jobs of API actors.** A job dispatched by an API actor that only its guard identifies (`access.api_guards`, without `AccessContext::enter()`) now carries that actor to the worker. Before, the job ran as unattended, without the limits of an API actor.

### Fixed

- **Grant retention.** A very large `access.resource_grants.prune_days`, such as `PHP_INT_MAX`, moved the cutoff into the future, and `access:prune-resource-grants` deleted live and just revoked grants. Values above 36500 days now count as 36500.
- **Erasure and deadlocks.** `AccessEraser::erase()` reports a deadlock or serialization failure as a `DeadlockException`, so `DB::transaction($callback, $attempts)` retries. Other database errors name their SQLSTATE. No message contains the subject's identifiers, including a deadlock inside a product transaction, which exposed them before.
