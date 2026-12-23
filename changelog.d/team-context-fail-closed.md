### Security

- **Organisation isolation.** With Spatie teams on and `TeamContextContract` left at the default `NoTeamContext`, a permission check could return the answer of the organisation checked earlier in the same request or job. The resolver cache now also follows Spatie's own team id, an owner ceiling is empty when the team context cannot reach the principal's organisation, and boot and `access:check` refuse this setup. Products that bind `SpatieTeamContext` were not affected.
- **Integer team columns.** Group role checks compare organisation ids as text. On MySQL, a UUID organisation could match an integer team that equals its leading digits; on PostgreSQL the check failed with a database error.

### Upgrade notes

- With `permission.teams` on, bind the team context in a service provider before you upgrade, or the application does not boot: `$this->app->singleton(TeamContextContract::class, SpatieTeamContext::class);`
