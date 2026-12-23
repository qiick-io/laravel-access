### Added

- **Convert integer team columns.** `AccessSchema::convertTeamKeysToUuid()` changes Spatie's three team columns from integers to the UUIDs of your organisations, from a migration in your product. It keeps every role and assignment, and stops before the first change when a team has no matching organisation. See [docs/adoption.md](docs/adoption.md#convert-integer-team-columns).

### Fixed

- **`access:check` and integer team columns.** With Spatie teams on, the command now fails when a team column is an integer while organisations are UUIDs. PostgreSQL cannot compare the two, and MySQL can match the wrong organisation.
