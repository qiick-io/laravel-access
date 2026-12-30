### Added

- **Record IDs.** `RecordIdParserService` reads record IDs from request input and `Rules\RecordIdRule::integer()` / `uuid()` validates them in FormRequests. Integer IDs are a positive `int` or a digit string without sign, padding or leading zero within the `int` range. UUIDs are the canonical lowercase form. Booleans, floats (also `1.0`), arrays, null and empty values are refused, and the list methods accept only lists. See [Record IDs](README.md#record-ids).
