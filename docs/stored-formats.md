# Stored resource grant formats

Resource grant rows with `schema_version = 1` use the following encodings.
Write through `WriteResourceGrantAction` so the row, predicate terms and
epoch advance commit atomically.

## Constraint JSON

The root is a JSON object. Constraint names in each branch are sorted in
ascending order. Each field envelope is emitted with `version` first,
then `mode` or `operator`, then `values`, `value` or `level` where applicable.
Operand list order is preserved. `mode: "any"` omits that field from the
canonical branch. An empty allowlist still matches nothing.

An `access.any-of` envelope has exactly that one root key and carries an
ordered list of branches. A single branch is stored directly. An unrestricted
branch makes the whole envelope unrestricted, represented as `{}`. UTF-8
JSON is compact, with unescaped slashes and JSON Unicode escapes for
non-ASCII characters. JSON columns can reorder object keys, so consumers
re-encode the envelope before comparing the digest.

## Tagged digests

| Column | Version 1 encoding | Input |
| --- | --- | --- |
| `resource_grants.predicate_digest` | `sha256:v1:` followed by 64 lowercase hexadecimal characters | Exact canonical constraint JSON bytes |
| `resource_grant_epochs.subject_key` | `sha256:v1:` followed by 64 lowercase hexadecimal characters | Subject kind, a colon, and the subject's internal identity rendered as a string |

The columns accommodate up to 512 characters on engines that enforce a
VARCHAR width. The grant row version defines the canonicalization and
digest format. Epoch keys carry an independent version because epoch rows
have no grant row version. Epoch keys are partition identifiers and must be
treated as identifying data. They are unsalted and do not anonymize the
underlying identity.

Before writing a new format, deploy readers that understand all supported
formats. An unknown grant row version has no authorization effect. Digest
comparisons require the expected algorithm, version and result. A future
epoch format must keep existing readers able to observe advances throughout
the format transition.
