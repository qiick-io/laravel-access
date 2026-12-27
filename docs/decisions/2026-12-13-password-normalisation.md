# 2026-12-13: Unicode password normalisation

Laravel Access uses Unicode Normalization Form Compatibility Composition
(NFKC) for new passwords. Canonically equivalent strings and compatibility
variants such as full-width letters represent the same password. The package
checks the normalised value against the blocklists and hashes its complete
UTF-8 bytes with Argon2id. Length limits count the Unicode code points in
the submitted password because NFKC can expand or compose characters.
Invisible characters are allowed but do not count towards the minimum: a
password of 15 zero-width spaces has no visible character. They count towards
the maximum, which bounds the request.

[NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver)
recommends NFC before hashing. The fleet chose NFKC to include compatibility
equivalents, in line with its context-specific password check.
[The previous revision, §5.1.1.2](https://pages.nist.gov/800-63-3/sp800-63b.html#memsecretver),
recommended NFKC or NFKD.

Verification tries the normalised value against Argon2id. If that fails and
the submitted bytes differ, it tries the original bytes for beta hashes. A
successful raw match triggers Laravel's rehash-on-login even when the stored
Argon2id costs are current. Legacy bcrypt verifies the original bytes only,
subject to the existing length and NUL checks, before Laravel rehashes the
normalised value with Argon2id.

The stored hash keeps the standard Argon2id format. Roll all password-authenticating
processes forward together so every process applies the same normalisation.
Users retain their existing passwords and the next successful sign-in converts
any eligible legacy hash.
