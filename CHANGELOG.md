# Changelog

All notable changes to `laravel-encryption-at-rest` will be documented in this file.

## 0.3.0 - Unreleased

### Read this before upgrading

- **Attributes in `$encryptable` are now encrypted on every save.** Before, only direct assignment (`$model->name = 'x'`) encrypted. `create()`, `fill()`, `update()` and `forceFill()` stored plain text. If your app searches, sorts, joins or validates (`unique`, `exists`) on such a column in SQL, that worked because the data was plain, and it will **stop finding rows** as they get encrypted. Check your queries, or remove the attribute from `$encryptable`, before you upgrade.
- **Values that are too long now throw** `Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException`. Before, they were silently cut to fit in 255 characters on Postgres. If the column is a `text` column, set `$encryptableLimits = ['notes' => null]` on the model.
- **An empty string stays an empty string** in `$encryptable` attributes. Before, direct assignment turned it into `null`. `"0"`, `0`, `false` and `[]` also became `null`, and are now encrypted. An empty `email` with `HasEncryptedEmail` is still stored as `null`.
- `getOriginal()`, `getChanges()` and `pluck()` on a query return the stored ciphertext, now also for values that were set with `create()` or `update()`. This can affect audit logs.
- `Encryptable` now overrides `setAttribute()` and `originalIsEquivalent()`. If another trait on your model does too, PHP will report a collision.
- With `EncryptableJson`, `getAttributes()` holds the encrypted JSON after a model is loaded. Before, it was decrypted in place, which also made every loaded model dirty.
- Existing data keeps working. Both storage formats and the `email_index` hash are unchanged.

### Added

- Previous keys: `ENCRYPTION_AT_REST_PREVIOUS_KEYS`, or `app.previous_keys` when the package uses the application key. They work for both formats on every supported Laravel version.
- `$encryptableLimits` on models, to change or remove the length limit of an attribute.
- `throw_on_decryption_failure` option (`ENCRYPTION_AT_REST_THROW_ON_DECRYPTION_FAILURE`).
- `--limit` option for `encryption:encrypt-model` and `encryption:decrypt-model`.
- `isEncrypted()`, `usesCurrentKey()`, `looksEncrypted()` and `open()` on `EncryptionService`.

### Fixed

- Every way of setting an attribute encrypts it, exactly once.
- `Encryptable`, `EncryptableJson` and `HasEncryptedEmail` can be used together, in any order.
- `EncryptableJson` no longer adds another layer of encryption on every save. Values with several layers are still readable.
- A value that is encrypted but can't be decrypted is reported to the exception handler, with the model, key and attribute name, instead of being returned silently.
- Text that only looks encrypted is encrypted like any other text.
- `email_index` is always built from the decrypted address.
- Setting an attribute to its current value no longer makes the model dirty, unless the stored value is still plain or uses a previous key.
- `toArray()` and `toJson()` return the plain address with `HasEncryptedEmail`.
- Mutators now also run on direct assignment of an `$encryptable` attribute.
- The length limit depends on the model's own connection, not the default one.
- `encryption:encrypt-model` checks the raw stored values, handles all fields of a row, leaves `updated_at` alone, fires no model events, and can be stopped and repeated. It also includes soft-deleted rows.
- `encryption:decrypt-model` works again. It failed on models with a protected `$encryptable`.
- Both commands exit with code 1 if a row failed or if there is no backup, and `--dry-run` reports counts without asking for confirmation.

## 1.0.0 - 2025-03-30

- Initial release
- Basic encryption/decryption for model attributes
- JSON field encryption
- Email-specific encryption with searchable index
- Laravel authentication integration
- Command-line tools for migration
