<?php

namespace Paperscissorsandglue\EncryptionAtRest\Concerns;

use Illuminate\Contracts\Support\Arrayable;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Str;
use Illuminate\Support\Stringable;
use InvalidArgumentException;
use Paperscissorsandglue\EncryptionAtRest\EncryptionService;
use Paperscissorsandglue\EncryptionAtRest\Exceptions\DecryptionFailedException;
use Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException;
use Paperscissorsandglue\EncryptionAtRest\Support\JsonFields;

/**
 * The model overrides shared by Encryptable, EncryptableJson and
 * HasEncryptedEmail. Don't use this trait directly.
 *
 * All overrides live here because PHP accepts the same method from two traits
 * only if both got it from one shared trait. Each override checks which of the
 * three traits the model has. $this->attributes always holds ciphertext, as in
 * the database, and values are decrypted when they are read.
 *
 * @internal
 */
trait EncryptsAttributesAtRest
{
    /**
     * Same as the parent. It was part of the traits before, and models may
     * still name it in an "insteadof" rule.
     */
    public function __get($key)
    {
        return parent::__get($key);
    }

    /**
     * Same as the parent. See __get().
     */
    public function __set($key, $value)
    {
        parent::__set($key, $value);
    }

    /**
     * Get an attribute, decrypted.
     *
     * @param  string  $key
     * @return mixed
     */
    public function getAttribute($key)
    {
        if (! isset($this->attributes[$key])) {
            return parent::getAttribute($key);
        }

        if ($this->isEncryptedEmail($key) || $this->isEncryptedAttribute($key)) {
            return $this->readEncryptedValue($key, $this->attributes[$key], $key);
        }

        if ($this->isEncryptedJson($key)) {
            return $this->readEncryptedJsonAttribute($key);
        }

        return parent::getAttribute($key);
    }

    /**
     * Set an attribute, encrypting it if needed. Direct assignment, create(),
     * fill(), update() and forceFill() all end up here.
     *
     * @param  string  $key
     * @param  mixed  $value
     * @return mixed
     */
    public function setAttribute($key, #[\SensitiveParameter] $value)
    {
        if ($this->isEncryptedEmail($key)) {
            return $this->setEncryptedEmail($value);
        }

        if ($this->isEncryptedAttribute($key)) {
            // A mutator would damage a value that is already encrypted.
            if ($this->hasMutatorForSetting($key) && ! $this->encryptionServiceFor($key)->isEncrypted($value)) {
                return $this->setThroughMutator($key, $value);
            }

            $this->attributes[$key] = $this->encryptForColumn($key, $value);

            return $this;
        }

        if ($this->isEncryptedJson(Str::before($key, '->'))) {
            return $this->setEncryptedJsonAttribute($key, $value);
        }

        // The mutator of a plain attribute may write to an encrypted one.
        if ($this->hasMutatorForSetting($key)) {
            return $this->setThroughMutator($key, $value);
        }

        return parent::setAttribute($key, $value);
    }

    /**
     * Convert the model's attributes to an array of plain values.
     *
     * @return array
     */
    public function attributesToArray()
    {
        $raw = [];

        try {
            // Casts read $this->attributes, so JSON has to be plain in there.
            foreach ($this->getArrayableItems($this->attributes) as $key => $value) {
                if ($this->isEncryptedJson($key)) {
                    $raw[$key] = $value;
                    $this->attributes[$key] = $this->decryptJsonString($key, $value);
                }
            }

            $attributes = parent::attributesToArray();
        } finally {
            $this->attributes = array_replace($this->attributes, $raw);
            $this->forgetCachedCasts();
        }

        foreach ($attributes as $key => $value) {
            if (isset($this->attributes[$key]) && ($this->isEncryptedEmail($key) || $this->isEncryptedAttribute($key))) {
                $attributes[$key] = $this->getAttribute($key);
            }
        }

        return $attributes;
    }

    /**
     * Keep ciphertext away from casts and accessors, which could fail on it.
     * attributesToArray() fills in the real values afterwards.
     *
     * @return array
     */
    protected function getArrayableAttributes()
    {
        $attributes = parent::getArrayableAttributes();

        foreach ($attributes as $key => $value) {
            if ($this->isEncryptedEmail($key) || $this->isEncryptedAttribute($key)) {
                $attributes[$key] = $this->hasGetMutator($key) || $this->hasAttributeGetMutator($key)
                    ? $this->encryptionServiceFor($key)->open($value)['value'] ?? $value
                    : null;
            }
        }

        return $attributes;
    }

    /**
     * Compare decrypted values, because encrypting the same value twice gives
     * different text. A stored value that is still plain, or that uses a
     * previous key, is never equivalent, so that setting it encrypts it.
     *
     * @param  string  $key
     * @return bool
     */
    public function originalIsEquivalent($key)
    {
        $isJson = $this->isEncryptedJson($key);

        if (! $isJson && ! $this->isEncryptedEmail($key) && ! $this->isEncryptedAttribute($key)) {
            return parent::originalIsEquivalent($key);
        }

        if (! array_key_exists($key, $this->original)) {
            return false;
        }

        $current = $this->attributes[$key] ?? null;
        $original = $this->original[$key];

        if ($current === $original) {
            return true;
        }

        if ($isJson) {
            return $this->encryptedJsonIsEquivalent($key, $current, $original);
        }

        $service = $this->encryptionServiceFor($key);
        $original = $service->open($original);
        $current = $service->open($current);

        if ($current === null || ! ($original['current'] ?? false)) {
            return false;
        }

        [$current, $original] = [$current['value'], $original['value']];

        return $current === $original
            || (is_object($current) && is_object($original) && serialize($current) === serialize($original));
    }

    /**
     * Encrypt a value the way it has to be stored in the given column. A value
     * that already uses the current key is returned as it is.
     *
     * @internal
     *
     * @param  string  $key
     * @param  mixed  $value
     * @return mixed
     *
     * @throws \Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException
     */
    public function encryptForColumn($key, #[\SensitiveParameter] $value)
    {
        if ($value instanceof Stringable) {
            $value = (string) $value;
        }

        if ($value === null || $value === '') {
            return $value;
        }

        $service = $this->encryptionServiceFor($key);
        [$hasLimit, $limit] = $this->encryptedLengthLimit($key);

        if ($opened = $service->open($value)) {
            if ($opened['current'] && ($limit === null || strlen($value) <= $limit)) {
                return $value;
            }

            $value = $opened['value'];
        }

        if ($this->isEncryptedJson($key)) {
            return $service->encrypt($value);
        }

        // Emails follow the compact_email_encryption option. If the model sets no
        // limit, an address that does not fit in 255 characters either way is
        // left to the database: it may well be a text column.
        if ($this->isEncryptedEmail($key)) {
            $encrypted = $service->encrypt($value);

            if (! $hasLimit || strlen($encrypted) <= ($limit ?? EncryptionService::DEFAULT_LIMIT)) {
                return $encrypted;
            }

            if ($limit === null) {
                $compact = $service->encrypt($value, true);

                return strlen($compact) <= EncryptionService::DEFAULT_LIMIT ? $compact : $encrypted;
            }
        }

        try {
            return $service->encryptForStorage($value, $hasLimit, $limit);
        } catch (EncryptedValueTooLongException $e) {
            throw $e->forAttribute(static::class, $key);
        }
    }

    /**
     * Get the encryption service that is used for an attribute.
     *
     * @internal
     *
     * @param  string  $key
     */
    public function encryptionServiceFor($key): EncryptionService
    {
        if ($this->isEncryptedEmail($key)) {
            return $this->getEmailEncryptionService();
        }

        if ($this->isEncryptedAttribute($key)) {
            return $this->getEncryptionService();
        }

        return $this->isEncryptedJson($key) ? $this->getJsonEncryptionService() : App::make(EncryptionService::class);
    }

    private function isEncryptedEmail($key): bool
    {
        return $key === 'email' && method_exists($this, 'getEmailIndexHash');
    }

    private function isEncryptedAttribute($key): bool
    {
        return method_exists($this, 'getEncryptableAttributes')
            && ! $this->isEncryptedEmail($key)
            && in_array($key, $this->getEncryptableAttributes(), true);
    }

    private function isEncryptedJson($key): bool
    {
        return method_exists($this, 'getEncryptableJsonAttributes')
            && array_key_exists($key, $this->getEncryptableJsonAttributes());
    }

    /**
     * @return array{0: bool, 1: int|null} Whether there is a limit, and the one set by the model
     */
    private function encryptedLengthLimit($key): array
    {
        $limits = property_exists($this, 'encryptableLimits') ? $this->encryptableLimits : [];

        if (array_key_exists($key, $limits)) {
            return [$limits[$key] !== null, $limits[$key]];
        }

        return [$this->getConnection()->getDriverName() === 'pgsql', null];
    }

    private function readEncryptedValue($key, $value, string $attribute)
    {
        $service = $this->encryptionServiceFor($key);

        if ($opened = $service->open($value)) {
            return $opened['value'];
        }

        // Plain text is normal while a table is being migrated.
        if ($service->looksEncrypted($value)) {
            $failure = new DecryptionFailedException(static::class, $this->getKey(), $attribute);

            if (config('encryption-at-rest.throw_on_decryption_failure')) {
                throw $failure;
            }

            report($failure);
        }

        return $value;
    }

    private function hasMutatorForSetting($key): bool
    {
        return $this->hasSetMutator($key) || $this->hasAttributeSetMutator($key);
    }

    /**
     * Let the model's mutator run, then encrypt whatever it wrote.
     */
    private function setThroughMutator($key, #[\SensitiveParameter] $value)
    {
        $before = $this->attributes;
        $result = parent::setAttribute($key, $value);

        foreach ($this->attributes as $name => $raw) {
            if ($name !== $key && array_key_exists($name, $before) && $before[$name] === $raw) {
                continue;
            }

            if ($this->isEncryptedEmail($name)) {
                $this->setEncryptedEmail($raw);
            } elseif ($this->isEncryptedAttribute($name)) {
                $this->attributes[$name] = $this->encryptForColumn($name, $raw);
            }
        }

        $this->forgetCachedCasts();

        return $result;
    }

    /**
     * Laravel writes cached cast values back to $this->attributes later on,
     * which would replace the ciphertext with plain text.
     */
    private function forgetCachedCasts(): void
    {
        foreach (array_keys($this->classCastCache + $this->attributeCastCache) as $key) {
            if ($this->isEncryptedEmail($key) || $this->isEncryptedAttribute($key) || $this->isEncryptedJson($key)) {
                unset($this->classCastCache[$key], $this->attributeCastCache[$key]);
            }
        }
    }

    private function setEncryptedEmail(#[\SensitiveParameter] $value)
    {
        $encrypted = $this->encryptForColumn('email', $value);

        if ($encrypted === null || $encrypted === '') {
            $this->attributes['email'] = null;
            $this->attributes['email_index'] = null;

            return $this;
        }

        $address = $this->encryptionServiceFor('email')->open($encrypted)['value'];

        $this->attributes['email'] = $encrypted;
        $this->attributes['email_index'] = $this->getEmailIndexHash($address);

        return $this;
    }

    private function decryptJsonString($key, $json)
    {
        return JsonFields::map(
            $json,
            $this->getEncryptableJsonAttributes()[$key],
            fn ($value, $field) => $this->readEncryptedValue($key, $value, "{$key}.{$field}")
        );
    }

    private function readEncryptedJsonAttribute($key)
    {
        $raw = $this->attributes[$key];
        $plain = $this->decryptJsonString($key, $raw);

        // Class casts are not applied to encrypted JSON.
        if ($this->isClassCastable($key)) {
            return $plain;
        }

        try {
            $this->attributes[$key] = $plain;
            $value = parent::getAttribute($key);
        } finally {
            $this->attributes[$key] = $raw;
            $this->forgetCachedCasts();
        }

        return is_array($value) ? $value : $plain;
    }

    private function setEncryptedJsonAttribute($key, #[\SensitiveParameter] $value)
    {
        // For example "settings->api_key"
        if (Str::contains($key, '->')) {
            $result = parent::setAttribute($key, $value);
            $this->encryptJsonAttributes();

            return $result;
        }

        $json = $this->jsonToArray($key, $value);

        if (is_array($json)) {
            foreach ($this->getEncryptableJsonAttributes()[$key] as $field) {
                if (isset($json[$field])) {
                    $json[$field] = $this->encryptForColumn($key, $json[$field]);
                }
            }
        }

        if (in_array($this->getCasts()[$key] ?? null, ['array', 'json'], true)) {
            return parent::setAttribute($key, $json);
        }

        $this->attributes[$key] = $json === null ? null : json_encode($json);

        return $this;
    }

    /**
     * @throws \InvalidArgumentException If the value is not valid JSON
     */
    private function jsonToArray($key, #[\SensitiveParameter] $value)
    {
        if (is_array($value) || $value === null || $value === '') {
            return $value === '' ? null : $value;
        }

        if (! is_string($value)) {
            $value = json_encode($value instanceof Arrayable ? $value->toArray() : $value);
        }

        $json = json_decode((string) $value, true);

        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new InvalidArgumentException("The value for [{$key}] on [".static::class.'] is not valid JSON. It was not set.');
        }

        return $json;
    }

    private function encryptedJsonIsEquivalent($key, $current, $original): bool
    {
        $service = $this->encryptionServiceFor($key);
        $fields = $this->getEncryptableJsonAttributes()[$key];
        $storedWithCurrentKey = true;

        JsonFields::map($original, $fields, function ($value) use ($service, &$storedWithCurrentKey) {
            $storedWithCurrentKey = $storedWithCurrentKey && $service->usesCurrentKey($value);

            return $value;
        });

        if (! $storedWithCurrentKey) {
            return false;
        }

        [$current, $original] = array_map(function ($json) use ($service, $fields) {
            $plain = JsonFields::map($json, $fields, function ($value) use ($service) {
                $opened = $service->open($value);

                return $opened ? $opened['value'] : $value;
            });
            $data = is_string($plain) ? json_decode($plain, true) : null;

            return is_array($data) ? $this->sortJsonKeys($data) : null;
        }, [$current, $original]);

        return $current !== null && $current === $original;
    }

    /**
     * Postgres jsonb does not keep the order of keys.
     */
    private function sortJsonKeys(array $data): array
    {
        ksort($data);

        return array_map(fn ($value) => is_array($value) ? $this->sortJsonKeys($value) : $value, $data);
    }
}
