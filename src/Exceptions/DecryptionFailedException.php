<?php

namespace Paperscissorsandglue\EncryptionAtRest\Exceptions;

use RuntimeException;

/**
 * A stored value looks encrypted, but no current or previous key decrypts it.
 * The value itself is never part of the exception.
 */
class DecryptionFailedException extends RuntimeException
{
    public function __construct(
        public readonly string $model,
        public readonly mixed $key,
        public readonly string $attribute
    ) {
        $id = is_scalar($key) ? (string) $key : 'none';

        parent::__construct(
            "Could not decrypt [{$attribute}] on [{$model}] with key [{$id}]. It was encrypted with an unknown key, or is damaged."
        );
    }
}
