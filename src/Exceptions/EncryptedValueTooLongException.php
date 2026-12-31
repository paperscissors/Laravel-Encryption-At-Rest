<?php

namespace Paperscissorsandglue\EncryptionAtRest\Exceptions;

use RuntimeException;

/**
 * Thrown when a value does not fit in its column once encrypted.
 * The value itself is never part of the exception.
 */
class EncryptedValueTooLongException extends RuntimeException
{
    public function __construct(
        public readonly int $limit,
        public readonly int $length,
        public readonly ?string $model = null,
        public readonly ?string $attribute = null
    ) {
        $subject = $attribute === null ? 'The value' : "The value for [{$attribute}] on [{$model}]";

        parent::__construct(
            "{$subject} is {$length} characters long once encrypted, which is over the limit of {$limit}. It was not stored."
        );
    }

    public function forAttribute(string $model, string $attribute): self
    {
        return new self($this->limit, $this->length, $model, $attribute);
    }
}
