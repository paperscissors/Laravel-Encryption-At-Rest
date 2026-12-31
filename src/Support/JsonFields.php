<?php

namespace Paperscissorsandglue\EncryptionAtRest\Support;

/**
 * Changes chosen top-level fields of a JSON document and leaves the rest alone.
 *
 * @internal
 */
final class JsonFields
{
    /**
     * Run a callback on each listed field that has a value. If nothing changes,
     * the original string is returned, so that its formatting is kept.
     *
     * @param  mixed  $json
     * @param  callable(mixed $value, string $field): mixed  $callback
     * @return mixed
     */
    public static function map($json, array $fields, callable $callback)
    {
        // Decoded as objects, so that an empty {} does not turn into [].
        $data = is_string($json) ? json_decode($json) : null;

        if (! is_object($data) && ! is_array($data)) {
            return $json;
        }

        $changed = false;

        foreach ($fields as $field) {
            $value = is_object($data) ? ($data->{$field} ?? null) : ($data[$field] ?? null);

            if (is_object($value) || is_array($value)) {
                $value = json_decode(json_encode($value), true);
            }

            if (empty($value) || ($new = $callback($value, $field)) === $value) {
                continue;
            }

            if (is_object($data)) {
                $data->{$field} = $new;
            } else {
                $data[$field] = $new;
            }

            $changed = true;
        }

        return $changed ? json_encode($data, JSON_PRESERVE_ZERO_FRACTION) : $json;
    }
}
