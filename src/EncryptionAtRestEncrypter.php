<?php

namespace Paperscissorsandglue\EncryptionAtRest;

use Illuminate\Encryption\Encrypter;
use Illuminate\Support\Facades\Config;

class EncryptionAtRestEncrypter extends Encrypter
{
    /**
     * Create a new encrypter instance.
     *
     * @return void
     */
    public function __construct()
    {
        $key = Config::get('encryption-at-rest.encryption_key') ?: Config::get('app.key');

        parent::__construct(self::parseKey($key), Config::get('encryption-at-rest.cipher'));
    }

    /**
     * Encrypters for the previous keys, used for decrypting only.
     *
     * Laravel's own support for previous keys starts at version 11 and does not
     * know the compact format, so the package keeps its own list.
     *
     * @return array<int, \Illuminate\Encryption\Encrypter>
     */
    public static function previousEncrypters(): array
    {
        $keys = self::parseKeyList(Config::get('encryption-at-rest.previous_keys'));
        $ownKey = Config::get('encryption-at-rest.encryption_key');

        if ($keys === [] && (! $ownKey || $ownKey === Config::get('app.key'))) {
            $keys = self::parseKeyList(Config::get('app.previous_keys'));
        }

        return array_map(
            fn ($key) => new Encrypter(self::parseKey($key), Config::get('encryption-at-rest.cipher')),
            $keys
        );
    }

    /**
     * @param  array|string|null  $keys
     */
    private static function parseKeyList($keys): array
    {
        $keys = is_array($keys) ? $keys : explode(',', (string) $keys);

        return array_values(array_filter(array_map(fn ($key) => trim((string) $key), $keys), 'strlen'));
    }

    private static function parseKey($key)
    {
        return strpos((string) $key, 'base64:') === 0 ? base64_decode(substr($key, 7)) : $key;
    }
}
