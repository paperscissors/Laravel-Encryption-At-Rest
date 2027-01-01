<?php

namespace Paperscissorsandglue\EncryptionAtRest;

use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Str;
use Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException;
use Throwable;

class EncryptionService
{
    /**
     * The longest ciphertext that fits in a default string column.
     */
    public const DEFAULT_LIMIT = 255;

    /**
     * The encrypter instance.
     *
     * @var \Illuminate\Contracts\Encryption\Encrypter
     */
    protected $encrypter;

    /**
     * Encrypters for the previous keys. Never used for encrypting.
     *
     * @var array<int, \Illuminate\Encryption\Encrypter>
     */
    protected $previousEncrypters;

    /**
     * Flag for compact email encryption.
     *
     * @var bool
     */
    protected $compactEmailEncryption;
    
    /**
     * Flag for compact field encryption.
     *
     * @var bool
     */
    protected $compactFieldEncryption;

    /**
     * Create a new encryption service instance.
     *
     * @param  \Illuminate\Contracts\Encryption\Encrypter  $encrypter
     * @return void
     */
    public function __construct(Encrypter $encrypter)
    {
        $this->encrypter = $encrypter;
        $this->previousEncrypters = EncryptionAtRestEncrypter::previousEncrypters();
        $this->compactEmailEncryption = Config::get('encryption-at-rest.compact_email_encryption', false);
        $this->compactFieldEncryption = Config::get('encryption-at-rest.compact_field_encryption', false);
    }

    /**
     * Encrypt the given value.
     *
     * @param  mixed  $value
     * @param  bool|null  $forceCompact  Force compact mode regardless of config
     * @param  bool  $isFieldEncryption  Whether this is for a field or email encryption
     * @return string
     */
    public function encrypt(#[\SensitiveParameter] $value, $forceCompact = null, $isFieldEncryption = false)
    {
        // Standard encryption result - to check size
        $standardEncrypted = $this->encrypter->encrypt($value);
        
        // For emails, use the compact encryption method if enabled
        $useCompactEmail = ($forceCompact ?? $this->compactEmailEncryption) && is_string($value) && Str::contains($value, '@');
        
        // For regular fields, use compact encryption if enabled or if standard result is too long
        $useCompactField = ($forceCompact ?? $this->compactFieldEncryption) && is_string($value) && strlen($standardEncrypted) > 255;
        
        if ($useCompactEmail || $useCompactField) {
            return $this->compactEncrypt($value);
        }
        
        return $standardEncrypted;
    }
    
    /**
     * Encrypt a value for a column, switching to the shorter compact format if
     * the standard one does not fit, or if compact_field_encryption is on. A
     * value is never cut to make it fit.
     *
     * Without a $limit, only strings are checked, against DEFAULT_LIMIT. Pass a
     * $limit to have it enforced for values of every type.
     *
     * @param  mixed  $value
     * @param  bool  $databaseHasLimits  Whether database has strict column limits
     * @param  int|null  $limit  Longest ciphertext the column can hold
     * @return string
     *
     * @throws \Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException
     */
    public function encryptForStorage(#[\SensitiveParameter] $value, $databaseHasLimits = false, $limit = null)
    {
        $encrypted = $this->compactFieldEncryption && is_string($value)
            ? $this->compactEncrypt($value)
            : $this->encrypter->encrypt($value);

        if (! $databaseHasLimits || ($limit === null && ! is_string($value))) {
            return $encrypted;
        }

        $limit ??= self::DEFAULT_LIMIT;

        // The compact format holds plain strings only.
        if (strlen($encrypted) > $limit && is_string($value)) {
            $encrypted = $this->compactEncrypt($value);
        }

        if (strlen($encrypted) > $limit) {
            throw new EncryptedValueTooLongException($limit, strlen($encrypted));
        }

        return $encrypted;
    }

    /**
     * Decrypt the given value with the current key, or else a previous one.
     *
     * @param  string  $value
     * @return mixed
     *
     * @throws \Exception If no key can decrypt the value
     */
    public function decrypt($value)
    {
        return $this->decryptWithAnyKey($value)[0];
    }

    /**
     * Decrypt a stored value, or return null if it isn't really encrypted.
     *
     * Older versions could encrypt a value more than once, so every layer is
     * removed. "current" tells whether all of them used the current key.
     *
     * @param  mixed  $value
     * @return array{value: mixed, current: bool}|null
     */
    public function open($value): ?array
    {
        $opened = null;

        while ($this->looksEncrypted($value)) {
            try {
                [$value, $current] = $this->decryptWithAnyKey($value);
            } catch (Throwable $e) {
                break;
            }

            $opened = ['value' => $value, 'current' => $current && ($opened['current'] ?? true)];
        }

        return $opened;
    }

    /**
     * Whether a value really decrypts with the current or a previous key.
     *
     * @param  mixed  $value
     */
    public function isEncrypted($value): bool
    {
        return $this->open($value) !== null;
    }

    /**
     * Whether a value is encrypted with the current key.
     *
     * @param  mixed  $value
     */
    public function usesCurrentKey($value): bool
    {
        return $this->open($value)['current'] ?? false;
    }

    /**
     * Whether a value has the shape of a ciphertext, including one that was
     * damaged or cut short. This does not mean that it can be decrypted.
     *
     * @param  mixed  $value
     */
    public function looksEncrypted($value): bool
    {
        if (! is_string($value)) {
            return false;
        }

        // Compact: "c:", then a base64 IV of 16 bytes and a dot
        if (Str::startsWith($value, 'c:')) {
            return preg_match('#^c:[A-Za-z0-9+/]{22}==\.#', $value) === 1;
        }

        // Standard: base64 of {"iv":"...
        if (Str::startsWith($value, 'eyJpdiI6I')) {
            return true;
        }

        $payload = strlen($value) < 100 ? null : json_decode((string) base64_decode($value, true), true);

        return is_array($payload) && isset($payload['iv'], $payload['value'], $payload['mac']);
    }

    /**
     * @return array{0: mixed, 1: bool} The decrypted value, and whether the current key was used
     */
    private function decryptWithAnyKey($value): array
    {
        try {
            return [$this->decryptWith($this->encrypter, $value), true];
        } catch (Throwable $currentKeyFailure) {
            foreach ($this->previousEncrypters as $encrypter) {
                try {
                    return [$this->decryptWith($encrypter, $value), false];
                } catch (Throwable $e) {
                    // Try the next key
                }
            }

            throw $currentKeyFailure;
        }
    }

    private function decryptWith(Encrypter $encrypter, $value)
    {
        if (is_string($value) && Str::startsWith($value, 'c:')) {
            return $this->compactDecrypt($value, $encrypter->getKey());
        }

        return $encrypter->decrypt($value);
    }

    /**
     * Encrypt an email using a more compact representation.
     * This produces shorter output at a slight security tradeoff,
     * but is still adequately secure for most email use cases.
     *
     * @param  string  $email
     * @return string
     */
    protected function compactEncrypt(#[\SensitiveParameter] $email)
    {
        // Get the encryption key
        $key = $this->encrypter->getKey();
        
        // Simple shortened encryption for emails
        // We'll use AES-128-CBC for shorter output
        $iv = random_bytes(openssl_cipher_iv_length('aes-128-cbc'));
        $encrypted = openssl_encrypt($email, 'aes-128-cbc', $key, 0, $iv);
        
        // Create a shortened MAC (16 bytes instead of 32)
        $mac = hash_hmac('sha256', $iv . $encrypted, $key, true);
        $mac = substr($mac, 0, 16);
        
        // Format: c:{base64(iv)}.{base64(encrypted)}.{base64(mac)}
        // The 'c:' prefix indicates this is a compact encrypted value
        return 'c:' . base64_encode($iv) . '.' . base64_encode($encrypted) . '.' . base64_encode($mac);
    }
    
    /**
     * Decrypt a compact encrypted email.
     *
     * @param  string  $payload
     * @param  string|null  $key  The current key if left out
     * @return string
     * @throws \Exception If the MAC is invalid
     */
    protected function compactDecrypt($payload, #[\SensitiveParameter] $key = null)
    {
        // Get the encryption key
        $key ??= $this->encrypter->getKey();
        
        // Remove the prefix and split the parts
        $payload = substr($payload, 2); // Remove 'c:' prefix
        $parts = explode('.', $payload);
        
        if (count($parts) !== 3) {
            throw new \Exception('Invalid compact payload format');
        }
        
        $iv = base64_decode($parts[0]);
        $encrypted = base64_decode($parts[1]);
        $sentMac = base64_decode($parts[2]);
        
        // Verify the MAC
        $calcMac = hash_hmac('sha256', $iv . $encrypted, $key, true);
        $calcMac = substr($calcMac, 0, 16);
        
        if (!hash_equals($sentMac, $calcMac)) {
            throw new \Exception('Invalid MAC');
        }
        
        // Decrypt
        $decrypted = openssl_decrypt($encrypted, 'aes-128-cbc', $key, 0, $iv);
        
        if ($decrypted === false) {
            throw new \Exception('Could not decrypt data');
        }
        
        return $decrypted;
    }
}
