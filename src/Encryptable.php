<?php

namespace Paperscissorsandglue\EncryptionAtRest;

use Illuminate\Support\Facades\App;
use Paperscissorsandglue\EncryptionAtRest\Concerns\EncryptsAttributesAtRest;

/**
 * Encrypts the attributes listed in $encryptable.
 *
 * On Postgres a ciphertext may be at most 255 characters long. Models can set
 * another limit per attribute, or null for none, on any database:
 *
 *     protected $encryptableLimits = ['notes' => null, 'name' => 500];
 */
trait Encryptable
{
    use EncryptsAttributesAtRest;

    /**
     * Get the attributes that should be encrypted.
     *
     * @return array
     */
    public function getEncryptableAttributes(): array
    {
        return $this->encryptable ?? [];
    }

    /**
     * Get the encryption service.
     *
     * @return \Paperscissorsandglue\EncryptionAtRest\EncryptionService
     */
    protected function getEncryptionService()
    {
        return App::make(EncryptionService::class);
    }

    /**
     * Encrypt a value.
     *
     * @param  mixed  $value
     * @return string
     */
    protected function encryptValue($value)
    {
        return $this->getEncryptionService()->encrypt($value);
    }
    
    /**
     * Encrypt a value for storage with automatic size management.
     *
     * @param  mixed  $value
     * @param  bool  $databaseHasLimits
     * @return string
     */
    protected function encryptValueForStorage($value, $databaseHasLimits = false)
    {
        return $this->getEncryptionService()->encryptForStorage($value, $databaseHasLimits);
    }

    /**
     * Decrypt a value.
     *
     * @param  string  $value
     * @return mixed
     */
    protected function decryptValue($value)
    {
        $service = $this->getEncryptionService();
        $opened = $service->open($value);

        return $opened ? $opened['value'] : $service->decrypt($value);
    }

    /**
     * Check if a value really decrypts with the current or a previous key.
     *
     * @param  mixed  $value
     * @return bool
     */
    protected function isValueEncrypted($value)
    {
        return $this->getEncryptionService()->isEncrypted($value);
    }
}
