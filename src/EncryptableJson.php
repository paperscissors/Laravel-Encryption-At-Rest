<?php

namespace Paperscissorsandglue\EncryptionAtRest;

use Illuminate\Support\Facades\App;
use Paperscissorsandglue\EncryptionAtRest\Concerns\EncryptsAttributesAtRest;
use Paperscissorsandglue\EncryptionAtRest\Support\JsonFields;

trait EncryptableJson
{
    use EncryptsAttributesAtRest;

    /**
     * Get the attributes that should have encrypted JSON fields.
     *
     * @return array
     */
    public function getEncryptableJsonAttributes(): array
    {
        return $this->encryptableJson ?? [];
    }

    /**
     * The "booted" method of the model.
     *
     * @return void
     */
    protected static function bootEncryptableJson()
    {
        // Setting an attribute already encrypts it. This is for fields that
        // are still plain text from before the trait was added.
        static::saving(function ($model) {
            $model->encryptJsonAttributes();
        });
    }

    /**
     * Encrypt the listed JSON fields that aren't encrypted yet.
     *
     * @return void
     */
    protected function encryptJsonAttributes()
    {
        $service = $this->getJsonEncryptionService();

        foreach ($this->getEncryptableJsonAttributes() as $key => $fields) {
            if (isset($this->attributes[$key])) {
                $this->attributes[$key] = JsonFields::map(
                    $this->attributes[$key],
                    $fields,
                    // An unreadable value must not be wrapped in another layer.
                    fn ($value) => $service->looksEncrypted($value) ? $value : $service->encrypt($value)
                );
            }
        }
    }

    /**
     * Get the encryption service.
     *
     * @return \Paperscissorsandglue\EncryptionAtRest\EncryptionService
     */
    protected function getJsonEncryptionService()
    {
        return App::make(EncryptionService::class);
    }

    /**
     * Encrypt a JSON value.
     *
     * @param  mixed  $value
     * @return string
     */
    protected function encryptJsonValue($value)
    {
        return $this->getJsonEncryptionService()->encrypt($value);
    }

    /**
     * Decrypt a JSON value.
     *
     * @param  string  $value
     * @return mixed
     */
    protected function decryptJsonValue($value)
    {
        return $this->getJsonEncryptionService()->decrypt($value);
    }
}
