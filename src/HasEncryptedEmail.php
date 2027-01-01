<?php

namespace Paperscissorsandglue\EncryptionAtRest;

use Illuminate\Support\Facades\App;
use Illuminate\Support\Str;
use Paperscissorsandglue\EncryptionAtRest\Concerns\EncryptsAttributesAtRest;

trait HasEncryptedEmail
{
    use EncryptsAttributesAtRest;

    /**
     * Boot the trait
     */
    public static function bootHasEncryptedEmail()
    {
        static::creating(function ($model) {
            $model->handleEmailEncryption();
        });

        static::updating(function ($model) {
            // Only rehash if the email is changed
            if ($model->isDirty('email')) {
                $model->handleEmailEncryption();
            }
        });
    }
    
    /**
     * Get the email address that should be used for password resets.
     * This method is required for Laravel's password reset functionality.
     *
     * @return string
     */
    public function getEmailForPasswordReset()
    {
        // The email is decrypted by getAttribute()
        return $this->email;
    }
    
    /**
     * Find user by email for authentication
     * Used by Laravel Passport and other auth systems
     *
     * @param string $username The email to search by
     * @return \Illuminate\Database\Eloquent\Model|null
     */
    public function findForPassport($username)
    {
        return static::whereEmail($username)->first();
    }

    /**
     * Handle email encryption and hashing when setting the email
     */
    protected function handleEmailEncryption()
    {
        $raw = $this->attributes['email'] ?? null;

        if ($raw === null || $raw === '') {
            return;
        }

        $service = $this->getEmailEncryptionService();
        $opened = $service->open($raw);

        // The index of an unreadable address would be a hash of its ciphertext.
        if (! $opened && $service->looksEncrypted($raw)) {
            return;
        }

        $this->email_index = $this->getEmailIndexHash($opened ? $opened['value'] : $raw);
    }

    /**
     * Create a normalized hash of the email for indexing
     */
    public function getEmailIndexHash($email)
    {
        // Normalize email (lowercase)
        $email = Str::lower($email);
        
        // Create a deterministic hash that will be the same for identical emails
        // We use sha256 for deterministic behavior but secure enough for this purpose
        return hash('sha256', $email);
    }

    /**
     * Find a user by their email
     */
    public static function findByEmail($email)
    {
        $instance = new static;
        $emailHash = $instance->getEmailIndexHash($email);
        
        return static::where('email_index', $emailHash)->first();
    }

    /**
     * Create a scope to query by email
     */
    public function scopeWhereEmail($query, $email)
    {
        $emailHash = $this->getEmailIndexHash($email);
        
        return $query->where('email_index', $emailHash);
    }
    
    /**
     * Get the encryption service.
     */
    protected function getEmailEncryptionService()
    {
        return App::make(EncryptionService::class);
    }
}
