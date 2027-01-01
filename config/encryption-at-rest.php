<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Encryption Key
    |--------------------------------------------------------------------------
    |
    | This option controls the encryption key that will be used for encrypting
    | and decrypting sensitive data. If null, the application key will be used.
    |
    */
    'encryption_key' => env('ENCRYPTION_AT_REST_KEY'),

    /*
    |--------------------------------------------------------------------------
    | Previous Encryption Keys
    |--------------------------------------------------------------------------
    |
    | Keys that were used before the current one, separated by commas. They are
    | only used for decrypting: new values always use the current key. If this
    | is empty and the package uses the application key, "app.previous_keys"
    | is used instead.
    |
    */
    'previous_keys' => array_values(array_filter(
        explode(',', (string) env('ENCRYPTION_AT_REST_PREVIOUS_KEYS', ''))
    )),

    /*
    |--------------------------------------------------------------------------
    | Failed Decryption
    |--------------------------------------------------------------------------
    |
    | What to do when a stored value is encrypted but can't be decrypted. By
    | default the failure is reported to your exception handler and the raw
    | value is returned. Set this to true to throw the exception instead.
    |
    */
    'throw_on_decryption_failure' => env('ENCRYPTION_AT_REST_THROW_ON_DECRYPTION_FAILURE', false),

    /*
    |--------------------------------------------------------------------------
    | Cipher
    |--------------------------------------------------------------------------
    |
    | This cipher will be used for encrypting and decrypting sensitive data.
    | This should be one of the ciphers supported by Laravel's encrypter.
    |
    */
    'cipher' => 'AES-256-CBC',

    /*
    |--------------------------------------------------------------------------
    | Compact Mode for Emails
    |--------------------------------------------------------------------------
    |
    | When enabled, emails will be encrypted using a more compact representation
    | that produces shorter ciphertext. This is useful for databases with 
    | strict field length limits like PostgreSQL. The tradeoff is that
    | the encrypted value is marginally less secure but still adequate for
    | most use cases.
    |
    */
    'compact_email_encryption' => env('ENCRYPTION_AT_REST_COMPACT_EMAIL', false),
    
    /*
    |--------------------------------------------------------------------------
    | Compact Mode for Field Encryption
    |--------------------------------------------------------------------------
    |
    | When enabled, all fields (not just emails) will be encrypted using a more
    | compact representation that produces shorter ciphertext. This is useful for
    | databases with strict field length limits like PostgreSQL. The tradeoff is
    | that the encrypted value is marginally less secure but still adequate for
    | most use cases.
    |
    */
    'compact_field_encryption' => env('ENCRYPTION_AT_REST_COMPACT_FIELD', false),
];
