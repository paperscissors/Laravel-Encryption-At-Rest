<?php

namespace Paperscissorsandglue\EncryptionAtRest\Console;

use Illuminate\Database\Eloquent\Model;
use Paperscissorsandglue\EncryptionAtRest\HasEncryptedEmail;

/**
 * The same as encryption:encrypt-model, for the email only.
 */
class EncryptEmails extends EncryptModelData
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'encryption:encrypt-emails
                            {model : The model class to process (e.g. "App\\Models\\User")}
                            {--chunk=100 : Process records in chunks of the specified size}
                            {--limit= : Only process the first N records, to try a few rows}
                            {--dry-run : Report how many records are plain, encrypted and unreadable, without making changes}
                            {--backup=true : Create a database backup before processing}
                            {--filter= : Only process records matching a where clause (e.g. "id > 100")}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Encrypt emails for existing records and populate email_index for searching';

    protected bool $emailOnly = true;

    protected function confirmStart(): bool
    {
        return true;
    }

    protected function resolveModel(string $class): ?Model
    {
        $model = parent::resolveModel($class);

        if ($model && ! in_array(HasEncryptedEmail::class, class_uses_recursive($model), true)) {
            $this->error("Model {$class} does not use the HasEncryptedEmail trait.");

            return null;
        }

        return $model;
    }
}
