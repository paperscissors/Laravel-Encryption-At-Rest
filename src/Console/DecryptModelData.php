<?php

namespace Paperscissorsandglue\EncryptionAtRest\Console;

use BackedEnum;
use DateTimeInterface;
use Illuminate\Database\Eloquent\Model;
use UnexpectedValueException;

class DecryptModelData extends ModelDataCommand
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'encryption:decrypt-model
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
    protected $description = 'Decrypt the stored data of a model. The email_index column is kept';

    protected function verb(): string
    {
        return 'Decryption';
    }

    protected function confirmRisks(): bool
    {
        $this->warn('WARNING: This removes the protection of the stored data. It should only be used');
        $this->warn('         in specific situations or when migrating away from the encryption system.');

        return $this->confirm('Do you understand the security implications of decrypting data?', false);
    }

    protected function confirmStart(): bool
    {
        return $this->confirm('Ready to begin decryption. Continue?', false);
    }

    protected function shouldConvert(string $status): bool
    {
        return $status === self::ENCRYPTED || $status === self::PREVIOUS_KEY;
    }

    protected function convert(Model $model, string $key, $value, ?array $opened, bool $insideJson)
    {
        $plain = $opened['value'];

        if ($plain instanceof BackedEnum) {
            return $plain->value;
        }

        if ($plain instanceof DateTimeInterface) {
            return $plain->format($model->getDateFormat());
        }

        if (is_object($plain)) {
            throw new UnexpectedValueException("[{$key}] holds a PHP object, which can't be stored as plain text.");
        }

        return is_array($plain) && ! $insideJson ? json_encode($plain) : $plain;
    }
}
