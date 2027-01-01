<?php

namespace Paperscissorsandglue\EncryptionAtRest\Console;

use Illuminate\Database\Eloquent\Model;

class EncryptModelData extends ModelDataCommand
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'encryption:encrypt-model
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
    protected $description = 'Encrypt existing data of a model, and move data from a previous key to the current one';

    protected function verb(): string
    {
        return 'Encryption';
    }

    protected function confirmRisks(): bool
    {
        return true;
    }

    protected function confirmStart(): bool
    {
        return $this->confirm('Ready to begin encryption. Continue?', true);
    }

    protected function shouldConvert(string $status): bool
    {
        return $status === self::PLAIN || $status === self::PREVIOUS_KEY;
    }

    protected function convert(Model $model, string $key, $value, ?array $opened, bool $insideJson)
    {
        return $model->encryptForColumn($key, $value);
    }

    protected function columns(Model $model): array
    {
        return array_merge(parent::columns($model), $this->hasEmail ? ['email_index'] : []);
    }

    protected function changes(Model $model, array $record): array
    {
        $changes = parent::changes($model, $record);

        // Also repairs an index that is missing, or that was built from the
        // ciphertext by an older version.
        if ($this->hasEmail) {
            $opened = $model->encryptionServiceFor('email')->open($changes['email'] ?? $record['email']);

            if ($opened && $record['email_index'] !== $index = $model->getEmailIndexHash($opened['value'])) {
                $changes['email_index'] = $index;
            }
        }

        return $changes;
    }
}
