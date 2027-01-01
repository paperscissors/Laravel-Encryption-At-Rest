<?php

namespace Paperscissorsandglue\EncryptionAtRest\Console;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Paperscissorsandglue\EncryptionAtRest\Encryptable;
use Paperscissorsandglue\EncryptionAtRest\EncryptableJson;
use Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException;
use Paperscissorsandglue\EncryptionAtRest\HasEncryptedEmail;
use Paperscissorsandglue\EncryptionAtRest\Support\JsonFields;
use PDOException;
use RuntimeException;
use Symfony\Component\Process\Process;
use Throwable;
use UnexpectedValueException;

/**
 * Shared by encryption:encrypt-model, encrypt-emails and decrypt-model.
 *
 * Rows are read and written through the query builder. What counts is the
 * stored value, not what the model makes of it, and no model events are fired
 * and no timestamps are changed. Every row is saved in its own transaction and
 * rows that need no change are left alone, so a run can be stopped and
 * repeated at any time.
 *
 * @internal
 */
abstract class ModelDataCommand extends Command
{
    protected const EMPTY = 'empty';

    protected const ENCRYPTED = 'encrypted';

    protected const PREVIOUS_KEY = 'previous key';

    protected const PLAIN = 'plain';

    protected const UNREADABLE = 'unreadable';

    /**
     * A row gets the last of these statuses that any of its fields has.
     */
    private const PRIORITY = [self::EMPTY, self::ENCRYPTED, self::PREVIOUS_KEY, self::PLAIN, self::UNREADABLE];

    /** @var array<int, string> */
    protected array $attributes = [];

    /** @var array<string, array> */
    protected array $jsonAttributes = [];

    protected bool $hasEmail = false;

    /** Leave every field except the email alone. */
    protected bool $emailOnly = false;

    /**
     * "Encryption" or "Decryption"
     */
    abstract protected function verb(): string;

    /**
     * Ask what has to be confirmed before anything else.
     */
    abstract protected function confirmRisks(): bool;

    abstract protected function confirmStart(): bool;

    /**
     * Whether a field with this status has to be converted.
     */
    abstract protected function shouldConvert(string $status): bool;

    /**
     * Convert one stored value. $opened is the decrypted value, or null if the
     * stored value is plain text.
     */
    abstract protected function convert(Model $model, string $key, $value, ?array $opened, bool $insideJson);

    public function handle()
    {
        foreach (['chunk', 'limit'] as $option) {
            $value = $this->option($option);

            if ($value !== null && (! ctype_digit((string) $value) || (int) $value < 1)) {
                $this->error("The --{$option} option must be a whole number above 0.");

                return 1;
            }
        }

        $model = $this->resolveModel($this->argument('model'));

        if (! $model || ! $this->resolveFields($model)) {
            return 1;
        }

        $dryRun = (bool) $this->option('dry-run');
        $limit = $this->option('limit') === null ? null : (int) $this->option('limit');

        if (! $dryRun && ! $this->confirmRisks()) {
            $this->info('Operation cancelled by user.');

            return 0;
        }

        if (! $dryRun && $this->option('backup') === 'true') {
            if ($this->confirm('This will create a database backup before processing. Continue?', true)) {
                if (! $this->backup($model)) {
                    $this->info('Stopped: there is no backup. Nothing was changed.');

                    return 1;
                }
            } elseif (! $this->confirm('Proceeding without backup. Are you sure you want to continue?', false)) {
                $this->info('Operation cancelled by user.');

                return 0;
            }
        }

        $this->info('Processing model: '.get_class($model));

        if ($filter = $this->option('filter')) {
            $this->info("Filter: {$filter}");
        }

        if ($dryRun) {
            $this->info('DRY RUN: No changes will be made to the database.');
        } elseif (! $this->confirmStart()) {
            $this->info('Operation cancelled by user.');

            return 0;
        }

        return $this->process($model, (int) $this->option('chunk'), $limit, $dryRun);
    }

    private function process(Model $model, int $chunk, ?int $limit, bool $dryRun): int
    {
        // Global scopes are left out: soft-deleted rows hold personal data too.
        $query = $model->newQueryWithoutScopes()->toBase();

        if ($filter = $this->option('filter')) {
            // In brackets, or an "or" would get around the paging.
            $query->whereRaw("({$filter})");
        }

        $total = $query->count();
        $total = $limit === null ? $total : min($limit, $total);
        $this->info("Found {$total} records to process.");

        $rows = array_fill_keys(self::PRIORITY, 0);
        $seen = $changed = $failed = $indexesKept = 0;
        $keyName = $model->getKeyName();
        $bar = $this->output->createProgressBar($total);
        $bar->start();

        $query->select($this->columns($model))->chunkById(
            $limit === null ? $chunk : min($chunk, $limit),
            function ($records) use ($model, $keyName, $limit, $dryRun, $bar, &$rows, &$seen, &$changed, &$failed, &$indexesKept) {
                foreach ($records as $record) {
                    if ($limit !== null && $seen >= $limit) {
                        return false;
                    }

                    $seen++;
                    $record = (array) $record;
                    $status = $this->status($model, $record);
                    $rows[$status]++;
                    $rowFailed = $status === self::UNREADABLE;

                    try {
                        if ($this->changes($model, $record) !== []) {
                            [$updated, $indexKept] = $dryRun ? [true, false] : $this->saveRow($model, $record[$keyName]);
                            $changed += (int) $updated;

                            if ($indexKept) {
                                $indexesKept++;
                                $this->rowError($record[$keyName], 'another record already has the email_index of this address. The email_index was left as it was, the other changes were saved.');
                            }
                        }

                        if ($rowFailed) {
                            $this->rowError($record[$keyName], 'a value is encrypted with an unknown key, or is damaged. It was left as it is.');
                        }
                    } catch (Throwable $e) {
                        $rowFailed = true;
                        $this->rowError($record[$keyName], $this->describe($e));
                    }

                    $failed += (int) $rowFailed;
                    $bar->advance();
                }
            },
            $keyName
        );

        $bar->finish();
        $this->newLine(2);

        $this->info('Rows before this run, by their least protected field:');
        $this->line("  Plain: {$rows[self::PLAIN]}");
        $this->line("  Already encrypted: {$rows[self::ENCRYPTED]}");
        $this->line("  Encrypted with a previous key: {$rows[self::PREVIOUS_KEY]}");
        $this->line("  Unreadable: {$rows[self::UNREADABLE]}");
        $this->line("  Nothing to encrypt: {$rows[self::EMPTY]}");

        if ($dryRun) {
            $this->info("Dry run completed. {$changed} records would be updated.");
        } else {
            $this->info("{$this->verb()} completed. {$changed} records updated.");
        }

        if ($failed > 0) {
            $this->error($dryRun ? "{$failed} records would fail." : "{$failed} records failed.");
        }

        if ($indexesKept > 0) {
            $this->error("{$indexesKept} records kept their old email_index, because another record already has the new one. Resolve the duplicates and run this command again.");
        }

        return $failed + $indexesKept > 0 ? 1 : 0;
    }

    /**
     * Update a row. If another row already has its email_index, everything but
     * the email_index is saved.
     *
     * The second attempt is a new transaction, because Postgres refuses every
     * statement in a transaction after one has failed.
     *
     * @return array{0: bool, 1: bool} Whether the row was updated, and whether it had to keep its email_index
     */
    private function saveRow(Model $model, $id): array
    {
        try {
            return [$this->updateRow($model, $id), false];
        } catch (PDOException $e) {
            if (! $this->isUniqueViolation($e)) {
                throw $e;
            }
        }

        // If another unique column was the problem, this fails again.
        return [$this->updateRow($model, $id, ['email_index']), true];
    }

    /**
     * Laravel's own exception for this doesn't exist in its first 10.x versions.
     */
    private function isUniqueViolation(PDOException $e): bool
    {
        $code = $e->errorInfo[1] ?? null;

        return (string) $e->getCode() === '23505' // Postgres
            || in_array($code, [1062, 2601, 2627], true) // MySQL, SQL Server
            || ($code === 19 && str_contains($e->getMessage(), 'UNIQUE constraint failed')); // SQLite
    }

    /**
     * Read the row again with a lock, so that a change made by the running app
     * in the meantime is not overwritten. Returns whether the row was updated.
     */
    private function updateRow(Model $model, $id, array $except = []): bool
    {
        return $model->getConnection()->transaction(function () use ($model, $id, $except) {
            $query = fn () => $model->newQueryWithoutScopes()->toBase()->where($model->getKeyName(), $id);
            $record = $query()->select($this->columns($model))->lockForUpdate()->first();
            $changes = $record ? array_diff_key($this->changes($model, (array) $record), array_flip($except)) : [];

            if ($changes !== []) {
                $query()->update($changes);
            }

            return $changes !== [];
        });
    }

    private function status(Model $model, array $record): string
    {
        $found = [self::EMPTY];

        foreach ($this->plainColumns() as $key) {
            $found[] = $this->fieldStatus($model, $key, $record[$key])[0];
        }

        foreach ($this->jsonAttributes as $key => $fields) {
            JsonFields::map($record[$key], $fields, function ($value) use ($model, $key, &$found) {
                $found[] = $this->fieldStatus($model, $key, $value)[0];

                return $value;
            });
        }

        return self::PRIORITY[max(array_map(fn ($status) => array_search($status, self::PRIORITY, true), $found))];
    }

    /**
     * The columns that have to change, with their new raw values.
     */
    protected function changes(Model $model, array $record): array
    {
        $new = [];

        foreach ($this->plainColumns() as $key) {
            $new[$key] = $this->newValue($model, $key, $record[$key], false);
        }

        foreach ($this->jsonAttributes as $key => $fields) {
            $new[$key] = JsonFields::map($record[$key], $fields, fn ($value) => $this->newValue($model, $key, $value, true));
        }

        return array_filter($new, fn ($value, $key) => $value !== $record[$key], ARRAY_FILTER_USE_BOTH);
    }

    private function newValue(Model $model, string $key, $value, bool $insideJson)
    {
        [$status, $opened] = $this->fieldStatus($model, $key, $value);

        return $this->shouldConvert($status) ? $this->convert($model, $key, $value, $opened, $insideJson) : $value;
    }

    private function fieldStatus(Model $model, string $key, $value): array
    {
        if ($value === null || $value === '') {
            return [self::EMPTY, null];
        }

        $service = $model->encryptionServiceFor($key);

        if ($opened = $service->open($value)) {
            return [$opened['current'] ? self::ENCRYPTED : self::PREVIOUS_KEY, $opened];
        }

        return [$service->looksEncrypted($value) ? self::UNREADABLE : self::PLAIN, null];
    }

    private function plainColumns(): array
    {
        return $this->hasEmail ? array_merge($this->attributes, ['email']) : $this->attributes;
    }

    protected function columns(Model $model): array
    {
        return array_values(array_unique(array_merge(
            [$model->getKeyName()],
            $this->plainColumns(),
            array_keys($this->jsonAttributes)
        )));
    }

    protected function resolveModel(string $class): ?Model
    {
        if (! class_exists($class)) {
            $this->error("Model class {$class} not found.");

            return null;
        }

        $traits = class_uses_recursive($class);

        if (! is_subclass_of($class, Model::class)
            || ! array_intersect([Encryptable::class, EncryptableJson::class, HasEncryptedEmail::class], $traits)) {
            $this->error("Model {$class} does not use any encryption traits (Encryptable, EncryptableJson, or HasEncryptedEmail).");

            return null;
        }

        return new $class;
    }

    /**
     * Find out which columns to process, and check that they exist.
     */
    private function resolveFields(Model $model): bool
    {
        $traits = class_uses_recursive($model);
        $columns = $model->getConnection()->getSchemaBuilder()->getColumnListing($model->getTable());

        $this->hasEmail = isset($traits[HasEncryptedEmail::class]);
        $this->attributes = isset($traits[Encryptable::class])
            ? array_diff($model->getEncryptableAttributes(), $this->hasEmail ? ['email'] : [])
            : [];
        $this->jsonAttributes = isset($traits[EncryptableJson::class]) ? $model->getEncryptableJsonAttributes() : [];

        if ($this->emailOnly) {
            $this->attributes = $this->jsonAttributes = [];
        }

        if ($this->hasEmail && array_diff(['email', 'email_index'], $columns)) {
            $this->error("The {$model->getTable()} table needs an email and an email_index column. Run the migration first.");

            return false;
        }

        if ($missing = array_diff(array_merge($this->attributes, array_keys($this->jsonAttributes)), $columns)) {
            $this->warn('Skipping fields without a column: '.implode(', ', $missing));
            $this->attributes = array_diff($this->attributes, $missing);
            $this->jsonAttributes = array_diff_key($this->jsonAttributes, array_flip($missing));
        }

        $fields = array_merge($this->plainColumns(), array_keys($this->jsonAttributes));

        if ($fields === []) {
            $this->error('No encrypted fields found in the model.');

            return false;
        }

        $this->info('Fields: '.implode(', ', $fields));

        return true;
    }

    private function rowError($id, string $reason): void
    {
        $this->newLine();
        $this->error("Error processing ID {$id}: {$reason}");
    }

    /**
     * Describe an error without its message, unless that is known to be safe:
     * the message of a failed query contains the values of the row.
     */
    private function describe(Throwable $e): string
    {
        if ($e instanceof EncryptedValueTooLongException || $e instanceof UnexpectedValueException) {
            return $e->getMessage();
        }

        if ($e instanceof QueryException) {
            return "the database refused the change (SQLSTATE {$e->getCode()}).";
        }

        return get_class($e);
    }

    /**
     * Create a database backup. Returns false if the run has to stop.
     */
    private function backup(Model $model): bool
    {
        $config = $model->getConnection()->getConfig();
        $directory = storage_path('app/backups');
        $file = $directory.'/'.basename($config['database']).'-'.date('Y-m-d-H-i-s').'.sql';

        if (! $backup = $this->backupCommand($config, $file)) {
            $this->warn("Automatic backup not supported for {$config['driver']} database. Please backup your database manually before proceeding.");

            return $this->confirm('Continue without backup?', false);
        }

        $this->info("Creating a backup with {$backup[0][0]}...");

        try {
            $this->createPrivateFile($file);
        } catch (Throwable $e) {
            $this->error("Database backup failed. Could not create {$file}");

            return $this->confirm('Proceed without backup?', false);
        }

        try {
            $process = new Process($backup[0], null, $backup[1], null, null);
            $process->run();
            $error = $process->isSuccessful() ? null : trim($process->getErrorOutput());
        } catch (Throwable $e) {
            $error = get_class($e);
        }

        if ($error === null) {
            $this->info("Database backup created at {$file}");

            return true;
        }

        // It is empty or incomplete, and may hold personal data.
        @unlink($file);
        $this->error("Database backup failed. {$error}");

        return $this->confirm('Proceed without backup?', false);
    }

    /**
     * Create the empty file that the dump is written to, so that only the owner
     * can read it from the start. The dump tools keep the mode of an existing
     * file. The mode of an existing folder is not changed.
     */
    private function createPrivateFile(string $file): void
    {
        $directory = dirname($file);

        if (! is_dir($directory)) {
            // The folders above it are not only for backups.
            is_dir(dirname($directory)) || mkdir(dirname($directory), 0755, true);
            mkdir($directory, 0700);
        }

        // With the umask the file never exists with a wider mode, and "x"
        // refuses a file or link that is already there.
        $umask = umask(0077);

        try {
            $handle = fopen($file, 'x');
        } finally {
            umask($umask);
        }

        if (! $handle || ! fclose($handle) || ! chmod($file, 0600)) {
            throw new RuntimeException('Could not create the backup file.');
        }
    }

    /**
     * The command that makes a backup, and its environment. The password goes in
     * the environment, because other users can see the arguments of a process.
     * No shell is involved, so nothing has to be escaped.
     *
     * @return array{0: array<int, string>, 1: array<string, string>}|null
     */
    protected function backupCommand(array $config, string $file): ?array
    {
        $tools = [
            'mysql' => ['mysqldump', '--user=', '--result-file=', 'MYSQL_PWD'],
            'pgsql' => ['pg_dump', '--username=', '--file=', 'PGPASSWORD'],
        ];

        if (! isset($tools[$config['driver']])) {
            return null;
        }

        [$binary, $userOption, $fileOption, $passwordVariable] = $tools[$config['driver']];

        $command = [$binary, $fileOption.$file];
        $host = is_array($config['host'] ?? null) ? reset($config['host']) : ($config['host'] ?? null);

        foreach ([$userOption => $config['username'] ?? null, '--host=' => $host, '--port=' => $config['port'] ?? null] as $option => $value) {
            if ($value !== null && $value !== '') {
                $command[] = $option.$value;
            }
        }

        $command[] = $config['database'];

        return [$command, [$passwordVariable => (string) ($config['password'] ?? '')]];
    }
}
