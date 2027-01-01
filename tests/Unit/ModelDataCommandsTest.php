<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Paperscissorsandglue\EncryptionAtRest\Console\EncryptModelData;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Console\Tester\CommandTester;

class ModelDataCommandsTest extends TestCase
{
    private const DATE = '2020-01-01 00:00:00';

    private const MODEL = Fixtures\CombinedEMJ::class;

    protected function setUp(): void
    {
        parent::setUp();

        require_once __DIR__.'/../Fixtures/CombinedModels.php';
    }

    private function command(string $name, array $options = [], string $model = self::MODEL): array
    {
        $tester = new CommandTester(Artisan::all()["encryption:$name"]);
        $tester->setInputs(['yes', 'yes']);
        $code = $tester->execute(['model' => $model, '--backup' => 'false'] + $options);

        return [$code, preg_replace('/\s+/', ' ', $tester->getDisplay())];
    }

    private function row(int $i, array $extra = []): int
    {
        return $this->insert($extra + [
            'name' => "Person $i é", 'phone' => '0', 'city' => 'Oslo',
            'email' => "Person$i@example.com", 'settings' => '{"theme": "dark", "api_key": "key-'.$i.'", "meta": {}}',
            'created_at' => self::DATE, 'updated_at' => self::DATE,
        ]);
    }

    private function table(): array
    {
        return DB::table('people')->orderBy('id')->get()->map(fn ($row) => (array) $row)->all();
    }

    private function countEncrypted(): int
    {
        return DB::table('people')->pluck('name')->filter(fn ($v) => $this->service()->isEncrypted($v))->count();
    }

    private function assertRowEncrypted(int $id, int $i): void
    {
        $this->assertStoredEncrypted("Person $i é", $id, 'name');
        $this->assertStoredEncrypted('0', $id, 'phone');
        $this->assertStoredEncrypted("Person$i@example.com", $id, 'email');
        $this->assertSame(hash('sha256', "person$i@example.com"), $this->raw($id, 'email_index'));
        $this->assertSame("key-$i", $this->service()->decrypt(json_decode($this->raw($id, 'settings'), true)['api_key']));
        $this->assertSame('Oslo', $this->raw($id, 'city'));
        $this->assertStringStartsWith(self::DATE, $this->raw($id, 'updated_at'));
    }

    public function testFullRoundTrip()
    {
        $ids = array_map(fn ($i) => $this->row($i), range(1, 7));
        $this->insert([]);
        $before = $this->table();

        $events = 0;
        Event::listen('eloquent.*', function ($event) use (&$events) {
            $events += preg_match('/(sav|creat|updat)(ing|ed)/', $event);
        });

        [$code, $output] = $this->command('encrypt-model', ['--chunk' => 3]);
        $this->assertSame(0, $code, $output);
        foreach ($ids as $i => $id) {
            $this->assertRowEncrypted($id, $i + 1);
        }
        $this->assertSame(self::MODEL::findByEmail('PERSON3@example.com')->id, $ids[2]);

        // A second run changes nothing at all.
        $encrypted = $this->table();
        [$code] = $this->command('encrypt-model');
        $this->assertSame(0, $code);
        $this->assertSame($encrypted, $this->table());

        [$code, $output] = $this->command('decrypt-model', ['--chunk' => 3]);
        $this->assertSame(0, $code, $output);
        $after = $this->table();
        foreach ($after as $n => $row) {
            $this->assertEquals(json_decode($before[$n]['settings'] ?? 'null'), json_decode($row['settings'] ?? 'null'));
            unset($after[$n]['settings'], $before[$n]['settings'], $after[$n]['email_index'], $before[$n]['email_index']);
        }
        $this->assertSame($before, $after);
        $this->assertSame(hash('sha256', 'person1@example.com'), $this->raw($ids[0], 'email_index'));

        $decrypted = $this->table();
        [$code] = $this->command('decrypt-model');
        $this->assertSame(0, $code);
        $this->assertSame($decrypted, $this->table());
        $this->assertSame(0, $events);
    }

    public function testDryRunCountsRowsWithoutChangingOrPrintingThem()
    {
        $this->row(1);
        $this->row(2);
        $this->row(3, ['email' => null, 'settings' => null, 'phone' => null, 'name' => $this->service()->encrypt('Secret')]);
        $this->row(4, ['name' => self::tamper($this->compact('Secret'))]);
        $before = $this->table();

        foreach (['encrypt-model', 'decrypt-model'] as $command) {
            [$code, $output] = $this->command($command, ['--dry-run' => true]);

            // Row 4 would fail in a real run, so the dry run says so too.
            $this->assertSame(1, $code);
            $this->assertStringContainsString('Plain: 2', $output);
            $this->assertStringContainsString('Already encrypted: 1', $output);
            $this->assertStringContainsString('Unreadable: 1', $output);
            $this->assertSame($before, $this->table());

            foreach (['Person', 'Secret', 'key-', '@example', 'eyJpdiI6', 'c:'] as $value) {
                $this->assertStringNotContainsString($value, $output);
            }
        }
    }

    public function testPartialRunsCanBeContinued()
    {
        $ids = array_map(fn ($i) => $this->row($i), range(1, 6));

        [$code] = $this->command('encrypt-model', ['--limit' => 2]);
        $this->assertSame(0, $code);
        $this->assertSame(2, $this->countEncrypted());
        $first = $this->table()[0];

        [$code] = $this->command('encrypt-model', ['--limit' => 5, '--chunk' => 2]);
        $this->assertSame(0, $code);
        $this->assertSame(5, $this->countEncrypted());

        $this->command('encrypt-model');
        $this->assertSame(6, $this->countEncrypted());
        $this->assertSame($first, $this->table()[0]);
        foreach ($ids as $i => $id) {
            $this->assertRowEncrypted($id, $i + 1);
        }

        $this->command('decrypt-model', ['--limit' => 2]);
        $this->assertSame(4, $this->countEncrypted());
        $this->command('decrypt-model');
        $this->assertSame(0, $this->countEncrypted());
    }

    public function testRowsWithEncryptedEmailsGetTheirMissingOrWrongIndex()
    {
        $cipher = $this->service()->encrypt('Person1@example.com');
        $missing = $this->row(1, ['email' => $cipher]);
        $wrong = $this->row(2, ['email' => $this->compact('Person2@example.com'), 'email_index' => hash('sha256', 'ciphertext')]);

        [$code] = $this->command('encrypt-model');

        $this->assertSame(0, $code);
        $this->assertRowEncrypted($missing, 1);
        $this->assertRowEncrypted($wrong, 2);
        $this->assertSame($cipher, $this->raw($missing, 'email'));
    }

    public function testUnreadableValuesAreLeftAloneAndFailTheRun()
    {
        $broken = self::tamper($this->service()->encrypt('Secret'));
        $id = $this->row(1, ['name' => $broken]);
        $other = $this->row(2);

        [$code] = $this->command('encrypt-model');
        $this->assertSame(1, $code);
        $this->assertSame($broken, $this->raw($id, 'name'));
        $this->assertStoredEncrypted('0', $id, 'phone');
        $this->assertRowEncrypted($other, 2);

        [$code] = $this->command('decrypt-model');
        $this->assertSame(1, $code);
        $this->assertSame($broken, $this->raw($id, 'name'));
        $this->assertSame('0', $this->raw($id, 'phone'));
        $this->assertSame('Person 2 é', $this->raw($other, 'name'));
    }

    public function testAFailedRowDoesNotStopTheOthersOrLeakItsValues()
    {
        $this->row(1);
        $duplicate = $this->row(2, ['email' => 'PERSON1@example.com']);
        $tooLong = $this->row(3, ['name' => str_repeat('n', 200)]);
        $last = $this->row(4);

        [$code, $output] = $this->command('encrypt-model', [], Fixtures\CombinedLimited::class);

        $this->assertSame(1, $code);
        $this->assertStringContainsString("ID $duplicate", $output);
        $this->assertStringContainsString("ID $tooLong", $output);
        $this->assertStringContainsString('255', $output);
        $this->assertStringNotContainsString('PERSON1', $output);
        $this->assertStringNotContainsString('nnnnn', $output);
        $this->assertStoredEncrypted('Person 2 é', $duplicate, 'name');
        $this->assertSame(str_repeat('n', 200), $this->raw($tooLong, 'name'));
        $this->assertRowEncrypted($last, 4);
    }

    public function testRowsUsingAPreviousKeyMoveToTheCurrentKey()
    {
        $id = $this->row(1);
        $this->command('encrypt-model');
        $new = self::newKey();
        $this->useKey($new, [$this->key]);

        [, $output] = $this->command('encrypt-model', ['--dry-run' => true]);
        $this->assertStringContainsString('Encrypted with a previous key: 1', $output);
        [$code] = $this->command('encrypt-model');
        $this->assertSame(0, $code);

        $this->useKey($new);
        $this->assertRowEncrypted($id, 1);
    }

    public function testSoftDeletedRowsAreIncluded()
    {
        $id = $this->row(1, ['deleted_at' => self::DATE]);

        $this->command('encrypt-model', [], Fixtures\SoftDeletingPerson::class);

        $this->assertStoredEncrypted('Person 1 é', $id, 'name');
    }

    public function testFilterCannotEscapePaging()
    {
        array_map(fn ($i) => $this->row($i), range(1, 5));

        [$code] = $this->command('encrypt-model', ['--filter' => 'id = 1 or id > 3', '--chunk' => 1]);

        $this->assertSame(0, $code);
        $this->assertSame(3, $this->countEncrypted());
    }

    public function testV020JsonIsUnwrappedCompletely()
    {
        $f = self::fixtures();
        $this->useKey($f['key']);
        $id = $this->insert(['settings' => $f['json']['saved_again']]);

        [$code] = $this->command('decrypt-model');

        $this->assertSame(0, $code);
        $this->assertEquals($f['json']['plain'], json_decode($this->raw($id, 'settings'), true));
    }

    public function testInvalidArgumentsFail()
    {
        $this->assertSame(1, $this->command('encrypt-model', [], 'NoSuchModel')[0]);
        $this->assertSame(1, $this->command('encrypt-model', ['--limit' => 'x'])[0]);
        $this->assertSame(1, $this->command('encrypt-model', ['--chunk' => '0'])[0]);
        $this->assertSame(1, $this->command('decrypt-model', [], self::class)[0]);
    }

    public function testCommandsStillAskForConfirmation()
    {
        $id = $this->row(1);

        $this->artisan('encryption:encrypt-model', ['model' => self::MODEL, '--backup' => 'false'])
            ->expectsConfirmation('Ready to begin encryption. Continue?', 'no')
            ->assertExitCode(0);
        $this->assertSame('Person 1 é', $this->raw($id, 'name'));

        $this->artisan('encryption:encrypt-model', ['model' => self::MODEL, '--backup' => 'false'])
            ->expectsConfirmation('Ready to begin encryption. Continue?', 'yes')
            ->assertExitCode(0);

        $this->artisan('encryption:decrypt-model', ['model' => self::MODEL, '--backup' => 'false'])
            ->expectsConfirmation('Do you understand the security implications of decrypting data?', 'no')
            ->assertExitCode(0);
        $this->assertRowEncrypted($id, 1);
    }

    public function testEncryptEmailsEncryptsOnlyTheEmail()
    {
        $ids = [$this->row(1), $this->row(2)];

        [$code, $output] = $this->command('encrypt-emails', ['--dry-run' => true]);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('Plain: 2', $output);
        $this->assertStringNotContainsString('@example', $output);
        $this->assertSame('Person1@example.com', $this->raw($ids[0], 'email'));

        [$code, $output] = $this->command('encrypt-emails', ['--chunk' => 1]);
        $this->assertSame(0, $code, $output);
        foreach ($ids as $i => $id) {
            $this->assertStoredEncrypted('Person'.($i + 1).'@example.com', $id, 'email');
            $this->assertSame(hash('sha256', 'person'.($i + 1).'@example.com'), $this->raw($id, 'email_index'));
            $this->assertStringStartsWith(self::DATE, $this->raw($id, 'updated_at'));
        }
        $this->assertSame('Person 1 é', $this->raw($ids[0], 'name'));

        $before = $this->table();
        $this->assertSame(0, $this->command('encrypt-emails')[0]);
        $this->assertSame($before, $this->table());

        $this->assertSame(1, $this->command('encrypt-emails', [], Fixtures\EncryptablePerson::class)[0]);
    }

    public function testBackupsKeepThePasswordOutOfTheCommandLine()
    {
        $config = ['host' => 'db', 'port' => 1234, 'database' => 'my db', 'username' => "o'neil", 'password' => 'p$ss "word"'];
        $method = new \ReflectionMethod(EncryptModelData::class, 'backupCommand');
        $method->setAccessible(true);

        foreach (['mysql' => ['mysqldump', 'MYSQL_PWD'], 'pgsql' => ['pg_dump', 'PGPASSWORD']] as $driver => [$binary, $variable]) {
            [$command, $env] = $method->invoke(new EncryptModelData, $config + ['driver' => $driver], '/tmp/x.sql');

            $this->assertSame($binary, $command[0]);
            $this->assertStringNotContainsString('p$ss', implode(' ', $command));
            $this->assertContains('my db', $command);
            $this->assertContains("--user=o'neil", str_replace('--username=', '--user=', $command));
            $this->assertSame([$variable => 'p$ss "word"'], $env);
        }

        $this->assertNull($method->invoke(new EncryptModelData, ['driver' => 'sqlite'], '/tmp/x.sql'));
    }

    #[DataProvider('encryptCommands')]
    public function testATakenEmailIndexDoesNotStopTheRowFromBeingEncrypted(string $command)
    {
        $stale = hash('sha256', 'stale');
        $owner = $this->row(1);
        $missing = $this->row(2, ['email' => 'PERSON1@example.com']);
        $wrong = $this->row(3, ['email' => $this->service()->encrypt('person1@Example.com'), 'email_index' => $stale]);
        $last = $this->row(4);

        [$code, $output] = $this->command($command);

        $this->assertSame(1, $code);
        $this->assertStoredEncrypted('PERSON1@example.com', $missing, 'email');
        $this->assertStoredEncrypted('person1@Example.com', $wrong, 'email');
        $this->assertNull($this->raw($missing, 'email_index'));
        $this->assertSame($stale, $this->raw($wrong, 'email_index'));
        $this->assertSame(hash('sha256', 'person1@example.com'), $this->raw($owner, 'email_index'));
        $this->assertSame(hash('sha256', 'person4@example.com'), $this->raw($last, 'email_index'));

        if ($command === 'encrypt-model') {
            foreach ([$missing => 2, $wrong => 3] as $id => $i) {
                $this->assertStoredEncrypted("Person $i é", $id, 'name');
                $this->assertStoredEncrypted('0', $id, 'phone');
            }
        }

        foreach ([$missing, $wrong] as $id) {
            $this->assertStringContainsString("ID $id: another record already has the email_index", $output);
        }
        $this->assertStringContainsString('2 records kept their old email_index', $output);
        $this->assertStringNotContainsStringIgnoringCase('@example', $output);
        $this->assertStringNotContainsString(hash('sha256', 'person1@example.com'), $output);

        // Again: the same report, and nothing changes.
        $before = $this->table();
        [$code, $output] = $this->command($command);
        $this->assertSame(1, $code);
        $this->assertSame($before, $this->table());
        $this->assertStringContainsString("ID $missing: another record", $output);
        $this->assertStringContainsString(' 0 records updated.', $output);

        // Once the duplicates are gone, the next run repairs the index.
        DB::table('people')->whereIn('id', [$owner, $wrong])->delete();
        [$code] = $this->command($command);
        $this->assertSame(0, $code);
        $this->assertSame(hash('sha256', 'person1@example.com'), $this->raw($missing, 'email_index'));
    }

    public static function encryptCommands(): array
    {
        return [['encrypt-model'], ['encrypt-emails']];
    }

    public function testATakenEmailIndexDoesNotAbortASurroundingTransaction()
    {
        $this->row(1);
        $duplicate = $this->row(2, ['email' => 'PERSON1@example.com']);
        $last = $this->row(3);

        DB::transaction(fn () => $this->command('encrypt-model'));

        $this->assertStoredEncrypted('Person 2 é', $duplicate, 'name');
        $this->assertNull($this->raw($duplicate, 'email_index'));
        $this->assertRowEncrypted($last, 3);
    }

    /**
     * Run encrypt-model with a PHP script in place of the dump tool. The script
     * gets the backup file as its argument.
     */
    private function backupWith(string $script): array
    {
        $command = new class($script) extends EncryptModelData
        {
            public function __construct(private string $script)
            {
                parent::__construct();
            }

            protected function backupCommand(array $config, string $file): ?array
            {
                return [[PHP_BINARY, '-r', $this->script, $file], []];
            }
        };
        $command->setLaravel($this->app);

        $tester = new CommandTester($command);
        $tester->setInputs(['yes', 'no']);
        $umask = umask(0);

        try {
            $code = $tester->execute(['model' => self::MODEL]);
        } finally {
            umask($umask);
        }

        return [$code, $tester->getDisplay()];
    }

    private function useTemporaryStorage(): string
    {
        $path = sys_get_temp_dir().'/encryption-at-rest-'.bin2hex(random_bytes(6));
        mkdir($path);
        $this->app->useStoragePath($path);
        $this->beforeApplicationDestroyed(fn () => (new Filesystem)->deleteDirectory($path));

        return $path;
    }

    private static function mode(string $path): string
    {
        clearstatcache();

        return decoct(fileperms($path) & 0777);
    }

    public function testOnlyTheOwnerCanReadBackups()
    {
        $storage = $this->useTemporaryStorage();

        // The "dump" holds the mode the file had before anything was written.
        [$code, $output] = $this->backupWith('file_put_contents($argv[1], decoct(fileperms($argv[1]) & 0777));');

        $this->assertSame(0, $code, $output);
        $files = glob("$storage/app/backups/*.sql");
        $this->assertCount(1, $files);
        $this->assertSame('600', file_get_contents($files[0]));
        $this->assertSame('600', self::mode($files[0]));
        $this->assertSame('700', self::mode("$storage/app/backups"));
        $this->assertSame('755', self::mode("$storage/app"));
    }

    public function testTheModeOfAnExistingBackupFolderIsKept()
    {
        $storage = $this->useTemporaryStorage();
        mkdir("$storage/app/backups", 0777, true);
        chmod("$storage/app/backups", 0750);

        $this->backupWith('file_put_contents($argv[1], "dump");');

        $this->assertSame('750', self::mode("$storage/app/backups"));
        $this->assertSame('600', self::mode(glob("$storage/app/backups/*.sql")[0]));
    }

    public function testAFailedBackupLeavesNoFileAndStopsTheRun()
    {
        $storage = $this->useTemporaryStorage();
        $id = $this->row(1);

        [$code] = $this->backupWith('file_put_contents($argv[1], "part of a dump"); exit(1);');

        $this->assertSame(1, $code);
        $this->assertSame([], glob("$storage/app/backups/*"));
        $this->assertSame('Person 1 é', $this->raw($id, 'name'));
    }
}
