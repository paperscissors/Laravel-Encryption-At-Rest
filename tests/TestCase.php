<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as Testbench;
use Paperscissorsandglue\EncryptionAtRest\EncryptionAtRestEncrypter;
use Paperscissorsandglue\EncryptionAtRest\EncryptionAtRestServiceProvider;
use Paperscissorsandglue\EncryptionAtRest\EncryptionService;

require_once __DIR__.'/Fixtures/Models.php';

/**
 * Runs on in-memory SQLite. Set TEST_PGSQL_HOST (and optionally _PORT,
 * _DATABASE, _USERNAME, _PASSWORD) to run the same tests on Postgres.
 */
abstract class TestCase extends Testbench
{
    /** @var array<int, \Throwable> */
    protected array $reported = [];

    protected string $key;

    protected function getPackageProviders($app)
    {
        return [EncryptionAtRestServiceProvider::class];
    }

    protected function getEnvironmentSetUp($app)
    {
        $this->key = self::newKey();

        $app['config']->set('app.key', self::newKey());
        $app['config']->set('encryption-at-rest.encryption_key', $this->key);
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', getenv('TEST_PGSQL_HOST') ? [
            'driver' => 'pgsql',
            'host' => getenv('TEST_PGSQL_HOST'),
            'port' => getenv('TEST_PGSQL_PORT') ?: 5432,
            'database' => getenv('TEST_PGSQL_DATABASE') ?: 'postgres',
            'username' => getenv('TEST_PGSQL_USERNAME') ?: 'postgres',
            'password' => getenv('TEST_PGSQL_PASSWORD') ?: '',
            'charset' => 'utf8',
            'prefix' => '',
            'search_path' => 'public',
        ] : ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::dropIfExists('people');
        Schema::create('people', function ($table) {
            $table->increments('id');
            $table->integer('parent_id')->nullable();
            $table->string('name')->nullable();
            $table->string('phone')->nullable();
            $table->text('bio')->nullable();
            $table->string('city')->nullable();
            $table->string('email')->nullable();
            $table->string('email_index')->nullable()->unique();
            $table->json('settings')->nullable();
            $table->timestamps();
            $table->softDeletes();
        });

        $this->app->make(ExceptionHandler::class)->reportable(function (\Throwable $e) {
            $this->reported[] = $e;
        })->stop();
    }

    protected function tearDown(): void
    {
        if ($this->app) {
            DB::disconnect();
        }

        parent::tearDown();
    }

    protected static function newKey(): string
    {
        return 'base64:'.base64_encode(random_bytes(32));
    }

    /**
     * Switch the package to another key, as a deploy with a new .env would.
     */
    protected function useKey(?string $key, $previous = []): EncryptionService
    {
        config(['encryption-at-rest.encryption_key' => $key, 'encryption-at-rest.previous_keys' => $previous]);

        return $this->reloadService();
    }

    protected function reloadService(): EncryptionService
    {
        $this->app->forgetInstance(EncryptionAtRestEncrypter::class);
        $this->app->forgetInstance(EncryptionService::class);

        return $this->service();
    }

    protected function service(): EncryptionService
    {
        return $this->app->make(EncryptionService::class);
    }

    protected function compact(string $value): string
    {
        $method = new \ReflectionMethod(EncryptionService::class, 'compactEncrypt');
        $method->setAccessible(true);

        return $method->invoke($this->service(), $value);
    }

    protected function insert(array $row): int
    {
        return DB::table('people')->insertGetId($row);
    }

    /**
     * The value as it is in the database, bypassing the model.
     */
    protected function raw(int $id, string $column)
    {
        return DB::table('people')->where('id', $id)->value($column);
    }

    /**
     * Assert that the database holds the value encrypted exactly once.
     */
    protected function assertStoredEncrypted($expected, int $id, string $column): void
    {
        $raw = $this->raw($id, $column);

        $this->assertIsString($raw);
        $this->assertNotSame($expected, $raw);
        $this->assertSame($expected, $this->service()->decrypt($raw));
    }

    protected static function fixtures(): array
    {
        return json_decode(file_get_contents(__DIR__.'/Fixtures/v0.2.0-ciphertexts.json'), true);
    }

    /**
     * Change one character in the middle of a ciphertext's encrypted part.
     */
    protected static function tamper(string $ciphertext): string
    {
        $position = str_starts_with($ciphertext, 'c:') ? 30 : 90;
        $ciphertext[$position] = $ciphertext[$position] === 'A' ? 'B' : 'A';

        return $ciphertext;
    }
}
