<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Illuminate\Support\Facades\DB;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\CastJsonPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EmailPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EncryptablePerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\JsonPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class DirtyTest extends TestCase
{
    public static function fields(): array
    {
        $json = fn ($v) => json_encode(['theme' => 'dark', 'api_key' => $v]);
        $array = fn ($v) => ['theme' => 'dark', 'api_key' => $v];

        return [
            'Encryptable' => [EncryptablePerson::class, 'name', fn ($v) => $v, fn ($v) => $v],
            'HasEncryptedEmail' => [EmailPerson::class, 'email', fn ($v) => $v, fn ($v) => $v],
            'EncryptableJson' => [JsonPerson::class, 'settings', $json, $json],
            'EncryptableJson with a cast' => [CastJsonPerson::class, 'settings', $array, $json],
        ];
    }

    #[DataProvider('fields')]
    public function testDirtyChecks(string $class, string $column, \Closure $value, \Closure $raw)
    {
        // Unchanged, in both formats
        foreach (['encrypt', 'compact'] as $format) {
            $cipher = $format === 'encrypt' ? $this->service()->encrypt('a@example.com') : $this->compact('a@example.com');
            $id = $this->insert([$column => $raw($cipher), 'email_index' => $column === 'email' ? hash('sha256', 'a@example.com') : null]);
            $before = $this->raw($id, $column);
            $person = $class::find($id);
            $this->assertFalse($person->isDirty());

            $person->$column = $value('a@example.com');
            $this->assertFalse($person->isDirty(), "unchanged, $format");
            $person->fill([$column => $value('b@example.com')]);
            $this->assertTrue($person->isDirty($column), "changed, $format");
            $person->$column = $value('a@example.com');
            $this->assertFalse($person->isDirty(), "changed back, $format");

            DB::enableQueryLog();
            DB::flushQueryLog();
            $person->save();
            $this->assertCount(0, DB::getQueryLog());
            $this->assertSame($before, $this->raw($id, $column));
            $person->delete();
        }

        // Changed
        $person = $class::create([$column => $value('a@example.com')]);
        $person->update([$column => $value('b@example.com')]);
        $this->assertTrue($person->wasChanged($column));
        $this->assertSame($value('b@example.com'), $person->fresh()->$column);
        $person->update([$column => null]);
        $this->assertNotSame($value('b@example.com'), $person->fresh()->$column);

        // Still plain text
        $id = $this->insert([$column => $raw('plain@example.com')]);
        $person = $class::find($id);
        $person->$column = $value('plain@example.com');
        $this->assertTrue($person->isDirty($column), 'still plain');
        $person->save();
        $this->assertCurrent('plain@example.com', $id, $column);

        // Previous key
        $id = $this->insert([$column => $raw($this->service()->encrypt('old@example.com'))]);
        $this->useKey(self::newKey(), [$this->key]);
        $person = $class::find($id);
        $this->assertFalse($person->isDirty(), 'loading a previous-key row');
        $person->$column = $value('old@example.com');
        $this->assertTrue($person->isDirty($column), 'previous key');
        $person->save();
        $this->assertCurrent('old@example.com', $id, $column);
    }

    public function testNullAndEmptyStringAreDifferent()
    {
        $person = EncryptablePerson::create(['name' => '', 'phone' => null])->fresh();
        $person->fill(['name' => '', 'phone' => null]);
        $this->assertFalse($person->isDirty());
        $person->fill(['name' => null, 'phone' => '']);
        $this->assertSame(['name', 'phone'], array_keys($person->getDirty()));
    }

    private function assertCurrent(string $expected, int $id, string $column): void
    {
        $raw = $this->raw($id, $column);
        $raw = $column === 'settings' ? json_decode($raw, true)['api_key'] : $raw;

        $this->assertTrue($this->service()->usesCurrentKey($raw));
        $this->assertSame($expected, $this->service()->decrypt($raw));
    }
}
