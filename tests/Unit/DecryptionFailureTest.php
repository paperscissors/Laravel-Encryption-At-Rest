<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Paperscissorsandglue\EncryptionAtRest\Exceptions\DecryptionFailedException;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EmailPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EncryptablePerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\JsonPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class DecryptionFailureTest extends TestCase
{
    public static function unreadable(): array
    {
        return [
            'standard, wrong key' => [false, false],
            'compact, wrong key' => [true, false],
            'standard, tampered' => [false, true],
            'compact, tampered' => [true, true],
        ];
    }

    private function unreadableValue(bool $compact, bool $tampered): string
    {
        $value = $compact ? $this->compact('ada@example.com') : $this->service()->encrypt('ada@example.com');

        if ($tampered) {
            return self::tamper($value);
        }

        $this->useKey(self::newKey(), [self::newKey()]);

        return $value;
    }

    #[DataProvider('unreadable')]
    public function testFailuresAreReportedWithoutTheValue(bool $compact, bool $tampered)
    {
        $value = $this->unreadableValue($compact, $tampered);

        $cases = [
            [EncryptablePerson::class, 'name', $value, 'name'],
            [EmailPerson::class, 'email', $value, 'email'],
            [JsonPerson::class, 'settings', json_encode(['api_key' => $value]), 'settings.api_key'],
        ];

        foreach ($cases as [$class, $column, $raw, $attribute]) {
            $id = $this->insert([$column => $raw]);
            $this->reported = [];
            $person = $class::find($id);

            $this->assertSame([], $this->reported);
            $this->assertEquals(json_decode($raw) ?? $raw, json_decode($person->$column) ?? $person->$column);
            $this->assertCount(1, $this->reported);

            $e = $this->reported[0];
            $this->assertInstanceOf(DecryptionFailedException::class, $e);
            $this->assertSame([$class, $id, $attribute], [$e->model, $e->key, $e->attribute]);
            $this->assertStringContainsString($class, $e->getMessage());
            $this->assertStringContainsString((string) $id, $e->getMessage());
            $this->assertStringContainsString($attribute, $e->getMessage());

            for (; $e; $e = $e->getPrevious()) {
                $this->assertStringNotContainsString(substr($value, 0, 12), $e->getMessage());
                $this->assertStringNotContainsString('ada@', $e->getMessage());
            }

            $this->reported = [];
            $person->toArray();
            $this->assertCount(1, $this->reported, 'toArray() reports once');
        }
    }

    #[DataProvider('unreadable')]
    public function testFailuresCanThrow(bool $compact, bool $tampered)
    {
        config(['encryption-at-rest.throw_on_decryption_failure' => true]);
        $value = $this->unreadableValue($compact, $tampered);

        foreach ([[EncryptablePerson::class, 'name'], [EmailPerson::class, 'email']] as [$class, $column]) {
            $person = $class::find($this->insert([$column => $value]));

            foreach ([fn () => $person->$column, fn () => $person->toArray()] as $read) {
                try {
                    $read();
                    $this->fail('Expected an exception.');
                } catch (DecryptionFailedException $e) {
                    $this->assertSame($column, $e->attribute);
                }
            }

            // The broken value can still be replaced.
            $person->$column = 'new@example.com';
            $person->save();
            $this->assertSame('new@example.com', $person->fresh()->$column);
        }

        $this->assertSame([], $this->reported);
    }

    public function testPlainTextIsReturnedWithoutAReport()
    {
        config(['encryption-at-rest.throw_on_decryption_failure' => true]);

        $id = $this->insert(['name' => 'Ada', 'email' => 'ada@example.com', 'settings' => '{"api_key":"plain"}']);

        $this->assertSame('Ada', EncryptablePerson::find($id)->name);
        $this->assertSame('ada@example.com', EmailPerson::find($id)->email);
        $this->assertSame('plain', json_decode(JsonPerson::find($id)->settings, true)['api_key']);
        $this->assertSame([], $this->reported);
    }

    public function testCopyingAnUnreadableEmailDoesNotIndexItsCiphertext()
    {
        $value = $this->unreadableValue(false, false);
        $id = $this->insert(['email' => $value, 'email_index' => 'original']);

        $copy = EmailPerson::find($id)->replicate(['email_index']);
        $copy->save();

        $this->assertNull($this->raw($copy->id, 'email_index'));
    }
}
