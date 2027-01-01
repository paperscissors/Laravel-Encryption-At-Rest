<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\CastingPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\CustomLimitPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EncryptablePerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\MutatingPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class SettingAttributesTest extends TestCase
{
    public static function waysToSet(): array
    {
        $existing = fn () => EncryptablePerson::create(['name' => 'Before']);

        return [
            'create' => [fn ($v) => EncryptablePerson::create(['name' => $v])],
            'constructor' => [fn ($v) => tap(new EncryptablePerson(['name' => $v]))->save()],
            'fill' => [fn ($v) => tap($existing()->fill(['name' => $v]))->save()],
            'update' => [fn ($v) => tap($existing())->update(['name' => $v])],
            'forceFill' => [fn ($v) => tap($existing()->forceFill(['name' => $v]))->save()],
            'forceCreate' => [fn ($v) => EncryptablePerson::forceCreate(['name' => $v])],
            'setAttribute' => [fn ($v) => tap($existing()->setAttribute('name', $v))->save()],
            'assignment' => [function ($v) use ($existing) {
                $person = $existing();
                $person->name = $v;
                $person->save();

                return $person;
            }],
            'array access' => [function ($v) use ($existing) {
                $person = $existing();
                $person['name'] = $v;
                $person->save();

                return $person;
            }],
            'relationship' => [fn ($v) => $existing()->children()->create(['name' => $v])],
            'updateOrCreate' => [fn ($v) => EncryptablePerson::updateOrCreate(['id' => $existing()->id], ['name' => $v])],
            'saveQuietly' => [fn ($v) => tap($existing()->fill(['name' => $v]))->saveQuietly()],
        ];
    }

    #[DataProvider('waysToSet')]
    public function testEveryWayOfSettingEncryptsExactlyOnce(\Closure $set)
    {
        foreach (['Ada Example', '0', 'Zoë Åström-Łukasiewicz', '山田太郎 🙂', ' padded ', str_repeat('n', 80)] as $value) {
            $person = $set($value);

            $this->assertStoredEncrypted($value, $person->id, 'name');
            $this->assertSame($value, $person->name);
            $this->assertSame($value, EncryptablePerson::find($person->id)->name);
        }

        $person = $set('');
        $this->assertSame('', $this->raw($person->id, 'name'));
        $this->assertSame('', $person->fresh()->name);

        $person = $set(null);
        $this->assertNull($this->raw($person->id, 'name'));
        $this->assertNull($person->fresh()->name);
    }

    public function testOtherEmptyLookingValuesAreNotLost()
    {
        foreach ([0, false, 0.0, []] as $value) {
            $person = new EncryptablePerson;
            $person->name = $value;
            $person->save();

            $this->assertStoredEncrypted($value, $person->id, 'name');
        }
    }

    public function testStringablesAreStoredAsStrings()
    {
        $this->assertStoredEncrypted('Ada', EncryptablePerson::create(['name' => Str::of('Ada')])->id, 'name');
    }

    public function testSerializationReturnsPlainValues()
    {
        $id = EncryptablePerson::create(['name' => 'Zoë', 'phone' => '0', 'city' => 'Oslo'])->id;
        $person = EncryptablePerson::find($id);

        foreach ([$person->toArray(), json_decode($person->toJson(), true), $person->attributesToArray()] as $data) {
            $this->assertSame('Zoë', $data['name']);
            $this->assertSame('0', $data['phone']);
            $this->assertSame('Oslo', $data['city']);
            $this->assertNull($data['bio']);
        }

        $this->assertArrayNotHasKey('name', $person->makeHidden('name')->toArray());
        $this->assertStoredEncrypted('Zoë', $id, 'name');
    }

    public function testTablesWithPlainAndEncryptedRowsAreReadable()
    {
        $this->insert(['name' => 'Plain']);
        $this->insert(['name' => $this->service()->encrypt('Standard')]);
        $this->insert(['name' => $this->compact('Compact')]);
        $this->insert(['name' => null]);

        $this->assertSame(['Plain', 'Standard', 'Compact', null], EncryptablePerson::orderBy('id')->get()->pluck('name')->all());
        $this->assertSame([], $this->reported);
    }

    public function testTextThatOnlyLooksEncryptedIsEncrypted()
    {
        $foreign = $this->service()->encrypt('x');
        $foreignCompact = $this->compact('x');
        $this->useKey(self::newKey());

        foreach (['c:YWJj.YWJj.YWJj', $foreignCompact, $foreign] as $text) {
            $person = EncryptablePerson::create(['bio' => $text]);

            $this->assertStoredEncrypted($text, $person->id, 'bio');
            $this->assertSame($text, $person->fresh()->bio);
        }

        $this->assertSame([], $this->reported);
    }

    public function testRealCiphertextIsNotEncryptedAgain()
    {
        foreach ([$this->service()->encrypt('Ada'), $this->compact('Ada')] as $ciphertext) {
            $person = EncryptablePerson::create(['name' => $ciphertext]);

            $this->assertSame($ciphertext, $this->raw($person->id, 'name'));
            $this->assertSame('Ada', $person->fresh()->name);
        }

        $this->useKey(self::newKey(), [$this->key]);
        $this->assertStoredEncrypted('Ada', EncryptablePerson::create(['name' => $ciphertext])->id, 'name');
    }

    public function testMutatorsRunBeforeEncryption()
    {
        $person = MutatingPerson::create(['name' => 'ada', 'phone' => '1 2 3', 'city' => 'Oslo']);

        $this->assertStoredEncrypted('ADA', $person->id, 'name');
        $this->assertStoredEncrypted('123', $person->id, 'phone');
        $this->assertStoredEncrypted('Lives in Oslo', $person->id, 'bio');
        $this->assertSame('Oslo', $this->raw($person->id, 'city'));
        $this->assertSame('ADA/123', $person->fresh()->append('summary')->toArray()['summary']);

        $person->name = 'grace';
        $person->save();
        $this->assertStoredEncrypted('GRACE', $person->id, 'name');
    }

    public function testCastsOnEncryptedFieldsDoNotBreakSavingOrSerializing()
    {
        $person = CastingPerson::create(['name' => '5', 'phone' => '2020-01-02', 'bio' => ['a' => 1]]);
        $person = $person->fresh();
        $this->assertSame(['5', '2020-01-02', ['a' => 1]], array_values($person->only('name', 'phone', 'bio')));
        $this->assertSame('2020-01-02', $person->toArray()['phone']);

        // Casting two ciphertexts to int makes both 0: the change must not be missed.
        $person->update(['name' => '6', 'phone' => '2020-01-03', 'bio' => ['a' => 2]]);
        $this->assertStoredEncrypted('6', $person->id, 'name');
        $this->assertStoredEncrypted('2020-01-03', $person->id, 'phone');
        $this->assertStoredEncrypted(['a' => 2], $person->id, 'bio');
    }

    public function testDefaultLimitAppliesOnPostgresOnly()
    {
        $value = str_repeat('n', 100);

        if (DB::connection()->getDriverName() === 'pgsql') {
            try {
                EncryptablePerson::create(['name' => $value]);
                $this->fail('Expected an exception.');
            } catch (EncryptedValueTooLongException $e) {
                $this->assertStringContainsString('255', $e->getMessage());
                $this->assertStringContainsString('name', $e->getMessage());
                $this->assertStringNotContainsString('nnnnn', $e->getMessage());
            }

            $this->assertSame(0, DB::table('people')->count());
        } else {
            $this->assertStoredEncrypted($value, EncryptablePerson::create(['name' => $value])->id, 'name');
        }

        // "bio" has no limit on any driver, because the model says so.
        $long = str_repeat('é', 5000);
        $this->assertStoredEncrypted($long, EncryptablePerson::create(['bio' => $long])->id, 'bio');
    }

    public function testModelLimitsApplyOnEveryDriver()
    {
        $person = CustomLimitPerson::create(['name' => str_repeat('n', 20), 'bio' => str_repeat('b', 400)]);
        $this->assertStringStartsWith('c:', $this->raw($person->id, 'name'));
        $this->assertStoredEncrypted(str_repeat('b', 400), $person->id, 'bio');

        try {
            CustomLimitPerson::create(['name' => str_repeat('n', 80)]);
            $this->fail('Expected an exception.');
        } catch (EncryptedValueTooLongException $e) {
            $this->assertSame(190, $e->limit);
        }

        $this->expectException(EncryptedValueTooLongException::class);
        CustomLimitPerson::create(['bio' => array_fill(0, 200, 'item')]);
    }

    public function testCompactFieldOptionAppliesToEncryptableAttributes()
    {
        $standard = EncryptablePerson::create(['name' => 'Ada'])->id;
        $this->assertStringStartsWith('eyJpdiI6', $this->raw($standard, 'name'));

        config(['encryption-at-rest.compact_field_encryption' => true]);
        $this->reloadService();

        $person = EncryptablePerson::create(['name' => 'Zoë', 'phone' => '0', 'bio' => ['a' => 1]]);
        $this->assertStringStartsWith('c:', $this->raw($person->id, 'name'));
        $this->assertStoredEncrypted('Zoë', $person->id, 'name');
        $this->assertStoredEncrypted('0', $person->id, 'phone');
        $this->assertStoredEncrypted(['a' => 1], $person->id, 'bio');

        // Rows in the other format stay readable and don't become dirty.
        $person = EncryptablePerson::find($standard);
        $person->name = 'Ada';
        $this->assertFalse($person->isDirty());
    }
}
