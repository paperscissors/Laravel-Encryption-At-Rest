<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\CastJsonPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\JsonPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;

class EncryptableJsonStorageTest extends TestCase
{
    private function storedKey(int $id)
    {
        return json_decode($this->raw($id, 'settings'), true)['api_key'];
    }

    public function testFieldsAreEncryptedExactlyOnceHoweverOftenTheModelIsSaved()
    {
        $person = CastJsonPerson::create(['settings' => ['theme' => 'dark', 'api_key' => 'secret']]);

        for ($i = 0; $i < 3; $i++) {
            $person->city = "City $i";
            $person->save();
            $this->assertSame('secret', $person->settings['api_key']);
            $this->assertSame('secret', $this->service()->decrypt($this->storedKey($person->id)));
            $person = CastJsonPerson::find($person->id);
        }

        $this->assertSame(['theme' => 'dark', 'api_key' => 'secret'], array_replace(['theme' => '', 'api_key' => ''], $person->toArray()['settings']));
    }

    public function testArrowKeysAreEncrypted()
    {
        $person = CastJsonPerson::create(['settings' => ['theme' => 'dark']]);
        $person->update(['settings->api_key' => 'secret']);

        $this->assertSame('secret', $this->service()->decrypt($this->storedKey($person->id)));
        $this->assertSame('secret', $person->fresh()->settings['api_key']);
        $this->assertSame('dark', $person->fresh()->settings['theme']);
    }

    public function testPlainRowsAreEncryptedWhenTheModelIsSaved()
    {
        $id = $this->insert(['settings' => '{"api_key":"plain","meta":{},"theme":"dark"}']);
        $person = JsonPerson::find($id);
        $this->assertFalse($person->isDirty());

        $person->city = 'Oslo';
        $person->save();

        $this->assertSame('plain', $this->service()->decrypt($this->storedKey($id)));
        $this->assertStringContainsString('{}', $this->raw($id, 'settings'));
    }

    public function testNonStringFieldsKeepTheirType()
    {
        $person = CastJsonPerson::create(['settings' => ['api_key' => ['a' => 1], 'pin' => 1234]]);

        $this->assertEquals(['api_key' => ['a' => 1], 'pin' => 1234], $person->fresh()->settings);
        $this->assertStringNotContainsString('1234', $this->raw($person->id, 'settings'));
    }

    public function testNullStaysNull()
    {
        foreach ([JsonPerson::class, CastJsonPerson::class] as $class) {
            foreach ([null, '', 'null'] as $value) {
                $person = $class::create(['settings' => ['api_key' => 'x']]);
                $person->update(['settings' => $value]);

                $this->assertNull($this->raw($person->id, 'settings'));
                $this->assertNull($person->fresh()->settings);
            }
        }
    }

    public function testCollectionsAndObjectsAreStored()
    {
        $data = ['theme' => 'dark', 'api_key' => 'secret'];

        foreach ([JsonPerson::class, CastJsonPerson::class] as $class) {
            foreach ([collect($data), (object) $data, new \ArrayObject($data)] as $value) {
                $person = $class::create(['settings' => $value]);
                $settings = $person->fresh()->settings;

                $this->assertSame('secret', $this->service()->decrypt($this->storedKey($person->id)));
                $this->assertEquals($data, is_string($settings) ? json_decode($settings, true) : $settings);
            }
        }
    }

    public function testInvalidJsonIsRefusedWithoutLosingTheOldValue()
    {
        $person = JsonPerson::create(['settings' => ['api_key' => 'secret']]);

        try {
            $person->settings = '{"api_key": "hunter2"';
            $this->fail('Expected an exception.');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('settings', $e->getMessage());
            $this->assertStringNotContainsString('hunter2', $e->getMessage());
        }

        $this->assertSame('secret', json_decode($person->settings, true)['api_key']);
    }

    public function testEmptyLookingFieldsAreEncrypted()
    {
        foreach (['0', 0, false, []] as $value) {
            $person = CastJsonPerson::create(['settings' => ['api_key' => $value]]);
            $this->assertSame($value, $this->service()->decrypt($this->storedKey($person->id)));
            $this->assertSame($value, $person->fresh()->settings['api_key']);
        }

        foreach ([null, ''] as $value) {
            $person = CastJsonPerson::create(['settings' => ['api_key' => $value]]);
            $this->assertSame($value, $this->storedKey($person->id));
        }

        // Written by v0.2.0
        $id = $this->insert(['settings' => '{"api_key":"0","pin":{}}']);
        $person = CastJsonPerson::find($id);
        $this->assertSame('0', $person->settings['api_key']);
        $person->save();
        $this->assertSame('0', $this->service()->decrypt($this->storedKey($id)));
        $this->assertStringContainsString('{}', $this->raw($id, 'settings'));
    }
}
