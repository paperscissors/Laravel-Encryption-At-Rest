<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EmailPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EncryptablePerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\JsonPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;

class FixtureTest extends TestCase
{
    public function testValuesWrittenByV020StillDecryptInBothFormats()
    {
        $service = $this->useKey(self::fixtures()['key']);

        foreach (self::fixtures()['values'] as $name => $value) {
            $this->assertSame($value['plain'], $service->decrypt($value['standard']), "$name standard");
            $this->assertSame($value['plain'], $service->decrypt($value['compact']), "$name compact");
        }
    }

    public function testValuesWrittenByV020DecryptWithAPreviousKey()
    {
        $service = $this->useKey(self::newKey(), [self::newKey(), self::fixtures()['key']]);

        foreach (self::fixtures()['values'] as $name => $value) {
            $this->assertSame($value['plain'], $service->decrypt($value['standard']), "$name standard");
            $this->assertSame($value['plain'], $service->decrypt($value['compact']), "$name compact");
        }
    }

    public function testRowsWrittenByV020AreReadableThroughModels()
    {
        $f = self::fixtures();
        $this->useKey($f['key']);

        $encryptable = $this->insert($f['encryptable_row']);
        $email = $this->insert($f['email_row']);
        $compactEmail = $this->insert(['email' => $f['values']['email']['compact']]);

        $this->assertSame('Ada Example', EncryptablePerson::find($encryptable)->name);
        $this->assertSame('Fixture.User@example.com', EmailPerson::find($email)->email);
        $this->assertSame('Fixture.User@example.com', EmailPerson::find($compactEmail)->email);
        $this->assertSame($email, EmailPerson::findByEmail('fixture.user@EXAMPLE.com')->id);
    }

    public function testJsonThatV020EncryptedRepeatedlyIsReadable()
    {
        $f = self::fixtures();
        $this->useKey($f['key']);

        foreach (['saved', 'saved_again'] as $row) {
            $person = JsonPerson::find($this->insert(['settings' => $f['json'][$row]]));

            $this->assertSame($f['json']['plain'], json_decode($person->settings, true), $row);
            $this->assertSame($f['json']['plain'], json_decode($person->toArray()['settings'], true), $row);
            $this->assertFalse($person->isDirty(), $row);
        }
    }
}
