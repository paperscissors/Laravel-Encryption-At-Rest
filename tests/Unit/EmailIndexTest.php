<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures\EmailPerson;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;

class EmailIndexTest extends TestCase
{
    public function testIndexIsBuiltFromTheDecryptedAddress()
    {
        $hash = hash('sha256', 'ada@example.com');
        $previous = $this->service()->encrypt('Ada@Example.com');
        $this->useKey(self::newKey(), [$this->key]);

        foreach ([$this->service()->encrypt('Ada@Example.com'), $this->compact('Ada@Example.com'), $previous, 'Ada@Example.com'] as $value) {
            $person = EmailPerson::create(['email' => $value]);

            $this->assertSame($hash, $this->raw($person->id, 'email_index'));
            $this->assertStoredEncrypted('Ada@Example.com', $person->id, 'email');
            $this->assertSame($person->id, EmailPerson::findByEmail('ada@example.com')->id);
            $person->delete();
        }
    }

    public function testEmptyEmailsAreStoredAsNull()
    {
        foreach ([null, ''] as $value) {
            $person = EmailPerson::create(['email' => 'ada@example.com']);
            $person->update(['email' => $value]);

            $this->assertNull($this->raw($person->id, 'email'));
            $this->assertNull($this->raw($person->id, 'email_index'));
            $this->assertNull($person->fresh()->email);
        }
    }

    public function testToArrayAndToJsonReturnThePlainAddress()
    {
        $person = EmailPerson::create(['email' => 'ada@example.com'])->fresh();

        $this->assertSame('ada@example.com', $person->toArray()['email']);
        $this->assertSame('ada@example.com', json_decode($person->toJson(), true)['email']);
    }
}
