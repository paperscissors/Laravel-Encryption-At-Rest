<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Illuminate\Support\Facades\DB;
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

    public function testLongAddressesSwitchToTheCompactFormatOnPostgresOnly()
    {
        $fitsCompact = str_repeat('n', 60).'@example.com';
        $fitsNeither = str_repeat('n', 120).'@example.com';
        $isPostgres = DB::connection()->getDriverName() === 'pgsql';

        $id = EmailPerson::create(['email' => 'a@b.com'])->id;
        $this->assertStringStartsWith('eyJpdiI6', $this->raw($id, 'email'));

        $id = EmailPerson::create(['email' => $fitsCompact])->id;
        $this->assertStoredEncrypted($fitsCompact, $id, 'email');
        $this->assertStringStartsWith($isPostgres ? 'c:' : 'eyJpdiI6', $this->raw($id, 'email'));
        $this->assertSame($isPostgres, strlen($this->raw($id, 'email')) <= 255);

        // A text column may hold it, so it is up to the database to refuse it.
        $id = EmailPerson::create(['email' => $fitsNeither])->id;
        $this->assertStoredEncrypted($fitsNeither, $id, 'email');
        $this->assertStringStartsWith('eyJpdiI6', $this->raw($id, 'email'));

        $this->assertSame($id, EmailPerson::findByEmail($fitsNeither)->id);
    }

    public function testCompactOptionStillAppliesToEveryAddress()
    {
        config(['encryption-at-rest.compact_email_encryption' => true]);
        $this->reloadService();

        $this->assertStringStartsWith('c:', $this->raw(EmailPerson::create(['email' => 'a@b.com'])->id, 'email'));
    }
}
