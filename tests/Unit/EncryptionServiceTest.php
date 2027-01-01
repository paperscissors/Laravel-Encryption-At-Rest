<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Illuminate\Encryption\Encrypter;
use Paperscissorsandglue\EncryptionAtRest\Exceptions\EncryptedValueTooLongException;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class EncryptionServiceTest extends TestCase
{
    public static function longValues(): array
    {
        return [
            'text' => [str_repeat('n', 100)],
            'email' => [str_repeat('n', 100).'@example.com'],
            'very long' => [str_repeat('n', 5000)],
            'multibyte' => [str_repeat('é', 60)],
        ];
    }

    #[DataProvider('longValues')]
    public function testValuesThatDoNotFitThrowInsteadOfBeingCut(string $value)
    {
        try {
            $this->service()->encryptForStorage($value, true);
            $this->fail('Expected an exception.');
        } catch (EncryptedValueTooLongException $e) {
            $this->assertStringContainsString('255', $e->getMessage());
            $this->assertStringNotContainsString(mb_substr($value, 0, 5), $e->getMessage());
            $this->assertSame(255, $e->limit);
            $this->assertGreaterThan(255, $e->length);
            $this->assertNull($e->getPrevious());
        }
    }

    public function testEveryLengthEitherFitsWholeOrThrows()
    {
        for ($length = 0; $length <= 130; $length++) {
            $value = str_repeat('x', $length);

            try {
                $encrypted = $this->service()->encryptForStorage($value, true);
            } catch (EncryptedValueTooLongException $e) {
                $this->assertGreaterThan(80, $length);

                continue;
            }

            $this->assertLessThanOrEqual(255, strlen($encrypted));
            $this->assertSame($value, $this->service()->decrypt($encrypted));
        }
    }

    public function testLimitCanBeChangedOrLeftOut()
    {
        $value = str_repeat('x', 300);

        $this->assertSame($value, $this->service()->decrypt($this->service()->encryptForStorage($value)));
        $this->assertSame($value, $this->service()->decrypt($this->service()->encryptForStorage($value, false)));
        $this->assertSame($value, $this->service()->decrypt($this->service()->encryptForStorage($value, true, 1000)));

        $this->expectException(EncryptedValueTooLongException::class);
        $this->service()->encryptForStorage('short', true, 50);
    }

    public function testWrongKeyAndTamperingThrowInBothFormats()
    {
        $standard = $this->service()->encrypt('secret');
        $compact = $this->compact('secret');

        foreach ([self::tamper($standard), self::tamper($compact)] as $value) {
            $this->assertDecryptFails($value);
        }

        $this->useKey(self::newKey(), [self::newKey()]);
        $this->assertDecryptFails($standard);
        $this->assertDecryptFails($compact);
        $this->assertFalse($this->service()->isEncrypted($standard));
        $this->assertTrue($this->service()->looksEncrypted($standard));
        $this->assertTrue($this->service()->looksEncrypted($compact));
    }

    public function testPreviousKeysDecryptButNewValuesUseTheCurrentKey()
    {
        $old = $this->key;
        $standard = $this->service()->encrypt('secret');
        $compact = $this->compact('secret');

        $new = self::newKey();
        // As it arrives from the environment, with some untidy whitespace.
        $service = $this->useKey($new, self::newKey().' , '.$old.',');

        $this->assertSame('secret', $service->decrypt($standard));
        $this->assertSame('secret', $service->decrypt($compact));
        $this->assertFalse($service->usesCurrentKey($standard));
        $this->assertFalse($service->usesCurrentKey($compact));

        $freshStandard = $service->encrypt('secret');
        $freshCompact = $this->compact('secret');
        $service = $this->useKey($new);

        $this->assertSame('secret', $service->decrypt($freshStandard));
        $this->assertSame('secret', $service->decrypt($freshCompact));
        $this->assertTrue($service->usesCurrentKey($freshStandard));
    }

    public function testAppPreviousKeysApplyOnlyWhenUsingTheAppKey()
    {
        $oldAppKey = self::newKey();
        $value = (new Encrypter(base64_decode(substr($oldAppKey, 7)), 'AES-256-CBC'))->encrypt('secret');
        config(['app.previous_keys' => [$oldAppKey]]);

        $this->assertSame('secret', $this->useKey(null)->decrypt($value));

        $this->useKey(self::newKey());
        $this->assertDecryptFails($value);

        // The package's own list wins over the app's.
        $this->useKey(null, [self::newKey()]);
        $this->assertDecryptFails($value);
    }

    public function testPreviousKeysAreReadFromTheEnvironment()
    {
        putenv('ENCRYPTION_AT_REST_PREVIOUS_KEYS=one,two');
        $_ENV['ENCRYPTION_AT_REST_PREVIOUS_KEYS'] = $_SERVER['ENCRYPTION_AT_REST_PREVIOUS_KEYS'] = 'one,two';

        try {
            $this->assertSame(['one', 'two'], (require __DIR__.'/../../config/encryption-at-rest.php')['previous_keys']);
        } finally {
            putenv('ENCRYPTION_AT_REST_PREVIOUS_KEYS');
            unset($_ENV['ENCRYPTION_AT_REST_PREVIOUS_KEYS'], $_SERVER['ENCRYPTION_AT_REST_PREVIOUS_KEYS']);
        }

        $this->assertSame([], (require __DIR__.'/../../config/encryption-at-rest.php')['previous_keys']);
    }

    public function testPlainTextDoesNotLookEncrypted()
    {
        foreach (['', '0', 'Ada', 'c:', 'c:notes.txt.bak', 'C:\\dir\\a.b.c', 'a@b.com', str_repeat('A', 200), null, 5] as $value) {
            $this->assertFalse($this->service()->looksEncrypted($value), var_export($value, true));
        }
    }

    public function testCiphertextCutByTheDatabaseStillLooksEncrypted()
    {
        $this->assertTrue($this->service()->looksEncrypted(substr($this->service()->encrypt(str_repeat('x', 200)), 0, 255)));
        $this->assertTrue($this->service()->looksEncrypted(substr($this->compact(str_repeat('x', 300)), 0, 255)));
    }

    private function assertDecryptFails(string $value): void
    {
        try {
            $this->service()->decrypt($value);
        } catch (\Exception $e) {
            $this->addToAssertionCount(1);

            return;
        }

        $this->fail('Expected decryption to fail.');
    }
}
