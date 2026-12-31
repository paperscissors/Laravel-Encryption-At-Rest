<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Unit;

use Paperscissorsandglue\EncryptionAtRest\Encryptable;
use Paperscissorsandglue\EncryptionAtRest\EncryptableJson;
use Paperscissorsandglue\EncryptionAtRest\HasEncryptedEmail;
use Paperscissorsandglue\EncryptionAtRest\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class TraitCombinationsTest extends TestCase
{
    private const NS = 'Paperscissorsandglue\\EncryptionAtRest\\Tests\\Fixtures';

    protected function setUp(): void
    {
        parent::setUp();

        require_once __DIR__.'/../Fixtures/CombinedModels.php';
    }

    public static function models(): array
    {
        $names = [
            'EncryptablePerson', 'EmailPerson', 'JsonPerson',
            'CombinedEJ', 'CombinedEM', 'CombinedJE', 'CombinedJM', 'CombinedME', 'CombinedMJ',
            'CombinedEJM', 'CombinedEMJ', 'CombinedJEM', 'CombinedJME', 'CombinedMEJ', 'CombinedMJE',
            'CombinedByInheritance', 'CombinedWithInsteadof',
        ];

        return array_combine($names, array_map(fn ($name) => [self::NS.'\\'.$name], $names));
    }

    #[DataProvider('models')]
    public function testEachTraitHandlesItsOwnFields(string $class)
    {
        $traits = class_uses_recursive($class);
        $settings = ['theme' => 'dark', 'api_key' => 'sécret'];

        $created = $class::create([
            'name' => 'Zoë', 'phone' => '0', 'city' => 'Oslo',
            'email' => 'Zoe@Example.com', 'settings' => json_encode($settings),
        ]);
        $id = $created->id;

        $assertStored = function ($name, $email, $apiKey) use ($id, $traits, $class) {
            if (isset($traits[Encryptable::class])) {
                $this->assertStoredEncrypted($name, $id, 'name');
                $this->assertStoredEncrypted('0', $id, 'phone');
            } else {
                $this->assertSame($name, $this->raw($id, 'name'));
            }

            if (isset($traits[HasEncryptedEmail::class])) {
                $this->assertStoredEncrypted($email, $id, 'email');
                $this->assertSame(hash('sha256', strtolower($email)), $this->raw($id, 'email_index'));
                $this->assertSame($id, $class::findByEmail(strtoupper($email))->id);
            } elseif (isset($traits[Encryptable::class]) && $class !== self::NS.'\\EncryptablePerson') {
                // Without HasEncryptedEmail, "email" in $encryptable is a normal field.
                $this->assertStoredEncrypted($email, $id, 'email');
            } else {
                $this->assertSame($email, $this->raw($id, 'email'));
            }

            $raw = json_decode($this->raw($id, 'settings'), true);
            $this->assertSame('dark', $raw['theme']);
            $this->assertSame($apiKey, isset($traits[EncryptableJson::class])
                ? $this->service()->decrypt($raw['api_key'])
                : $raw['api_key']);
            $this->assertSame('Oslo', $this->raw($id, 'city'));
        };

        $assertStored('Zoë', 'Zoe@Example.com', 'sécret');

        foreach ([$created, $class::find($id)] as $model) {
            foreach ([$model, $model->toArray(), json_decode($model->toJson(), true)] as $data) {
                $this->assertSame('Zoë', $data['name']);
                $this->assertSame('0', $data['phone']);
                $this->assertSame('Zoe@Example.com', $data['email']);
                $this->assertEquals($settings, json_decode($data['settings'], true));
            }

            $this->assertFalse($model->isDirty());
        }

        $model = $class::find($id);
        $model->name = 'Ann';
        $model->email = 'ann@example.com';
        $model->settings = json_encode(['theme' => 'dark', 'api_key' => 'other']);
        $model->save();
        $model->save();

        $assertStored('Ann', 'ann@example.com', 'other');
    }
}
