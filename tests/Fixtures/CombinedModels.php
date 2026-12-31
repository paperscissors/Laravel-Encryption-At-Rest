<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures;

use Paperscissorsandglue\EncryptionAtRest\Encryptable;
use Paperscissorsandglue\EncryptionAtRest\EncryptableJson;
use Paperscissorsandglue\EncryptionAtRest\HasEncryptedEmail;

/*
 * Every combination of the traits, in every order, with a plain "use".
 */

abstract class CombinedModel extends BaseModel
{
    // Listing "email" too must not encrypt it twice.
    protected $encryptable = ['name', 'phone', 'email'];

    protected $encryptableJson = ['settings' => ['api_key', 'pin']];
}

class CombinedEJ extends CombinedModel
{
    use Encryptable, EncryptableJson;
}

class CombinedEM extends CombinedModel
{
    use Encryptable, HasEncryptedEmail;
}

class CombinedJE extends CombinedModel
{
    use EncryptableJson, Encryptable;
}

class CombinedJM extends CombinedModel
{
    use EncryptableJson, HasEncryptedEmail;
}

class CombinedME extends CombinedModel
{
    use HasEncryptedEmail, Encryptable;
}

class CombinedMJ extends CombinedModel
{
    use HasEncryptedEmail, EncryptableJson;
}

class CombinedEJM extends CombinedModel
{
    use Encryptable, EncryptableJson, HasEncryptedEmail;
}

class CombinedEMJ extends CombinedModel
{
    use Encryptable, HasEncryptedEmail, EncryptableJson;
}

class CombinedJEM extends CombinedModel
{
    use EncryptableJson, Encryptable, HasEncryptedEmail;
}

class CombinedJME extends CombinedModel
{
    use EncryptableJson, HasEncryptedEmail, Encryptable;
}

class CombinedMEJ extends CombinedModel
{
    use HasEncryptedEmail, Encryptable, EncryptableJson;
}

class CombinedMJE extends CombinedModel
{
    use HasEncryptedEmail, EncryptableJson, Encryptable;
}

class CombinedM extends CombinedModel
{
    use HasEncryptedEmail;
}

// One trait on the parent class, the others on the child.
class CombinedByInheritance extends CombinedM
{
    use Encryptable, EncryptableJson;
}

// Apps that worked around the collision in v0.2.0 must keep loading.
class CombinedWithInsteadof extends CombinedModel
{
    use Encryptable, HasEncryptedEmail {
        HasEncryptedEmail::__get insteadof Encryptable;
        HasEncryptedEmail::getAttribute insteadof Encryptable;
        HasEncryptedEmail::attributesToArray insteadof Encryptable;
        Encryptable::getAttribute as protected encryptableGetAttribute;
    }
}

class CombinedLimited extends CombinedEMJ
{
    protected $encryptableLimits = ['name' => 255];
}
