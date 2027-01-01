<?php

namespace Paperscissorsandglue\EncryptionAtRest\Tests\Fixtures;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Paperscissorsandglue\EncryptionAtRest\Encryptable;
use Paperscissorsandglue\EncryptionAtRest\EncryptableJson;
use Paperscissorsandglue\EncryptionAtRest\HasEncryptedEmail;

abstract class BaseModel extends Model
{
    protected $table = 'people';

    protected $guarded = [];
}

class EncryptablePerson extends BaseModel
{
    use Encryptable;

    protected $encryptable = ['name', 'phone', 'bio'];

    protected $encryptableLimits = ['bio' => null];

    public function children()
    {
        return $this->hasMany(self::class, 'parent_id');
    }
}

class SoftDeletingPerson extends EncryptablePerson
{
    use SoftDeletes;
}

class CustomLimitPerson extends BaseModel
{
    use Encryptable;

    protected $encryptable = ['name', 'phone', 'bio'];

    protected $encryptableLimits = ['name' => 190, 'bio' => 1000];
}

class CastingPerson extends BaseModel
{
    use Encryptable;

    protected $encryptable = ['name', 'phone', 'bio'];

    protected $casts = ['name' => 'integer', 'phone' => 'date', 'bio' => 'array'];
}

class MutatingPerson extends BaseModel
{
    use Encryptable;

    protected $encryptable = ['name', 'phone', 'bio'];

    public function setNameAttribute($value)
    {
        $this->attributes['name'] = strtoupper($value);
    }

    protected function phone(): Attribute
    {
        return Attribute::make(set: fn ($value) => str_replace(' ', '', $value));
    }

    // Not encrypted itself, but writes to a field that is.
    protected function city(): Attribute
    {
        return Attribute::make(set: fn ($value) => ['city' => $value, 'bio' => "Lives in {$value}"]);
    }

    public function getSummaryAttribute()
    {
        return $this->name.'/'.$this->phone;
    }
}

class EmailPerson extends BaseModel
{
    use HasEncryptedEmail;
}

class JsonPerson extends BaseModel
{
    use EncryptableJson;

    protected $encryptableJson = ['settings' => ['api_key', 'pin']];
}

class CastJsonPerson extends JsonPerson
{
    protected $casts = ['settings' => 'json'];
}
