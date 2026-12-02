<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use Qiick\Access\Laravel\MigrationSettings;

/** The shared group identity, lifecycle and membership relations.
 *
 * @property bool $is_instance
 * @property string|null $organisation_id
 *
 * @api
 */
class UserGroup extends Model
{
    use HasUuids;
    use SoftDeletes;

    protected $table = 'user_groups';

    protected $guarded = [];

    /**
     * Product models can guard more fields. Identity and boundary come from
     * the authorized writer even when a product extends the model.
     *
     * @return list<string>
     */
    public function getGuarded(): array
    {
        $guarded = parent::getGuarded();

        return $guarded === ['*'] ? $guarded : [...array_values($guarded), 'id', 'public_id', 'organisation_id', 'is_instance'];
    }

    /** @return list<string> */
    public function uniqueIds(): array
    {
        return ['public_id'];
    }

    public function getRouteKeyName(): string
    {
        return 'public_id';
    }

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['is_instance' => 'boolean', 'metadata' => 'array'];
    }

    /** @return BelongsToMany<Model, $this> */
    public function members(): BelongsToMany
    {
        return $this->belongsToMany(MigrationSettings::userModel(), 'user_group_user', 'user_group_id', 'user_id')
            ->withPivot('starts_at', 'expires_at', 'source', 'granted_by')->withTimestamps();
    }

    /** @return BelongsToMany<Model, $this> */
    public function roles(): BelongsToMany
    {
        $role = config()->string('permission.models.role');

        if (! is_a($role, Model::class, true)) {
            throw new \LogicException('The configured Access role model is invalid.');
        }

        return $this->belongsToMany($role, 'user_group_role', 'user_group_id', 'role_id')->withTimestamps();
    }
}
