<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use Qiick\Access\Laravel\MigrationSettings;

/** The shared group identity, lifecycle and membership relations.
 *
 * @property bool $is_instance
 * @property string|null $organisation_id
 * @property string|null $source
 * @property string|null $source_connection_public_id
 * @property string|null $external_id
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
     * Identity, boundary, provisioning and lifecycle fields belong to the
     * authorized writer even when a product extends the model.
     *
     * @return list<string>
     */
    public function getGuarded(): array
    {
        $guarded = parent::getGuarded();

        return $guarded === ['*'] ? $guarded : array_values(array_unique([...$guarded, ...self::managedAttributes()]));
    }

    /**
     * Laravel gives explicit fillable fields priority over guarded fields.
     * Keep product allowlists from making the managed fields assignable.
     *
     * @return list<string>
     */
    public function getFillable(): array
    {
        return array_values(array_diff(parent::getFillable(), self::managedAttributes()));
    }

    /** @return list<string> */
    private static function managedAttributes(): array
    {
        return [
            'id', 'public_id', 'organisation_id', 'is_instance', 'source', 'source_connection_public_id', 'external_id', 'deleted_at',
            'organisation_key', 'source_connection_key', 'deletion_key',
        ];
    }

    /**
     * The selected organisation is an exact boundary. Null selects the
     * installation boundary, including the separately protected instance groups.
     *
     * @param  Builder<self>  $query
     */
    public function scopeForOrganisation(Builder $query, ?string $organisationId): void
    {
        $query->where($this->qualifyColumn('organisation_id'), $organisationId);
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
