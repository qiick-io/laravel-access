<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use DateTimeImmutable;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceTypeData;

/** Validates the canonical envelope and expands typed terms in the same transaction.
 *
 * @internal
 */
final class ResourceGrantTermsService
{
    /** Version 1 hashes the exact canonical JSON bytes. */
    public static function digest(string $canonical): string
    {
        return 'sha256:v1:'.hash('sha256', $canonical);
    }

    /** @param array<string, mixed> $envelope
     * @return array{canonical: string, terms: list<array<string, scalar|null>>}
     */
    public function encode(?ResourceTypeData $resource, array $envelope): array
    {
        $terms = [];
        $canonical = [];
        $hasAlternatives = array_key_exists('access.any-of', $envelope);
        $branches = $hasAlternatives ? $envelope['access.any-of'] : [$envelope];

        if (! is_array($branches) || ! array_is_list($branches) || $branches === [] || count($branches) > 16
            || ($hasAlternatives && count($envelope) !== 1)) {
            throw new InvalidArgumentException('Invalid resource constraint branches.');
        }

        foreach ($branches as $branch => $constraints) {
            if (! is_array($constraints) || (($hasAlternatives || $constraints !== []) && array_is_list($constraints))) {
                throw new InvalidArgumentException('Each resource constraint branch must be an object.');
            }

            /** @var array<string, mixed> $constraints */
            [$branchEnvelope, $branchTerms] = $this->encodeBranch($resource, $constraints, $branch);
            $canonical[] = (object) $branchEnvelope;
            array_push($terms, ...$branchTerms);
        }

        if (count($terms) > 512) {
            throw new InvalidArgumentException('Too many resource constraint terms.');
        }

        if ($hasAlternatives && array_any($canonical, static fn (object $branch): bool => get_object_vars($branch) === [])) {
            // A branch made explicitly unrestricted dominates the alternatives.
            // Store the canonical unrestricted grant, not an ambiguous empty arm.
            return $this->encode($resource, []);
        }

        return [
            'canonical' => json_encode(count($canonical) === 1 ? $canonical[0] : ['access.any-of' => $canonical], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'terms' => $terms,
        ];
    }

    /** @param array<string, mixed> $constraints
     * @return array{array<string, mixed>, list<array<string, scalar|null>>}
     */
    private function encodeBranch(?ResourceTypeData $resource, array $constraints, int $branch): array
    {
        $canonical = [];
        $terms = [];
        $requirement = 0;
        ksort($constraints);

        foreach ($constraints as $name => $payload) {
            $isRoleBinding = $name === 'access.role-binding';
            $attribute = $resource?->attributes[$name] ?? ($isRoleBinding ? new ResourceAttributeData('public_id', 'uuid', ['equals']) : null);

            if ($attribute === null || ! is_array($payload) || ($payload['version'] ?? null) !== $attribute->version) {
                throw new InvalidArgumentException('Unknown resource constraint or version.');
            }

            $hasAnyMode = ($payload['mode'] ?? null) === 'any';

            if ($hasAnyMode && count($payload) === 2 && ! $isRoleBinding) {
                continue;
            }

            $values = $payload['values'] ?? null;
            $operator = $payload['operator'] ?? 'equals';

            if (! is_string($operator) || ! in_array($operator, $attribute->operators, true)) {
                throw new InvalidArgumentException('Unsupported resource constraint operator.');
            }

            if (($payload['mode'] ?? null) === 'allowlist' && is_array($values) && array_is_list($values) && count($payload) === 3 && count($values) <= 64 && $operator === 'equals') {
                $operands = $values === [] ? [null] : $values;
                $canonical[$name] = ['version' => $attribute->version, 'mode' => 'allowlist', 'values' => $values];
            } elseif (! $isRoleBinding && in_array($operator, ['at_most', 'at_least'], true)
                && count($payload) === 3 && is_string($payload['level'] ?? null) && in_array($payload['level'], $attribute->order, true)) {
                $operands = [$payload['level']];
                $canonical[$name] = ['version' => $attribute->version, 'operator' => $operator, 'level' => $payload['level']];
            } elseif (! $isRoleBinding && in_array($operator, ['empty', 'not_empty'], true) && count($payload) === 2) {
                $operands = [null];
                $canonical[$name] = ['version' => $attribute->version, 'operator' => $operator];
            } elseif (! $isRoleBinding && count($payload) === 3 && array_key_exists('value', $payload) && array_key_exists('operator', $payload)
                && ! in_array($operator, ['at_most', 'at_least', 'empty', 'not_empty'], true)) {
                $operands = [$payload['value']];
                $canonical[$name] = ['version' => $attribute->version, 'operator' => $operator, 'value' => $payload['value']];
            } else {
                throw new InvalidArgumentException('Malformed resource constraint envelope.');
            }

            foreach ($operands as $position => $operand) {
                $isFalse = $values === [];
                $this->assertOperand($attribute, $operator, $operand, $isFalse);
                $terms[] = [
                    'branch' => $branch,
                    'requirement' => $requirement,
                    'position' => $position,
                    'constraint_name' => $name,
                    'constraint_version' => $attribute->version,
                    'operator' => $isFalse ? 'constant_false' : $operator,
                    'operand_type' => $operand === null ? 'none' : $attribute->operandType,
                    ...$this->operandColumns($attribute->operandType, $operand),
                ];
            }

            $requirement++;
        }

        if ($terms === []) {
            $terms[] = ['branch' => $branch, 'requirement' => 0, 'position' => 0, 'constraint_name' => 'access.true',
                'constraint_version' => 1, 'operator' => 'constant_true', 'operand_type' => 'none', ...$this->operandColumns('none', null)];
        }

        return [$canonical, $terms];
    }

    private function assertOperand(ResourceAttributeData $attribute, string $operator, mixed $operand, bool $isFalse): void
    {
        $isValid = $isFalse || ($operand === null && in_array($operator, ['empty', 'not_empty'], true)) || match ($attribute->operandType) {
            'text' => is_string($operand) && strlen($operand) <= 512 && preg_match('//u', $operand) === 1 && ! str_contains($operand, "\0"),
            'uuid' => is_string($operand) && Str::isUuid($operand) && strtolower($operand) === $operand,
            'integer' => is_int($operand),
            'decimal' => is_string($operand) && preg_match('/\A-?[0-9]{1,16}(?:\.[0-9]{1,8})?\z/', $operand) === 1,
            'boolean' => is_bool($operand),
            'datetime' => is_string($operand) && preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\z/', $operand) === 1
                && ($parsed = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $operand)) !== false && $parsed->format('Y-m-d H:i:s') === $operand,
            default => false,
        };

        if (! $isValid) {
            throw new InvalidArgumentException('Invalid typed resource constraint operand.');
        }

        if (in_array($operator, ['prefix', 'not_prefix'], true) && (! is_string($operand) || preg_match('#\A(?:[^/\\\\]+/)*[^/\\\\]+\z#D', $operand) !== 1 || array_intersect(['.', '..'], explode('/', $operand)) !== [])) {
            throw new InvalidArgumentException('Invalid canonical path prefix.');
        }
    }

    /** @return array<string, scalar|null> */
    private function operandColumns(string $type, mixed $operand): array
    {
        $columns = array_fill_keys(['value_text', 'value_uuid', 'value_integer', 'value_decimal', 'value_boolean', 'value_datetime'], null);

        if ($operand !== null && is_scalar($operand)) {
            $columns["value_{$type}"] = $operand;
        }

        return $columns;
    }
}
