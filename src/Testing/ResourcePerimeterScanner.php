<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

/** Detects calls that need an explicitly registered perimeter or privileged writer adapter.
 *
 * @api
 */
final class ResourcePerimeterScanner
{
    /**
     * @param  list<string>  $protectedTables  Also include retired ACL tables after cutover.
     * @return list<array{line: int, reason: string}>
     */
    public function inspect(string $code, array $protectedTables): array
    {
        $findings = [];
        $tokens = array_values(array_filter(\PhpToken::tokenize($code), static fn (\PhpToken $token): bool => ! $token->isIgnorable()));

        foreach ($tokens as $index => $token) {
            if (in_array($token->text, ['withoutGlobalScope', 'withoutGlobalScopes', 'withoutGlobalScopesExcept',
                'newQueryWithoutScopes', 'newQueryForRestoration', 'assignRole', 'syncRoles', 'removeRole', 'withoutPerimeter',
                'getQuery', 'toBase', 'newPivotQuery', 'newPivotStatement', 'newPivotStatementForId',
                'attach', 'detach', 'syncWithoutDetaching'], true)) {
                $findings[] = ['line' => $token->line, 'reason' => 'guarded-operation'];
            }

            if ($token->text === 'SerializesModels' || str_ends_with($token->text, '\\SerializesModels')) {
                $findings[] = ['line' => $token->line, 'reason' => 'model-restoration'];
            }

            if ($token->text === 'table' && ($tokens[$index + 1]->text ?? null) === '('
                && in_array($tokens[$index - 1]->id ?? null, [T_DOUBLE_COLON, T_OBJECT_OPERATOR], true)
                && ($tokens[$index + 2]->id ?? null) !== T_CONSTANT_ENCAPSED_STRING) {
                $findings[] = ['line' => $token->line, 'reason' => 'dynamic-table'];
            }

            if (in_array($token->id, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true)) {
                $value = trim($token->text, "'\"");

                foreach ($protectedTables as $protectedTable) {
                    if ($this->namesProtectedTable($value, $protectedTable)) {
                        $findings[] = ['line' => $tokens[$index]->line, 'reason' => 'protected-table'];

                        break;
                    }
                }
            }
        }

        return $findings;
    }

    private function namesProtectedTable(string $value, string $table): bool
    {
        $identifier = '[`"]?'.preg_quote($table, '/').'[`"]?';
        $qualifier = '(?:[`"]?[a-z_][a-z0-9_]*[`"]?\.)?';

        return preg_match('/\A'.$qualifier.$identifier.'(?:\s+(?:as\s+)?[a-z_][a-z0-9_]*)?\z/i', $value) === 1
            || preg_match('/\b(?:from|join|update|into)\s+'.$qualifier.$identifier.'(?![a-z0-9_])/i', $value) === 1;
    }
}
