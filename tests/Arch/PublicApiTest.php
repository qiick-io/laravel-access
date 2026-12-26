<?php

declare(strict_types=1);
use Illuminate\Database\Eloquent\Model;
use Qiick\Access\Resources\PerimeterEvaluatorService;

/*
 * F12: the public API is frozen at 1.0, so every class,
 * interface, enum and trait in src/ says in its own docblock whether it is
 * part of it, and docs/public-api.md lists every @api one under its
 * namespace with its kind.
 */

/**
 * Every declaration in src/ with the docblock right above it.
 *
 * @return list<array{file: string, name: string, kind: string, tag: string|null}>
 */
function sourceDeclarations(): array
{
    $declarations = [];
    $sourceFiles = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2).'/src', FilesystemIterator::SKIP_DOTS));

    foreach ($sourceFiles as $sourceFile) {
        $source = (string) file_get_contents($sourceFile->getPathname());
        preg_match('/^namespace ([^;]+);/m', $source, $namespace);
        preg_match_all('/^(?:(?:final|abstract|readonly) )*(class|interface|enum|trait) (\w+)/m', $source, $declared, PREG_SET_ORDER);
        // The docblock directly above the declaration; line comments may sit between.
        preg_match_all('/\/\*\*((?:(?!\*\/).)*)\*\/\n(?:\/\/[^\n]*\n)*(?:(?:final|abstract|readonly) )*(?:class|interface|enum|trait) (\w+)/s', $source, $documented, PREG_SET_ORDER);
        $tagsByName = [];

        foreach ($documented as [, $docblock, $name]) {
            $tagsByName[$name] = preg_match('/^ \* @(api|internal)$/m', $docblock, $tag) === 1 ? $tag[1] : null;
        }

        foreach ($declared as [, $kind, $name]) {
            $declarations[] = [
                'file' => $sourceFile->getFilename(),
                'name' => ($namespace[1] ?? '').'\\'.$name,
                'kind' => $kind,
                'tag' => $tagsByName[$name] ?? null,
            ];
        }
    }

    return $declarations;
}

it('tags every class, interface, enum and trait in src as @api or @internal', function (): void {
    $untagged = array_map(
        static fn (array $declaration): string => $declaration['file'].': '.$declaration['name'],
        array_filter(sourceDeclarations(), static fn (array $declaration): bool => $declaration['tag'] === null),
    );

    expect(array_values($untagged))->toBe([]);
});

it('lists every @api unit in docs/public-api.md under its namespace and kind, and nothing else (F12)', function (): void {
    $listed = [];
    $namespace = '';

    foreach (explode("\n", (string) file_get_contents(dirname(__DIR__, 2).'/docs/public-api.md')) as $line) {
        if (preg_match('/^### `([^`]+)`$/', $line, $heading) === 1) {
            $namespace = $heading[1];
        } elseif (preg_match('/^- `(\w+)` \((class|interface|enum|trait)\)$/', $line, $entry) === 1) {
            $listed[] = $namespace.'\\'.$entry[1].' ('.$entry[2].')';
        }
    }

    $public = array_map(
        static fn (array $declaration): string => $declaration['name'].' ('.$declaration['kind'].')',
        array_filter(sourceDeclarations(), static fn (array $declaration): bool => $declaration['tag'] === 'api'),
    );
    sort($listed);
    sort($public);

    expect($listed)->toBe($public);
});

it('keeps unsuffixed public class names limited to established integrations', function (): void {
    $naming = require __DIR__.'/naming-architecture.php';
    $classes = array_column(array_filter(sourceDeclarations(), static fn (array $declaration): bool => $declaration['tag'] === 'api'
        && $declaration['kind'] === 'class'
        && ! is_subclass_of($declaration['name'], Model::class)
        && preg_match('/(?:Action|Builder|Data|Command|Event|Exception|Middleware|Policy|Rule|Service|ServiceProvider)$/', $declaration['name']) !== 1), 'name');

    expect($classes)->toEqualCanonicalizing($naming['legacyPublicClassNames']);
});

it('keeps the ADR 0011 exception list identical to the allowlist', function (): void {
    $naming = require __DIR__.'/naming-architecture.php';
    preg_match_all('/^- `(Qiick\\\\Access\\\\[\w\\\\]+)`$/m', (string) file_get_contents(dirname(__DIR__, 2).'/docs/adr/0011-keep-established-public-names-at-1-0.md'), $excepted);

    expect($excepted[1])->toBe($naming['legacyPublicClassNames']);
});

it('gives every public interface, enum and trait its role suffix, without exceptions', function (): void {
    $suffixes = ['interface' => 'Contract', 'enum' => 'Enum', 'trait' => 'Trait'];
    $unsuffixed = array_column(array_filter(sourceDeclarations(), static fn (array $declaration): bool => $declaration['tag'] === 'api'
        && isset($suffixes[$declaration['kind']])
        && ! str_ends_with($declaration['name'], $suffixes[$declaration['kind']])), 'name');

    expect($unsuffixed)->toBe([]);
});

it('keeps @internal types out of the signatures of public members', function (): void {
    $tags = array_column(sourceDeclarations(), 'tag', 'name');
    $typeNames = static function (?ReflectionType $type) use (&$typeNames): array {
        return match (true) {
            $type instanceof ReflectionNamedType => [$type->getName()],
            $type instanceof ReflectionUnionType, $type instanceof ReflectionIntersectionType => array_merge(...array_map($typeNames, $type->getTypes())),
            default => [],
        };
    };
    $exposed = [];

    foreach (array_keys($tags, 'api', true) as $name) {
        foreach ((new ReflectionClass($name))->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
            // Eloquent's own hook: products get the guarded builder from query(), never by name.
            if ($method->class !== $name || str_contains((string) $method->getDocComment(), '@internal') || $method->name === 'newEloquentBuilder') {
                continue;
            }

            $types = array_merge($typeNames($method->getReturnType()), ...array_map(static fn (ReflectionParameter $parameter): array => $typeNames($parameter->getType()), $method->getParameters()));

            if (array_filter($types, static fn (string $type): bool => ($tags[$type] ?? null) === 'internal') !== []) {
                $exposed[] = $name.'::'.$method->name;
            }
        }
    }

    // A product cannot build or use an @internal type, so such a member carries the tag too.
    expect($exposed)->toBe([]);
});

it('keeps the registry parameter name that products pass to makeWith()', function (): void {
    $parameters = array_column((new ReflectionMethod(PerimeterEvaluatorService::class, '__construct'))->getParameters(), 'name');

    expect($parameters)->toContain('registry');
});
