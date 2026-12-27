<?php

declare(strict_types=1);

use Qiick\Access\Tests\Support\ErasureTestCase;
use Qiick\Access\Tests\Support\PackageTestCase;

require __DIR__.'/mutant-process.php';

/*
 * Fleet conformance under tests/Conformance is app-scoped (needs a product
 * TestCase + migrated schema). phpunit.xml excludes that directory so the
 * synced suite stays for drift-check without running here.
 */
pest()->extend(PackageTestCase::class)->in('Feature', 'Unit', 'Http');
pest()->extend(ErasureTestCase::class)->in('Erasure');
