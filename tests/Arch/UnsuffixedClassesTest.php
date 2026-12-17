<?php

declare(strict_types=1);

/*
 * The shared NamingArchitectureTest only checks suffixes inside role
 * sub-namespaces, so a class anywhere else (the root, Erasure, Export, Testing)
 * could take any name. Here every class in src/ ends with a role suffix, is an
 * Eloquent model, or is listed below and in the naming decision.
 */

const UNSUFFIXED_CLASS_RECORD = 'docs/decisions/2026-12-17-public-names-frozen-at-1-0.md';

/** Fleet role suffixes, the package roles of naming-architecture.php and the framework's ServiceProvider. */
const ROLE_SUFFIXES = [
    'Action', 'Builder', 'Command', 'Contract', 'Controller', 'Data', 'Enum', 'Event', 'Exception', 'Factory', 'Job',
    'Listener', 'Middleware', 'Notification', 'Observer', 'Policy', 'Repository', 'Request', 'Resource', 'Response',
    'Rule', 'Service', 'ServiceProvider', 'Trait',
];

/** Classes that keep a contract-fixed or conventional name instead of a role suffix. */
const UNSUFFIXED_CLASSES = [
    'Erasure\ErasureReport', 'Erasure\OidcEraser', 'Export\OidcExporter', 'Testing\FakeIdentityProvider',
];

it('gives every class a role suffix or a recorded exception', function (): void {
    $sourceDirectory = dirname(__DIR__, 2).'/src';
    $unsuffixed = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($sourceDirectory, FilesystemIterator::SKIP_DOTS)) as $sourceFile) {
        $relativeName = str_replace(['/', '.php'], ['\\', ''], substr($sourceFile->getPathname(), strlen($sourceDirectory) + 1));

        if (! str_starts_with($relativeName, 'Models\\') && preg_match('/('.implode('|', ROLE_SUFFIXES).')$/', $relativeName) !== 1) {
            $unsuffixed[] = $relativeName;
        }
    }

    sort($unsuffixed);
    $allowed = UNSUFFIXED_CLASSES;
    sort($allowed);

    // Both ways: a new unsuffixed class fails, and so does a stale entry.
    expect($unsuffixed)->toBe($allowed, 'Give the class a role suffix, or record the exception in '.UNSUFFIXED_CLASS_RECORD.' and this test.');
});

it('records the same unsuffixed classes in the naming decision', function (): void {
    $record = (string) file_get_contents(dirname(__DIR__, 2).'/'.UNSUFFIXED_CLASS_RECORD);
    preg_match('/^Classes without a role suffix: ([^.\n]+)\./m', $record, $line);
    preg_match_all('/`([^`]+)`/', $line[1] ?? '', $documented);
    $allowed = UNSUFFIXED_CLASSES;
    sort($allowed);
    sort($documented[1]);

    expect($documented[1])->toBe($allowed);
});
