<?php
/**
 * Minimal assertion helpers for the SubSignature test suite (tests/run.php).
 * No framework, no Composer: plain PHP so the tests run anywhere PHP runs.
 */

final class TestFailure extends Exception
{
}

function fail(string $message): void
{
    throw new TestFailure($message);
}

function show($value): string
{
    $s = is_string($value) ? '"' . $value . '"' : var_export($value, true);
    $s = str_replace(["\r", "\n"], ['\r', '\n'], $s);
    return strlen($s) > 300 ? substr($s, 0, 300) . '...' : $s;
}

function assertTrue($cond, string $message = 'expected true'): void
{
    if ($cond !== true) {
        fail($message);
    }
}

function assertFalse($cond, string $message = 'expected false'): void
{
    if ($cond !== false) {
        fail($message);
    }
}

function assertSame($expected, $actual, string $message = ''): void
{
    if ($expected !== $actual) {
        fail(($message !== '' ? $message . ': ' : '') . 'expected ' . show($expected) . ', got ' . show($actual));
    }
}

function assertContains(string $needle, string $haystack, string $message = ''): void
{
    if (strpos($haystack, $needle) === false) {
        fail(($message !== '' ? $message . ': ' : '') . show($needle) . ' not found in ' . show($haystack));
    }
}

function assertNotContains(string $needle, string $haystack, string $message = ''): void
{
    if (strpos($haystack, $needle) !== false) {
        fail(($message !== '' ? $message . ': ' : '') . show($needle) . ' must not appear in ' . show($haystack));
    }
}

function assertNotMatches(string $pattern, string $subject, string $message = ''): void
{
    if (preg_match($pattern, $subject) === 1) {
        fail(($message !== '' ? $message . ': ' : '') . $pattern . ' matched ' . show($subject));
    }
}

/** Removes a directory tree created by the tests. */
function removeTree(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($items as $item) {
        $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
    }
    rmdir($dir);
}
