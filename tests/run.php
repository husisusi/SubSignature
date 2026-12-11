<?php
/**
 * SubSignature test suite - plain PHP, no Composer, no network.
 *
 *   php tests/run.php            run all tests
 *   php tests/run.php sanitizer  run only tests whose name contains "sanitizer"
 *
 * Uses a fresh, temporary data directory (database, secret key) that is
 * deleted afterwards; the real private_data/ is never touched. Warnings and
 * notices count as failures (deprecation notices are only listed). Exit code
 * 0 = all passed, 1 = something failed.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

error_reporting(E_ALL);
ini_set('display_errors', '1');

$dataDir = rtrim(sys_get_temp_dir(), '/\\') . '/subsig-tests-' . bin2hex(random_bytes(6));
if (!mkdir($dataDir, 0700, true)) {
    fwrite(STDERR, "Cannot create $dataDir\n");
    exit(1);
}
putenv('SUBSIG_DATA_DIR=' . $dataDir);
$_ENV['SUBSIG_DATA_DIR'] = $dataDir;

require __DIR__ . '/../public_html/includes/bootstrap.php';
require __DIR__ . '/lib.php';

// From here on every warning / notice is an error. Deprecation notices (new PHP
// versions) are listed at the end but do not fail the run.
$deprecations = [];
set_error_handler(static function (int $no, string $str, string $file, int $line) use (&$deprecations): bool {
    if ($no === E_DEPRECATED || $no === E_USER_DEPRECATED) {
        $deprecations[basename($file) . ':' . $line . ' ' . $str] = true;
        return true;
    }
    throw new ErrorException($str, 0, $no, $file, $line);
});

$files = glob(__DIR__ . '/unit/*Test.php') ?: [];
sort($files);
foreach ($files as $file) {
    require $file;
}

$filter = strtolower($argv[1] ?? '');
$tests = array_values(array_filter(get_defined_functions()['user'], static function (string $name) use ($filter): bool {
    return strpos($name, 'test_') === 0 && ($filter === '' || strpos($name, $filter) !== false);
}));

$passed = 0;
$failed = [];
$started = microtime(true);
foreach ($tests as $test) {
    try {
        $test();
        $passed++;
        echo "  ok    $test\n";
    } catch (Throwable $e) {
        $where = $e instanceof TestFailure ? '' : ' [' . get_class($e) . ' in ' . basename($e->getFile()) . ':' . $e->getLine() . ']';
        $failed[] = $test;
        echo "  FAIL  $test: " . $e->getMessage() . $where . "\n";
    }
}

restore_error_handler();
if (isset($db) && $db instanceof SQLite3) {
    $db->close();
}
removeTree($dataDir);

foreach (array_keys($deprecations) as $note) {
    echo "  note  deprecated: $note\n";
}
printf("\n%d tests, %d passed, %d failed (%.2f s)\n", count($tests), $passed, count($failed), microtime(true) - $started);
if (!$tests) {
    echo "No tests found.\n";
    exit(1);
}
exit($failed ? 1 : 0);
