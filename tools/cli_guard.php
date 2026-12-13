<?php
/**
 * tools/cli_guard.php - checks shared by the command line tools (2.1).
 *
 * The tools must run as the same system user as the web server (e.g. www-data):
 *   - as root, files created by the run (database journal, lock and log files,
 *     a migrated database) would belong to root, and the web server could no
 *     longer write them - SubSignature would stop working;
 *   - root should never execute application code that it does not need to.
 * This file only defines functions; the tools call subsigCliGuard() BEFORE the
 * application is loaded (loading it may already create files).
 */

if (PHP_SAPI !== 'cli') {
    exit("CLI only.\n");
}

/**
 * Why the current user may not run a tool, or '' when it may.
 *
 * @param int      $euid    effective user id of this process
 * @param int|null $dbOwner owner of the database file, null when it does not exist yet
 */
function subsigCliUserProblem(int $euid, ?int $dbOwner): string
{
    if ($euid === 0) {
        return 'Do not run this tool as root. Run it as the web server user, e.g.: sudo -u www-data php ' . ($_SERVER['argv'][0] ?? 'tools/...');
    }
    if ($dbOwner !== null && $dbOwner !== $euid) {
        return 'This tool must run as the owner of the database (user id ' . $dbOwner . '), normally the web server user, e.g.: sudo -u www-data php '
            . ($_SERVER['argv'][0] ?? 'tools/...');
    }
    return '';
}

/** Stops the tool (exit code 2) when it runs as the wrong user. No-op where POSIX functions are missing (Windows). */
function subsigCliGuard(): void
{
    if (!function_exists('posix_geteuid')) {
        return;
    }
    // Same data directory rule as includes/bootstrap.php.
    $env = getenv('SUBSIG_DATA_DIR');
    $dataDir = ($env !== false && $env !== '') ? rtrim($env, '/\\') : dirname(__DIR__) . '/private_data';
    $db = $dataDir . '/signatures.db';
    $owner = is_file($db) ? fileowner($db) : false;
    $problem = subsigCliUserProblem((int)posix_geteuid(), $owner === false ? null : (int)$owner);
    if ($problem !== '') {
        fwrite(STDERR, $problem . "\n");
        exit(2);
    }
}
