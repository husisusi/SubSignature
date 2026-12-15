<?php
/**
 * tools/ldap_sync.php - scheduled LDAP import, for cron (2.1).
 *
 *   php tools/ldap_sync.php                 run when switched on and due (for cron)
 *   php tools/ldap_sync.php --now           run now, even when the interval has not passed
 *   php tools/ldap_sync.php --dry-run       show what a run would change, write nothing
 *   php tools/ldap_sync.php --now --ignore-brake
 *                                           write even when the safety brake would stop the run
 *   php tools/ldap_sync.php --quiet         print only when something went wrong (cron mails)
 *
 * Switch it on and choose the interval under Settings -> Scheduled LDAP import.
 * The cron job only has to call this script often enough, e.g. every 15 minutes:
 *
 *   0,15,30,45 * * * * www-data php /var/www/subsignature/tools/ldap_sync.php --quiet
 *
 * Runs as the web server user (it reads the same database and key); it refuses
 * to run as root or as any user that does not own the database.
 * Exit code: 0 = ran without problems or nothing to do, 1 = run failed or was
 * blocked by the safety brake, 2 = not possible (switched off, no LDAP, LDAP settings
 * changed and not yet approved by an administrator, wrong system user, ...).
 */

if (PHP_SAPI !== 'cli') {
    exit("CLI only.\n");
}

// Refuse root and foreign users before the application is loaded (it may create files).
require __DIR__ . '/cli_guard.php';
subsigCliGuard();

require __DIR__ . '/../public_html/includes/bootstrap.php';
require __DIR__ . '/../public_html/includes/ldap_schedule.php';

$opts = getopt('', ['now', 'dry-run', 'ignore-brake', 'quiet', 'help']);
if ($opts === false || isset($opts['help'])) {
    fwrite(STDOUT, "Usage: php tools/ldap_sync.php [--now] [--dry-run] [--ignore-brake] [--quiet]\n");
    exit(0);
}
$dryRun = isset($opts['dry-run']);
$quiet = isset($opts['quiet']);

$cfg = LdapSchedule::settings($db);
if (!$dryRun) {
    if (!$cfg['enabled']) {
        if (!$quiet) {
            fwrite(STDOUT, "Scheduled LDAP import is switched off (Settings -> Scheduled LDAP import).\n");
        }
        exit(isset($opts['now']) ? 2 : 0);
    }
    if (!isset($opts['now']) && !LdapSchedule::isDue($cfg, LdapSchedule::lastRun($db)['started'], time())) {
        if (!$quiet) {
            fwrite(STDOUT, "Not due yet.\n");
        }
        exit(0);
    }
}

$result = LdapSchedule::execute($db, isset($opts['now']) || $dryRun ? 'cli' : 'cron', [
    'dry_run'      => $dryRun,
    'ignore_brake' => isset($opts['ignore-brake']),
]);

$c = $result['counts'];
$summary = sprintf('%d entries read: %d new, %d updated, %d unchanged, %d deactivated, %d reactivated; '
    . '%d older signatures with the same address deactivated, %d returning entries not reactivated (address in use); '
    . 'ignored: %d without email, %d new (auto import off), %d skipped',
    $c['entries'], $c['created'], $c['updated'], $c['unchanged'], $c['deactivated'], $c['reactivated'],
    $c['replaced'], $c['not_reactivated'], $c['no_email'], $c['new_ignored'], $c['skipped']);

switch ($result['status']) {
    case LdapSchedule::STATUS_DRY_RUN:
        fwrite(STDOUT, "Dry run (nothing written): $summary\n");
        if ($result['code'] === 'brake') {
            $b = $result['brake'];
            fwrite(STDOUT, sprintf("A real run would be blocked by the safety brake: %d of %d directory signatures would change (limit %d %%).\n",
                $b['changes'], $b['base'], $b['limit']));
        }
        exit(0);

    case LdapSchedule::STATUS_OK:
        if (!$quiet) {
            fwrite(STDOUT, "Done: $summary\n");
        }
        if ($result['code'] === 'truncated') {
            fwrite(STDERR, 'Warning: more than ' . LdapImporter::MAX_ENTRIES . " entries - nothing was deactivated.\n");
        }
        exit(0);

    case LdapSchedule::STATUS_BLOCKED:
        $b = $result['brake'];
        fwrite(STDERR, sprintf("Blocked by the safety brake: %d of %d directory signatures would change (limit %d %%). Nothing was written.\n"
            . "Check the LDAP filter and attribute mapping. If the change is intended: php tools/ldap_sync.php --now --ignore-brake\n",
            $b['changes'], $b['base'], $b['limit']));
        fwrite(STDERR, "Would be: $summary\n");
        exit(1);

    default:
        $messages = [
            'no_target'       => 'The target user of the schedule does not exist or is not active.',
            'empty_directory' => 'The directory returned no entries. Nothing was changed.',
            'no_extension'    => 'The PHP "ldap" extension is not installed.',
            'not_configured'  => 'The LDAP connection is not configured.',
            'locked'          => 'Another LDAP import is running.',
            'config_changed'  => 'The LDAP settings were changed after an administrator approved the schedule. '
                               . 'An administrator must check them and save Settings -> Scheduled LDAP import again.',
            'exception'       => 'LDAP error: ' . $result['detail'],
        ];
        fwrite(STDERR, 'Failed: ' . ($messages[$result['code']] ?? $result['code']) . "\n");
        exit(in_array($result['code'], ['no_extension', 'not_configured', 'locked', 'config_changed'], true) ? 2 : 1);
}
