<?php
/**
 * tools/gmail_sync.php - Gmail (Google Workspace) synchronisation from the command line.
 *
 *   php tools/gmail_sync.php                       report only (Google is NOT contacted)
 *   php tools/gmail_sync.php --apply               write changed signatures to Gmail
 *   php tools/gmail_sync.php --apply --force       also rewrite unchanged ones
 *   php tools/gmail_sync.php --apply --address=user@example.com
 *   php tools/gmail_sync.php --apply --limit=200   at most 200 mailboxes in this run
 *
 * Runs as the web server user (it reads the same database and key); since 2.1
 * it refuses to run as root or as any user that does not own the database:
 *   sudo -u www-data php /var/www/subsignature/tools/gmail_sync.php --apply
 * Exit code: 0 = no errors, 1 = some mailboxes failed, 2 = not possible (switched off, ...).
 */

if (PHP_SAPI !== 'cli') {
    exit("CLI only.\n");
}

// Refuse root and foreign users before the application is loaded (it may create files).
require __DIR__ . '/cli_guard.php';
subsigCliGuard();

require __DIR__ . '/../public_html/includes/bootstrap.php';
require __DIR__ . '/../public_html/includes/GmailService.php';

$opts = getopt('', ['apply', 'force', 'address:', 'limit:', 'help']);
if ($opts === false || isset($opts['help'])) {
    fwrite(STDOUT, "Usage: php tools/gmail_sync.php [--apply] [--force] [--address=user@example.com] [--limit=N]\n");
    exit(0);
}
$apply = isset($opts['apply']);
$address = isset($opts['address']) ? strtolower(trim((string)$opts['address'])) : '';
$limit = isset($opts['limit']) ? max(0, (int)$opts['limit']) : 0;

$lock = gmailAcquireLock();
if ($lock === null) {
    fwrite(STDERR, "Another Gmail run is in progress.\n");
    exit(2);
}

$svc = new GmailService($db);
try {
    $result = $svc->run([
        'apply' => $apply,
        'force' => isset($opts['force']),
        'only'  => $address,
        'limit' => $limit,
    ]);
} catch (GmailException $e) {
    gmailReleaseLock($lock);
    fwrite(STDERR, 'Not possible: ' . $e->getMessage() . "\n");
    exit(2);
}
gmailReleaseLock($lock);

foreach ($result['items'] as $it) {
    $line = sprintf("%-10s %-40s #%d", $it['result'], $it['email'], $it['signature_id']);
    if ($it['message'] !== '') {
        $line .= '  ' . $it['message'];
    }
    foreach ($it['warnings'] as $w) {
        $line .= '  [' . $w . ']';
    }
    fwrite(STDOUT, $line . "\n");
}
$c = $result['counts'];
fwrite(STDOUT, sprintf("%s: %d written, %d unchanged, %d pending, %d errors%s\n",
    $apply ? 'Done' : 'Report only (use --apply to write)',
    $c['written'], $c['unchanged'], $c['pending'], $c['errors'],
    $result['stopped'] !== '' ? ' - stopped: ' . $result['stopped'] : ''));

if ($apply) {
    logSecurityEventToDB($db, 'GMAIL_SYNC_RUN', null, 'cli ' . json_encode($c));
}
exit($c['errors'] > 0 ? 1 : 0);
